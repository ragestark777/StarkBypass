use std::path::PathBuf;
use std::sync::{Arc, OnceLock, RwLock};

use crate::db::Database;
use crate::diagnostics;
use crate::state::{AppState, NetworkContext};

static GLOBAL_STATE: OnceLock<Arc<AppState>> = OnceLock::new();
#[cfg_attr(not(unix), allow(dead_code))]
static NATIVE_LIB_DIR: OnceLock<RwLock<Option<PathBuf>>> = OnceLock::new();

#[cfg(target_os = "android")]
static APP_HANDLE: OnceLock<tauri::AppHandle> = OnceLock::new();

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub fn set_native_lib_dir(dir: PathBuf) {
    if dir.as_os_str().is_empty() {
        return;
    }
    let holder = NATIVE_LIB_DIR.get_or_init(|| RwLock::new(None));
    *holder.write().unwrap_or_else(|e| e.into_inner()) = Some(dir);
}

#[cfg_attr(not(unix), allow(dead_code))]
pub fn ciadpi_binary_path() -> Option<PathBuf> {
    let holder = NATIVE_LIB_DIR.get()?;
    let guard = holder.read().unwrap_or_else(|e| e.into_inner());
    guard.as_ref().map(|dir| dir.join("libciadpi.so"))
}

pub fn init_shared_state(data_dir: PathBuf) -> Result<Arc<AppState>, String> {
    if let Some(existing) = GLOBAL_STATE.get() {
        return Ok(existing.clone());
    }
    let db_path = data_dir.join("starkbypass.db");
    let db = match Database::open(&db_path) {
        Ok(db) => Arc::new(db),
        Err(err) => {
            diagnostics::record(
                "ERROR",
                "db",
                format!(
                    "Failed to open SQLite DB at {}: {err}; falling back to in-memory DB",
                    db_path.display()
                ),
            );
            Arc::new(Database::open_in_memory().map_err(|mem_err| {
                format!("SQLite disk ({err}) and in-memory ({mem_err}) open failed")
            })?)
        }
    };
    let state = Arc::new(AppState::new(db));
    let _ = GLOBAL_STATE.set(state);
    GLOBAL_STATE
        .get()
        .cloned()
        .ok_or_else(|| "GLOBAL_STATE initialization failed".to_string())
}

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub fn shared_state() -> Option<Arc<AppState>> {
    GLOBAL_STATE.get().cloned()
}

#[cfg(target_os = "android")]
pub fn set_app_handle(handle: tauri::AppHandle) {
    let _ = APP_HANDLE.set(handle);
}

#[cfg(target_os = "android")]
pub fn emit_status_event() {
    use tauri::Emitter;
    if let (Some(app), Some(st)) = (APP_HANDLE.get(), shared_state()) {
        let _ = app.emit("vpn://status", st.snapshot());
    }
}

#[cfg(not(target_os = "android"))]
pub fn emit_status_event() {}

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub fn apply_network_change_if_needed(
    state: &AppState,
    key: &str,
    name: &str,
    ntype: &str,
) -> bool {
    let ctx = NetworkContext {
        network_key: if key.is_empty() {
            "default".into()
        } else {
            key.to_string()
        },
        display_name: if name.is_empty() {
            "Системная сеть".into()
        } else {
            name.to_string()
        },
        network_type: if ntype.is_empty() {
            "unknown".into()
        } else {
            ntype.to_string()
        },
    };

    let (prev_key, prev_type) = {
        let cur = state.network.read().unwrap_or_else(|e| e.into_inner());
        (cur.network_key.clone(), cur.network_type.clone())
    };
    if prev_key == ctx.network_key && prev_type == ctx.network_type {
        return false;
    }

    if let Ok(Some(saved)) = state.db.get_network_strategy(&ctx.network_key) {
        *state.active_strategy.write().unwrap_or_else(|e| e.into_inner()) = saved.clone();
        let _ = state.db.set_setting("last_strategy_id", &saved.id);
        diagnostics::record(
            "INFO",
            "network",
            format!("Applied saved strategy '{}' for {}", saved.name, ctx.display_name),
        );
    }
    let saved_yt_route = state
        .db
        .get_network_youtube_route(&ctx.network_key)
        .ok()
        .flatten()
        .filter(|v| matches!(v.as_str(), "byedpi" | "local_dpi" | "warp"))
        .unwrap_or_else(|| "byedpi".to_string());
    *state
        .youtube_route_pref
        .write()
        .unwrap_or_else(|e| e.into_inner()) = saved_yt_route.clone();

    let new_key = ctx.network_key.clone();
    crate::tls_verify::set_current_network_key(&new_key);
    *state.network.write().unwrap_or_else(|e| e.into_inner()) = ctx;
    if prev_key != new_key {
        if new_key != "offline" {
            state.doh_resolver.on_network_changed(&new_key);
            state.tg_proxy.on_network_changed(&new_key);
        }
        if state.tun_fd.load(std::sync::atomic::Ordering::SeqCst) >= 0 {
            if crate::auto_tuner::should_eagerly_start_warp(
                state.is_local_only(),
                state.warp.is_enabled(),
                state.warp.is_discord_enabled(),
                &saved_yt_route,
            ) {
                if state.warp.is_running() {
                    state.warp.on_network_changed(new_key);
                } else {
                    state.warp.start_async(new_key);
                }
            } else if state.warp.is_running() {
                state.warp.stop();
            }
        }
    }
    true
}

#[cfg(target_os = "android")]
mod android_jni {
    use super::*;
    use crate::diagnostics;
    use crate::state::VpnLifecycle;
    use crate::tun_router;
    use jni::objects::{GlobalRef, JClass, JObject, JString, JValue};
    use jni::sys::{jboolean, jint, JNI_FALSE, JNI_TRUE};
    use jni::{JNIEnv, JavaVM};
    use std::os::fd::RawFd;
    use std::sync::Mutex;

    static JAVA_VM: OnceLock<JavaVM> = OnceLock::new();
    static VPN_SERVICE: OnceLock<Mutex<Option<GlobalRef>>> = OnceLock::new();

    pub fn protect_socket(fd: RawFd) -> bool {
        let Some(vm) = JAVA_VM.get() else {
            // VPN service has never started in this process -> direct socket does not loop
            return true;
        };
        let Some(service_mutex) = VPN_SERVICE.get() else {
            return true;
        };
        let Ok(guard) = service_mutex.lock() else {
            return false;
        };
        let Some(ref service_ref) = *guard else {
            // VPN is currently disconnected -> no TUN active, direct connect is safe
            return true;
        };
        let Ok(mut env) = vm.attach_current_thread_as_daemon() else {
            return false;
        };
        match env.call_method(
            service_ref.as_obj(),
            "protectSocket",
            "(I)Z",
            &[JValue::Int(fd)],
        ) {
            Ok(v) => v.z().unwrap_or(false),
            Err(e) => {
                let _ = env.exception_clear();
                diagnostics::record("ERROR", "jni", format!("protectSocket({fd}) threw: {e}"));
                false
            }
        }
    }

    #[no_mangle]
    pub extern "system" fn Java_com_starkbypass_app_StarkNativeBridge_nativeSetNativeLibDir(
        mut env: JNIEnv,
        _class: JClass,
        native_lib_dir: JString,
    ) {
        if let Ok(dir) = env.get_string(&native_lib_dir) {
            let dir_str: String = dir.into();
            if !dir_str.trim().is_empty() {
                set_native_lib_dir(PathBuf::from(dir_str));
            }
        }
    }

    #[no_mangle]
    pub extern "system" fn Java_com_starkbypass_app_StarkNativeBridge_nativeStartTun(
        mut env: JNIEnv,
        _class: JClass,
        service: JObject,
        tun_fd: jint,
        files_dir: JString,
    ) -> jboolean {
        if let Ok(vm) = env.get_java_vm() {
            let _ = JAVA_VM.set(vm);
        }
        let dir_str: String = env
            .get_string(&files_dir)
            .map(|s| s.into())
            .unwrap_or_else(|_| "/data/data/com.starkbypass.app/files".to_string());

        let state = match init_shared_state(PathBuf::from(dir_str)) {
            Ok(s) => s,
            Err(e) => {
                if tun_fd >= 0 {
                    unsafe {
                        libc::close(tun_fd);
                    }
                }
                diagnostics::record("ERROR", "jni", format!("nativeStartTun state init failed: {e}"));
                return JNI_FALSE;
            }
        };
        if let Ok(global_ref) = env.new_global_ref(service) {
            let holder = VPN_SERVICE.get_or_init(|| Mutex::new(None));
            if let Ok(mut g) = holder.lock() {
                *g = Some(global_ref);
            }
        }

        match tun_router::start_engine(state, tun_fd) {
            Ok(()) => {
                emit_status_event();
                JNI_TRUE
            }
            Err(e) => {
                diagnostics::record("ERROR", "jni", format!("nativeStartTun failed: {e}"));
                emit_status_event();
                JNI_FALSE
            }
        }
    }

    #[no_mangle]
    pub extern "system" fn Java_com_starkbypass_app_StarkNativeBridge_nativeStopTun(
        _env: JNIEnv,
        _class: JClass,
    ) {
        if let Some(state) = shared_state() {
            tun_router::stop_engine(&state);
            *state.vpn_state.write().unwrap_or_else(|e| e.into_inner()) = VpnLifecycle::Disconnected;
        }
        if let Some(holder) = VPN_SERVICE.get() {
            if let Ok(mut g) = holder.lock() {
                *g = None;
            }
        }
        emit_status_event();
    }

    #[no_mangle]
    pub extern "system" fn Java_com_starkbypass_app_StarkNativeBridge_nativeStartTgProxy(
        mut env: JNIEnv,
        _class: JClass,
        files_dir: JString,
    ) -> jboolean {
        let dir_str: String = env
            .get_string(&files_dir)
            .map(|s| s.into())
            .unwrap_or_else(|_| "/data/data/com.starkbypass.app/files".to_string());
        let state = match init_shared_state(PathBuf::from(dir_str)) {
            Ok(s) => s,
            Err(e) => {
                diagnostics::record("ERROR", "tg_ws", format!("nativeStartTgProxy state init failed: {e}"));
                return JNI_FALSE;
            }
        };
        match state.tg_proxy.start() {
            Ok(()) => {
                emit_status_event();
                JNI_TRUE
            }
            Err(e) => {
                diagnostics::record("ERROR", "tg_ws", format!("nativeStartTgProxy failed: {e}"));
                emit_status_event();
                JNI_FALSE
            }
        }
    }

    #[no_mangle]
    pub extern "system" fn Java_com_starkbypass_app_StarkNativeBridge_nativeStopTgProxy(
        _env: JNIEnv,
        _class: JClass,
    ) {
        if let Some(state) = shared_state() {
            state.tg_proxy.stop();
        }
        emit_status_event();
    }

    #[no_mangle]
    pub extern "system" fn Java_com_starkbypass_app_StarkNativeBridge_nativeOnNetworkChanged(
        mut env: JNIEnv,
        _class: JClass,
        network_key: JString,
        display_name: JString,
        network_type: JString,
    ) {
        let key: String = env.get_string(&network_key).map(|s| s.into()).unwrap_or_default();
        let name: String = env.get_string(&display_name).map(|s| s.into()).unwrap_or_default();
        let ntype: String = env.get_string(&network_type).map(|s| s.into()).unwrap_or_default();

        if let Some(state) = shared_state() {
            if apply_network_change_if_needed(&state, &key, &name, &ntype) {
                emit_status_event();
            }
        }
    }
}

#[cfg(target_os = "android")]
pub fn protect_socket(fd: std::os::fd::RawFd) -> bool {
    android_jni::protect_socket(fd)
}

#[cfg(not(target_os = "android"))]
#[allow(dead_code)]
pub fn protect_socket(_fd: i32) -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_apply_network_change_deduplicates_same_key_and_type() {
        let tmp_dir = std::env::temp_dir().join("starkbypass_net_dedup_test");
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let db = Arc::new(Database::open(&tmp_dir.join("test.db")).expect("db open"));
        let state = AppState::new(db);

        // First transition to MegaFon applies change
        assert!(apply_network_change_if_needed(
            &state,
            "cell_25002",
            "MegaFon",
            "cellular"
        ));
        assert_eq!(state.network.read().unwrap().network_key, "cell_25002");

        // Repeated onCapabilitiesChanged for the same (key, type) is deduplicated
        assert!(!apply_network_change_if_needed(
            &state,
            "cell_25002",
            "MegaFon",
            "cellular"
        ));

        // Transition to Wi-Fi applies change
        assert!(apply_network_change_if_needed(
            &state,
            "wifi_home",
            "Wi-Fi (192.168.0.1)",
            "wifi"
        ));
        assert_eq!(state.network.read().unwrap().network_key, "wifi_home");

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_native_lib_dir_resolves_libciadpi_path() {
        set_native_lib_dir(PathBuf::from("/data/app/com.starkbypass.app/lib/arm64"));
        let resolved = ciadpi_binary_path().expect("binary path must be set");
        assert_eq!(
            resolved,
            PathBuf::from("/data/app/com.starkbypass.app/lib/arm64/libciadpi.so")
        );
    }
}
