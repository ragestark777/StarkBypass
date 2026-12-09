mod auto_tuner;
mod byedpi;
mod commands;
mod db;
mod diagnostics;
mod doh_resolver;
mod dpi_engine;
mod jni_bridge;
mod socks5;
mod state;
mod tg_ws_proxy;
mod tls_verify;
mod tun_router;
mod warp;
mod warp_masque;

use tauri::Manager;

#[cfg(target_os = "android")]
fn android_vpn_plugin() -> tauri::plugin::TauriPlugin<tauri::Wry> {
    tauri::plugin::Builder::new("starkvpn")
        .setup(|app, api| {
            let handle = api.register_android_plugin("com.starkbypass.app", "StarkVpnPlugin")?;
            app.manage(commands::AndroidVpnPlugin(handle));
            Ok(())
        })
        .build()
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    #[cfg(target_os = "android")]
    {
        let android_layer = tracing_android::layer("StarkBypass").ok();
        if let Some(layer) = android_layer {
            use tracing_subscriber::prelude::*;
            let filter = tracing_subscriber::EnvFilter::new("info,jni=warn");
            let _ = tracing_subscriber::registry()
                .with(filter)
                .with(layer)
                .try_init();
        }
    }

    #[cfg(not(target_os = "android"))]
    {
        let _ = tracing_subscriber::fmt::try_init();
    }

    let builder = tauri::Builder::default().setup(|app| {
        let data_dir = app
            .path()
            .app_data_dir()
            .map_err(|e| std::io::Error::other(format!("app_data_dir unavailable: {e}")))?;

        let shared = jni_bridge::init_shared_state(data_dir)
            .map_err(|e| std::io::Error::other(format!("init_shared_state failed: {e}")))?;
        app.manage(shared);

        #[cfg(target_os = "android")]
        jni_bridge::set_app_handle(app.handle().clone());

        Ok(())
    });

    #[cfg(target_os = "android")]
    let builder = builder.plugin(android_vpn_plugin());

    builder
        .invoke_handler(tauri::generate_handler![
            commands::get_status,
            commands::start_vpn,
            commands::stop_vpn,
            commands::get_installed_apps,
            commands::set_split_tunnel_mode,
            commands::toggle_app_rule,
            commands::apply_app_preset,
            commands::list_strategies,
            commands::select_strategy,
            commands::save_custom_strategy,
            commands::set_doh_url,
            commands::run_auto_tune,
            commands::probe_services,
            commands::get_hybrid_config,
            commands::save_hybrid_config,
            commands::test_hybrid_socks5,
            commands::start_tg_proxy,
            commands::stop_tg_proxy,
            commands::save_tg_proxy_config,
            commands::test_tg_proxy,
            commands::open_tg_proxy_link,
            commands::set_warp_enabled,
            commands::set_warp_profile,
            commands::set_warp_discord_enabled,
            commands::set_local_only,
            commands::get_byedpi_config,
            commands::save_byedpi_params,
            commands::reset_byedpi_params,
            commands::export_byedpi_params,
            commands::import_byedpi_params,
            commands::delete_byedpi_preset,
            commands::set_quic_drop,
            commands::get_logs,
            commands::export_diagnostics,
            commands::share_diagnostics,
        ])
        .run(tauri::generate_context!())
        .expect("error while running StarkBypass");
}
