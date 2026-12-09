package com.starkbypass.app

import android.Manifest
import android.app.Activity
import android.content.ClipData
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.util.Log
import androidx.activity.result.ActivityResult
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import app.tauri.annotation.ActivityCallback
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@InvokeArg
class StartVpnArgs {
    var splitTunnelMode: String = "allow_selected"
    var packages: List<String> = emptyList()
    var userClearedAllow: Boolean = false
}

@InvokeArg
class CheckPackagesArgs {
    var packages: List<String> = emptyList()
}

@InvokeArg
class OpenUrlArgs {
    var url: String = ""
}

@InvokeArg
class ShareDiagnosticsArgs {
    var text: String = ""
    var title: String = "Логи StarkBypass"
    var fileName: String = "starkbypass-diagnostics.txt"
    var appNetworkName: String = ""
    var appNetworkType: String = ""
    var appNetworkKey: String = ""
}

@TauriPlugin
class StarkVpnPlugin(private val activity: Activity) : Plugin(activity) {

    companion object {
        private val ALLOWED_EXTERNAL_SCHEMES = setOf("https", "http", "tg")
        private const val DEFAULT_DIAG_FILE_NAME = "starkbypass-diagnostics.txt"

        internal fun isAllowedExternalUrl(rawUrl: String): Boolean {
            val trimmed = rawUrl.trim()
            if (trimmed.isEmpty() || trimmed.length > 2048) return false
            if (trimmed.any { it.isISOControl() || it.isWhitespace() }) return false
            val colonIdx = trimmed.indexOf(':')
            if (colonIdx <= 0) return false
            val scheme = trimmed.substring(0, colonIdx).lowercase(Locale.US)
            if (scheme !in ALLOWED_EXTERNAL_SCHEMES) return false
            val rest = trimmed.substring(colonIdx + 1)
            return rest.startsWith("//") && rest.length > 2
        }

        internal fun sanitizeDiagnosticsFileName(rawName: String): String {
            val cleaned = rawName
                .trim()
                .replace(Regex("[^A-Za-z0-9._-]"), "_")
                .replace(Regex("\\.{2,}"), "_")
                .replace(Regex("_+"), "_")
                .trimStart('.', '_')
                .take(96)
            if (cleaned.isBlank() || cleaned == "." || cleaned == "..") {
                return DEFAULT_DIAG_FILE_NAME
            }
            return cleaned
        }
    }

    @Command
    fun startVpn(invoke: Invoke) {
        val args = invoke.parseArgs(StartVpnArgs::class.java)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                activity,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                ActivityCompat.requestPermissions(
                    activity,
                    arrayOf(Manifest.permission.POST_NOTIFICATIONS),
                    2001
                )
            }
        }

        val prefs = activity.getSharedPreferences("stark_vpn_prefs", Context.MODE_PRIVATE)
        prefs.edit()
            .putString(StarkVpnService.EXTRA_SPLIT_MODE, args.splitTunnelMode)
            .putStringSet(StarkVpnService.EXTRA_PACKAGES, args.packages.toSet())
            .putBoolean(StarkVpnService.EXTRA_USER_CLEARED_ALLOW, args.userClearedAllow)
            .apply()

        val prepareIntent = VpnService.prepare(activity)
        if (prepareIntent != null) {
            startActivityForResult(invoke, prepareIntent, "onVpnPrepareResult")
            return
        }

        launchVpnService(args.splitTunnelMode, ArrayList(args.packages))
        val res = JSObject()
        res.put("started", true)
        invoke.resolve(res)
    }

    @ActivityCallback
    fun onVpnPrepareResult(invoke: Invoke, result: ActivityResult) {
        if (result.resultCode != Activity.RESULT_OK) {
            invoke.reject("Пользователь отклонил разрешение на создание локального VPN")
            return
        }
        val prefs = activity.getSharedPreferences("stark_vpn_prefs", Context.MODE_PRIVATE)
        val mode = prefs.getString(StarkVpnService.EXTRA_SPLIT_MODE, "allow_selected") ?: "allow_selected"
        val pkgs = ArrayList(prefs.getStringSet(StarkVpnService.EXTRA_PACKAGES, emptySet()) ?: emptySet())
        launchVpnService(mode, pkgs)

        val res = JSObject()
        res.put("started", true)
        invoke.resolve(res)
    }

    @Command
    fun stopVpn(invoke: Invoke) {
        val intent = Intent(activity, StarkVpnService::class.java).apply {
            action = StarkVpnService.ACTION_STOP
        }
        activity.startService(intent)
        val res = JSObject()
        res.put("stopped", true)
        invoke.resolve(res)
    }

    @Command
    fun getCurrentNetwork(invoke: Invoke) {
        val info = NetworkHelper.getCurrentNetwork(activity)
        val res = JSObject()
        res.put("networkKey", info.networkKey)
        res.put("displayName", info.displayName)
        res.put("networkType", info.networkType)
        invoke.resolve(res)
    }

    @Command
    fun getInstalledApps(invoke: Invoke) {
        Thread {
            try {
                val apps = AppListProvider.getLaunchableApps(activity)
                val res = JSObject()
                res.put("apps", AppListProvider.toJsArray(apps))
                invoke.resolve(res)
            } catch (e: Exception) {
                invoke.reject("Failed to query installed apps: ${e.message}")
            }
        }.start()
    }

    @Command
    fun getInstalledDefaultApps(invoke: Invoke) {
        val args = invoke.parseArgs(CheckPackagesArgs::class.java)
        Thread {
            try {
                val pm = activity.packageManager
                val arr = app.tauri.plugin.JSArray()
                for (pkg in args.packages) {
                    try {
                        val info = pm.getApplicationInfo(pkg, 0)
                        val label = pm.getApplicationLabel(info).toString().ifBlank { pkg }
                        val obj = JSObject()
                        obj.put("packageName", pkg)
                        obj.put("appLabel", label)
                        obj.put("iconBase64", "")
                        arr.put(obj)
                    } catch (_: PackageManager.NameNotFoundException) {
                    }
                }
                val res = JSObject()
                res.put("apps", arr)
                invoke.resolve(res)
            } catch (e: Exception) {
                invoke.reject("Failed to query default apps: ${e.message}")
            }
        }.start()
    }

    @Command
    fun startTgProxy(invoke: Invoke) {
        val intent = Intent(activity, TgWsProxyService::class.java).apply {
            action = TgWsProxyService.ACTION_START
        }
        ContextCompat.startForegroundService(activity, intent)
        val res = JSObject()
        res.put("started", true)
        invoke.resolve(res)
    }

    @Command
    fun stopTgProxy(invoke: Invoke) {
        val intent = Intent(activity, TgWsProxyService::class.java).apply {
            action = TgWsProxyService.ACTION_STOP
        }
        activity.startService(intent)
        val res = JSObject()
        res.put("stopped", true)
        invoke.resolve(res)
    }

    @Command
    fun openExternalUrl(invoke: Invoke) {
        val args = invoke.parseArgs(OpenUrlArgs::class.java)
        val url = args.url.trim()
        if (url.isEmpty()) {
            invoke.reject("Пустая ссылка")
            return
        }
        if (!isAllowedExternalUrl(url)) {
            invoke.reject("Недопустимая схема ссылки (разрешены только https, http и tg)")
            return
        }
        try {
            val intent = Intent(Intent.ACTION_VIEW, Uri.parse(url)).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            activity.startActivity(intent)
            val res = JSObject()
            res.put("started", true)
            invoke.resolve(res)
        } catch (e: Exception) {
            invoke.reject("Приложение для ссылки не найдено: ${e.message}")
        }
    }

    private fun buildDeviceMetadataHeader(args: ShareDiagnosticsArgs): String {
        val ts = SimpleDateFormat("yyyy-MM-dd HH:mm:ss Z", Locale.US).format(Date())
        val manufacturer = (Build.MANUFACTURER ?: "").trim()
        val brand = (Build.BRAND ?: "").trim()
        val model = (Build.MODEL ?: "").trim()
        val device = (Build.DEVICE ?: "").trim()
        val androidRelease = (Build.VERSION.RELEASE ?: "").trim()
        val sdkInt = Build.VERSION.SDK_INT

        val baseModel = if (manufacturer.isNotBlank() && !model.startsWith(manufacturer, ignoreCase = true)) {
            "$manufacturer $model".trim()
        } else {
            model.ifBlank { manufacturer }
        }
        val brandTag = if (brand.isNotBlank() &&
            !brand.equals(manufacturer, ignoreCase = true) &&
            !baseModel.contains(brand, ignoreCase = true)
        ) {
            " [$brand]"
        } else {
            ""
        }
        val deviceDesc = "$baseModel$brandTag (device=$device)"

        val netInfo = runCatching { NetworkHelper.getCurrentNetwork(activity) }.getOrNull()
        val sysType = netInfo?.networkType?.takeIf { it.isNotBlank() } ?: "unknown"
        val effectiveType = if (sysType != "unknown") sysType else args.appNetworkType.ifBlank { "unknown" }
        val humanType = when (effectiveType) {
            "cellular" -> "Мобильная сеть"
            "wifi" -> "Wi-Fi"
            "other" -> "Проводная / другая сеть"
            else -> "Нет подключения / неизвестно"
        }

        val tm = runCatching { NetworkHelper.resolveDataTelephonyManager(activity) }.getOrNull()
        val netOpName = runCatching { tm?.networkOperatorName?.trim().orEmpty() }.getOrDefault("")
        val simOpName = runCatching { tm?.simOperatorName?.trim().orEmpty() }.getOrDefault("")
        val opCode = runCatching {
            tm?.networkOperator?.trim()?.takeIf { it.isNotEmpty() }
                ?: tm?.simOperator?.trim().orEmpty()
        }.getOrDefault("")
        val rawCarrier = when {
            netOpName.isNotBlank() -> netOpName
            simOpName.isNotBlank() -> simOpName
            effectiveType == "cellular" && !netInfo?.displayName.isNullOrBlank() -> netInfo!!.displayName
            effectiveType == "cellular" && args.appNetworkName.isNotBlank() -> args.appNetworkName
            else -> "Не определён"
        }
        val carrierInfo = if (opCode.isNotBlank() && rawCarrier != "Не определён") {
            "$rawCarrier ($opCode)"
        } else if (opCode.isNotBlank()) {
            opCode
        } else {
            rawCarrier
        }
        val appNetName = args.appNetworkName.ifBlank { netInfo?.displayName ?: "—" }
        val appNetKey = args.appNetworkKey.ifBlank { netInfo?.networkKey ?: "—" }
        val appNetType = args.appNetworkType.ifBlank { sysType }
        val sysNetName = netInfo?.displayName?.takeIf { it.isNotBlank() } ?: appNetName

        Log.i(
            "StarkBypass",
            "shareDiagnostics metadata: device=$deviceDesc android=$androidRelease($sdkInt) net=$humanType($sysNetName) carrier=$carrierInfo"
        )

        return buildString {
            appendLine("=== Device & Network Info ===")
            appendLine("Timestamp: $ts")
            appendLine("Device: $deviceDesc")
            appendLine("Android: $androidRelease (SDK $sdkInt)")
            appendLine("Network Type: $humanType ($sysType / app=$appNetType)")
            appendLine("Active Network: $sysNetName | App: $appNetName ($appNetKey)")
            appendLine("Mobile Operator (Data SIM): $carrierInfo")
            appendLine("=============================")
        }
    }

    @Command
    fun shareDiagnostics(invoke: Invoke) {
        val args = invoke.parseArgs(ShareDiagnosticsArgs::class.java)
        val title = args.title.ifBlank { "Логи StarkBypass" }
        val rawName = args.fileName.ifBlank { DEFAULT_DIAG_FILE_NAME }
        val safeName = sanitizeDiagnosticsFileName(rawName)
        val fullText = buildDeviceMetadataHeader(args) + "\n" + args.text
        try {
            var fileClipData: ClipData? = null
            val sendIntent = try {
                val diagDir = File(activity.cacheDir, "diagnostics").apply { mkdirs() }
                val logFile = File(diagDir, safeName)
                logFile.writeText(fullText, Charsets.UTF_8)
                val uri = FileProvider.getUriForFile(
                    activity,
                    "${activity.packageName}.fileprovider",
                    logFile
                )
                val clip = ClipData.newRawUri(title, uri)
                fileClipData = clip
                Intent(Intent.ACTION_SEND).apply {
                    type = "text/plain"
                    putExtra(Intent.EXTRA_SUBJECT, title)
                    putExtra(Intent.EXTRA_STREAM, uri)
                    clipData = clip
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                }
            } catch (fileErr: Exception) {
                Log.w("StarkBypass", "FileProvider fallback to EXTRA_TEXT: ${fileErr.message}")
                Intent(Intent.ACTION_SEND).apply {
                    type = "text/plain"
                    putExtra(Intent.EXTRA_SUBJECT, title)
                    putExtra(Intent.EXTRA_TEXT, fullText.take(60000))
                }
            }

            val chooser = Intent.createChooser(sendIntent, title).apply {
                if (fileClipData != null) {
                    clipData = fileClipData
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                }
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            activity.startActivity(chooser)
            val res = JSObject()
            res.put("started", true)
            invoke.resolve(res)
        } catch (e: Exception) {
            invoke.reject("Не удалось поделиться логами: ${e.message}")
        }
    }

    private fun launchVpnService(mode: String, packages: ArrayList<String>) {
        val intent = Intent(activity, StarkVpnService::class.java).apply {
            action = StarkVpnService.ACTION_START
            putExtra(StarkVpnService.EXTRA_SPLIT_MODE, mode)
            putStringArrayListExtra(StarkVpnService.EXTRA_PACKAGES, packages)
        }
        ContextCompat.startForegroundService(activity, intent)
    }
}
