package com.starkbypass.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.service.quicksettings.TileService
import androidx.annotation.Keep
import androidx.core.app.NotificationCompat

class StarkVpnService : VpnService() {

    internal sealed class AppFilterPlan {
        data class AllowOnly(val allowedPackages: List<String>) : AppFilterPlan()
        data class Disallow(val disallowedPackages: List<String>) : AppFilterPlan()
    }

    companion object {
        const val ACTION_START = "com.starkbypass.app.ACTION_START_VPN"
        const val ACTION_STOP = "com.starkbypass.app.ACTION_STOP_VPN"
        const val EXTRA_SPLIT_MODE = "split_mode"
        const val EXTRA_PACKAGES = "packages"
        const val EXTRA_USER_CLEARED_ALLOW = "user_cleared_allow"

        private val DEFAULT_ALLOW_PACKAGES = listOf(
            "com.google.android.youtube",
            "com.google.android.apps.youtube.music",
            "app.revanced.android.youtube",
            "org.schabi.newpipe",
            "com.discord",
            "org.telegram.messenger",
            "org.telegram.messenger.web",
            "org.thunderdog.challegram",
            "com.android.chrome",
            "org.mozilla.firefox",
            "com.yandex.browser",
            "com.brave.browser",
            "com.opera.browser",
            "com.microsoft.emmx"
        )

        /**
         * Builds the VpnService.Builder application filter while guaranteeing that `ownPackage`
         * (and thus the separate `libciadpi.so` child process sharing our UID) is ALWAYS excluded
         * from TUN in both `allow_selected` and `disallow_selected` modes.
         */
        internal fun buildAppFilterPlan(
            splitMode: String,
            packages: List<String>,
            ownPackage: String,
            userClearedAllow: Boolean,
            defaultAllowPackages: List<String> = DEFAULT_ALLOW_PACKAGES
        ): AppFilterPlan {
            val selfPkg = ownPackage.trim()
            if (splitMode == "disallow_selected") {
                val disallowed = LinkedHashSet<String>()
                if (selfPkg.isNotEmpty()) {
                    disallowed.add(selfPkg)
                }
                for (raw in packages) {
                    val pkg = raw.trim()
                    if (pkg.isNotEmpty() && pkg != selfPkg) {
                        disallowed.add(pkg)
                    }
                }
                return AppFilterPlan.Disallow(disallowed.toList())
            }

            val source = if (packages.isEmpty() && !userClearedAllow) {
                defaultAllowPackages
            } else {
                packages
            }
            val allowed = LinkedHashSet<String>()
            for (raw in source) {
                val pkg = raw.trim()
                if (pkg.isNotEmpty() && pkg != selfPkg) {
                    allowed.add(pkg)
                }
            }
            if (allowed.isEmpty()) {
                return AppFilterPlan.Disallow(if (selfPkg.isNotEmpty()) listOf(selfPkg) else emptyList())
            }
            return AppFilterPlan.AllowOnly(allowed.toList())
        }

        private const val CHANNEL_ID = "starkbypass_vpn_channel"
        private const val NOTIF_ID = 1001
        private const val PREFS_NAME = "stark_vpn_prefs"

        @Volatile
        var isRunning: Boolean = false
            private set
    }

    private var tunInterface: ParcelFileDescriptor? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    @Volatile
    private var lastNotifiedNetwork: Pair<String, String>? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopVpnTunnel()
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_START, null -> {
                val prefs = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                val splitMode = intent?.getStringExtra(EXTRA_SPLIT_MODE)
                    ?: prefs.getString(EXTRA_SPLIT_MODE, "allow_selected")
                    ?: "allow_selected"
                val packages = intent?.getStringArrayListExtra(EXTRA_PACKAGES)
                    ?: ArrayList(prefs.getStringSet(EXTRA_PACKAGES, emptySet()) ?: emptySet())
                val userClearedAllow = prefs.getBoolean(EXTRA_USER_CLEARED_ALLOW, false)

                startForegroundWithNotification()
                startVpnTunnel(splitMode, packages, userClearedAllow)
                registerNetworkObserver()
                return START_STICKY
            }
            else -> return START_NOT_STICKY
        }
    }

    private fun startForegroundWithNotification() {
        createNotificationChannel()

        val openAppIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val openPending = PendingIntent.getActivity(
            this,
            0,
            openAppIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val stopIntent = Intent(this, StarkVpnService::class.java).apply {
            action = ACTION_STOP
        }
        val stopPending = PendingIntent.getService(
            this,
            1,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val notification: Notification = NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("StarkBypass активен")
            .setSmallIcon(R.drawable.ic_tile_shield)
            .setOngoing(true)
            .setContentIntent(openPending)
            .addAction(0, "Отключить", stopPending)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .build()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIF_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIF_ID, notification)
        }
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            val channel = NotificationChannel(
                CHANNEL_ID,
                "Локальный туннель StarkBypass",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Показывает статус локального VPN-сервиса без внешних серверов"
                setShowBadge(false)
            }
            nm.createNotificationChannel(channel)
        }
    }

    private fun startVpnTunnel(splitMode: String, packages: List<String>, userClearedAllow: Boolean = false) {
        if (isRunning) {
            stopVpnTunnel(keepForeground = true)
        }

        val builder = Builder()
            .setSession("StarkBypass")
            .setMtu(1400)
            .addAddress("10.0.0.2", 32)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("10.0.0.1")
            .addAddress("fd00:1:fd00:1:fd00:1:fd00:1", 128)
            .addRoute("::", 0)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        val plan = buildAppFilterPlan(splitMode, packages, packageName, userClearedAllow)
        when (plan) {
            is AppFilterPlan.Disallow -> {
                var selfExcluded = false
                for (pkg in plan.disallowedPackages) {
                    try {
                        builder.addDisallowedApplication(pkg)
                        if (pkg == packageName) {
                            selfExcluded = true
                        }
                    } catch (e: PackageManager.NameNotFoundException) {
                        if (pkg == packageName) {
                            android.util.Log.e("StarkBypass", "Failed to exclude own package from TUN: ${e.message}")
                        }
                    }
                }
                if (!selfExcluded) {
                    android.util.Log.e("StarkBypass", "Aborting VPN start: own package was not excluded from TUN")
                    stopVpnTunnel(keepForeground = false)
                    stopSelf()
                    return
                }
            }
            is AppFilterPlan.AllowOnly -> {
                var addedCount = 0
                val addedNames = ArrayList<String>()
                for (pkg in plan.allowedPackages) {
                    if (pkg == packageName) continue
                    try {
                        builder.addAllowedApplication(pkg)
                        addedCount++
                        addedNames.add(pkg)
                    } catch (_: PackageManager.NameNotFoundException) {
                    }
                }
                android.util.Log.i("StarkBypass", "VpnService Builder [allow_selected]: added $addedCount apps: $addedNames")
                if (addedCount == 0) {
                    // Keep our own UID (including ciadpi child process) out of TUN if no allowed apps are installed
                    try {
                        builder.addDisallowedApplication(packageName)
                    } catch (e: PackageManager.NameNotFoundException) {
                        android.util.Log.e("StarkBypass", "Aborting VPN start: cannot exclude own package: ${e.message}")
                        stopVpnTunnel(keepForeground = false)
                        stopSelf()
                        return
                    }
                }
            }
        }

        val pfd = builder.establish() ?: run {
            stopVpnTunnel(keepForeground = false)
            stopSelf()
            return
        }

        val rawFd = pfd.detachFd()
        tunInterface = null
        isRunning = true
        notifyQuickSettingsTile()

        applicationInfo.nativeLibraryDir?.let { dir ->
            StarkNativeBridge.nativeSetNativeLibDir(dir)
        }
        val ok = StarkNativeBridge.nativeStartTun(this, rawFd, filesDir.absolutePath)
        if (!ok) {
            stopVpnTunnel(keepForeground = false)
            stopSelf()
            return
        }

        notifyNetworkIfChanged(force = true)
    }

    private fun stopVpnTunnel(keepForeground: Boolean = false) {
        isRunning = false
        lastNotifiedNetwork = null
        notifyQuickSettingsTile()
        unregisterNetworkObserver()
        StarkNativeBridge.nativeStopTun()
        try {
            tunInterface?.close()
        } catch (_: Exception) {
        }
        tunInterface = null
        if (!keepForeground) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                stopForeground(STOP_FOREGROUND_REMOVE)
            } else {
                @Suppress("DEPRECATION")
                stopForeground(true)
            }
        }
    }

    @Keep
    fun protectSocket(fd: Int): Boolean {
        return protect(fd)
    }

    private fun notifyQuickSettingsTile() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            try {
                TileService.requestListeningState(
                    this,
                    ComponentName(this, StarkTileService::class.java)
                )
            } catch (_: Exception) {
            }
        }
    }

    private fun notifyNetworkIfChanged(force: Boolean = false) {
        val info = NetworkHelper.getCurrentNetwork(this)
        val sig = info.networkKey to info.networkType
        if (!force && lastNotifiedNetwork == sig) {
            return
        }
        lastNotifiedNetwork = sig
        StarkNativeBridge.nativeOnNetworkChanged(
            info.networkKey,
            info.displayName,
            info.networkType
        )
    }

    private fun registerNetworkObserver() {
        if (networkCallback != null) return
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()

        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                notifyNetworkIfChanged()
            }

            override fun onCapabilitiesChanged(
                network: Network,
                networkCapabilities: NetworkCapabilities
            ) {
                notifyNetworkIfChanged()
            }

            override fun onLost(network: Network) {
                notifyNetworkIfChanged()
            }
        }
        networkCallback = cb
        try {
            cm.registerNetworkCallback(req, cb)
        } catch (_: Exception) {
        }
    }

    private fun unregisterNetworkObserver() {
        val cb = networkCallback ?: return
        networkCallback = null
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        try {
            cm.unregisterNetworkCallback(cb)
        } catch (_: Exception) {
        }
    }

    override fun onRevoke() {
        stopVpnTunnel()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopVpnTunnel()
        super.onDestroy()
    }
}
