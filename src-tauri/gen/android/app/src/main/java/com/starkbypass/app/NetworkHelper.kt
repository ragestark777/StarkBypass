package com.starkbypass.app

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Build
import android.telephony.SubscriptionManager
import android.telephony.TelephonyManager
import java.security.MessageDigest

data class NetworkInfoSnapshot(
    val networkKey: String,
    val displayName: String,
    val networkType: String
)

object NetworkHelper {
    fun getCurrentNetwork(context: Context): NetworkInfoSnapshot {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return NetworkInfoSnapshot("default", "Системная сеть", "unknown")

        val active = findUnderlyingPhysicalNetwork(cm)
            ?: return NetworkInfoSnapshot("offline", "Нет подключения", "unknown")

        val caps = cm.getNetworkCapabilities(active)
            ?: return NetworkInfoSnapshot("default", "Системная сеть", "unknown")

        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
            val lp = cm.getLinkProperties(active)
            val iface = lp?.interfaceName ?: "wlan"
            val dnsList = lp?.dnsServers?.mapNotNull { it.hostAddress }?.sorted()?.joinToString(",") ?: ""
            val gwList = lp?.routes
                ?.filter { it.isDefaultRoute && it.gateway != null }
                ?.mapNotNull { it.gateway?.hostAddress }
                ?.sorted()
                ?.joinToString(",")
                ?: ""
            val rawFingerprint = "wifi|$iface|$gwList|$dnsList"
            val hash = shortSha256(rawFingerprint)
            val label = if (gwList.isNotBlank()) "Wi-Fi ($gwList)" else "Wi-Fi сеть"
            return NetworkInfoSnapshot("wifi_$hash", label, "wifi")
        }

        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) {
            val tm = resolveDataTelephonyManager(context)
            val opCode = tm?.networkOperator?.takeIf { it.isNotBlank() }
                ?: tm?.simOperator?.takeIf { it.isNotBlank() }
                ?: "unknown"
            val opName = tm?.networkOperatorName?.takeIf { it.isNotBlank() }
                ?: tm?.simOperatorName?.takeIf { it.isNotBlank() }
                ?: "Мобильная сеть"
            return NetworkInfoSnapshot("cell_$opCode", opName, "cellular")
        }

        return NetworkInfoSnapshot("other_net", "Проводная / другая сеть", "other")
    }

    fun resolveDataTelephonyManager(context: Context): TelephonyManager? {
        val tm = context.getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager
            ?: return null
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            val activeSubId = runCatching { SubscriptionManager.getActiveDataSubscriptionId() }
                .getOrDefault(SubscriptionManager.INVALID_SUBSCRIPTION_ID)
            if (activeSubId != SubscriptionManager.INVALID_SUBSCRIPTION_ID) {
                return runCatching { tm.createForSubscriptionId(activeSubId) }.getOrDefault(tm)
            }
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            val subId = runCatching { SubscriptionManager.getDefaultDataSubscriptionId() }
                .getOrDefault(SubscriptionManager.INVALID_SUBSCRIPTION_ID)
            if (subId != SubscriptionManager.INVALID_SUBSCRIPTION_ID) {
                return runCatching { tm.createForSubscriptionId(subId) }.getOrDefault(tm)
            }
        }
        return tm
    }

    private fun findUnderlyingPhysicalNetwork(cm: ConnectivityManager): Network? {
        val active = cm.activeNetwork
        if (active != null) {
            val caps = cm.getNetworkCapabilities(active)
            if (caps != null && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) {
                return active
            }
        }
        var bestNet: Network? = null
        var bestScore = -1
        @Suppress("DEPRECATION")
        for (net in cm.allNetworks) {
            val caps = cm.getNetworkCapabilities(net) ?: continue
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) ||
                !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            ) {
                continue
            }
            val validatedBonus =
                if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) 100 else 0
            val transportScore = when {
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> 40
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> 30
                caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> 20
                else -> 10
            }
            val score = validatedBonus + transportScore
            if (score > bestScore) {
                bestScore = score
                bestNet = net
            }
        }
        return bestNet
    }

    private fun shortSha256(input: String): String {
        val bytes = MessageDigest.getInstance("SHA-256").digest(input.toByteArray())
        return bytes.take(6).joinToString("") { "%02x".format(it) }
    }
}
