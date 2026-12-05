package com.starkbypass.app

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import androidx.annotation.RequiresApi
import androidx.core.content.ContextCompat

@RequiresApi(Build.VERSION_CODES.N)
class StarkTileService : TileService() {

    override fun onTileAdded() {
        super.onTileAdded()
        syncTileState()
    }

    override fun onStartListening() {
        super.onStartListening()
        syncTileState()
    }

    override fun onClick() {
        super.onClick()
        if (StarkVpnService.isRunning) {
            setTransitionalState("Отключение...")
            val stopIntent = Intent(this, StarkVpnService::class.java).apply {
                action = StarkVpnService.ACTION_STOP
            }
            startService(stopIntent)
            updateTileUi(false)
            return
        }

        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent != null) {
            val launchIntent = Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                val pi = PendingIntent.getActivity(
                    this,
                    10,
                    launchIntent,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
                )
                startActivityAndCollapse(pi)
            } else {
                @Suppress("DEPRECATION")
                startActivityAndCollapse(launchIntent)
            }
            return
        }

        setTransitionalState("Запуск...")
        val prefs = getSharedPreferences("stark_vpn_prefs", Context.MODE_PRIVATE)
        val mode = prefs.getString(StarkVpnService.EXTRA_SPLIT_MODE, "allow_selected") ?: "allow_selected"
        val pkgs = ArrayList(prefs.getStringSet(StarkVpnService.EXTRA_PACKAGES, emptySet()) ?: emptySet())

        val startIntent = Intent(this, StarkVpnService::class.java).apply {
            action = StarkVpnService.ACTION_START
            putExtra(StarkVpnService.EXTRA_SPLIT_MODE, mode)
            putStringArrayListExtra(StarkVpnService.EXTRA_PACKAGES, pkgs)
        }
        ContextCompat.startForegroundService(this, startIntent)
        updateTileUi(true)
    }

    private fun setTransitionalState(subtitle: String) {
        val tile = qsTile ?: return
        tile.state = Tile.STATE_UNAVAILABLE
        tile.label = "StarkBypass"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = subtitle
        }
        tile.updateTile()
    }

    private fun syncTileState() {
        updateTileUi(StarkVpnService.isRunning)
    }

    private fun updateTileUi(active: Boolean) {
        val tile = qsTile ?: return
        tile.state = if (active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = "StarkBypass"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = if (active) "Подключено" else "Отключено"
        }
        tile.updateTile()
    }
}
