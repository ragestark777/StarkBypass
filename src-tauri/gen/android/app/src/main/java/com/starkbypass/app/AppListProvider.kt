package com.starkbypass.app

import android.content.Context
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.Drawable
import android.util.Base64
import app.tauri.plugin.JSArray
import app.tauri.plugin.JSObject
import java.io.ByteArrayOutputStream

object AppListProvider {
    @Volatile
    private var cachedApps: List<AppEntry>? = null

    data class AppEntry(
        val packageName: String,
        val appLabel: String,
        val iconBase64: String
    )

    fun getLaunchableApps(context: Context, forceRefresh: Boolean = false): List<AppEntry> {
        if (!forceRefresh) {
            cachedApps?.let { return it }
        }

        val pm = context.packageManager
        val selfPkg = context.packageName
        val installed = pm.getInstalledApplications(PackageManager.GET_META_DATA)
        val out = ArrayList<AppEntry>(64)

        for (appInfo in installed) {
            val pkg = appInfo.packageName
            if (pkg == selfPkg) continue
            if (pm.getLaunchIntentForPackage(pkg) == null) continue

            val label = try {
                pm.getApplicationLabel(appInfo).toString().ifBlank { pkg }
            } catch (_: Exception) {
                pkg
            }

            val iconB64 = try {
                val drawable = pm.getApplicationIcon(appInfo)
                drawableToBase64(drawable)
            } catch (_: Exception) {
                ""
            }

            out.add(AppEntry(pkg, label, iconB64))
        }

        out.sortBy { it.appLabel.lowercase() }
        cachedApps = out
        return out
    }

    fun toJsArray(apps: List<AppEntry>): JSArray {
        val arr = JSArray()
        for (app in apps) {
            val obj = JSObject()
            obj.put("packageName", app.packageName)
            obj.put("appLabel", app.appLabel)
            obj.put("iconBase64", app.iconBase64)
            arr.put(obj)
        }
        return arr
    }

    private fun drawableToBase64(drawable: Drawable): String {
        val size = 48
        val bitmap = Bitmap.createBitmap(size, size, Bitmap.Config.ARGB_8888)
        val canvas = Canvas(bitmap)
        drawable.setBounds(0, 0, size, size)
        drawable.draw(canvas)

        val baos = ByteArrayOutputStream()
        bitmap.compress(Bitmap.CompressFormat.PNG, 85, baos)
        bitmap.recycle()
        val encoded = Base64.encodeToString(baos.toByteArray(), Base64.NO_WRAP)
        return "data:image/png;base64,$encoded"
    }
}
