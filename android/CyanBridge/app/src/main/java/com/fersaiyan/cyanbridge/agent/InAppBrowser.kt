package com.fersaiyan.cyanbridge.agent

import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.browser.customtabs.CustomTabsIntent

object InAppBrowser {
    internal fun isAllowedBrowserUrl(url: String): Boolean {
        val scheme = Uri.parse(url.trim()).scheme?.lowercase()
        return scheme == "https" || scheme == "http"
    }

    fun open(context: Context, url: String) {
        val trimmed = url.trim()
        if (!isAllowedBrowserUrl(trimmed)) return
        val uri = Uri.parse(trimmed)
        runCatching {
            val customTabsIntent = CustomTabsIntent.Builder()
                .setShowTitle(true)
                .build()
            customTabsIntent.launchUrl(context, uri)
        }.getOrElse {
            val fallback = Intent(Intent.ACTION_VIEW, uri)
            context.startActivity(fallback)
        }
    }
}
