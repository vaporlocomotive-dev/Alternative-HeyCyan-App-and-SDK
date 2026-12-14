package com.fersaiyan.cyanbridge.ui.main

import android.content.Intent
import com.fersaiyan.cyanbridge.MainActivity
import java.util.Locale

/**
 * Validates Tasker command intents delivered to [MainActivity] before they can touch
 * glasses controls, logs, or UI toasts. Extracted from [MainActivity] to keep the
 * activity within its architectural line budget and make the boundary directly testable.
 */
internal object TaskerCommandPolicy {
    const val MAX_RAW_COMMAND_CHARS = 64

    private val COMMAND_TOKEN = Regex("^[a-z0-9_]{1,32}$")

    val ALLOWED_COMMANDS: Set<String> = setOf(
        "scan",
        "connect",
        "disconnect",
        "add_listener",
        "set_time",
        "version",
        "camera",
        "video",
        "video_start",
        "video_stop",
        "record",
        "record_start",
        "record_stop",
        "bt_scan",
        "battery",
        "volume",
        "media_count",
        "data_download",
    )

    /**
     * Returns the normalized allowlisted Tasker command name, or null if the intent's
     * action, URI scheme, length, characters, or command name are outside the contract.
     */
    fun extractValidatedCommand(intent: Intent?, packageName: String): String? {
        if (intent == null) return null

        val action = intent.action
        val taskerAction = MainActivity.actionTaskerCommand(packageName)
        if (action != null && action != taskerAction && action != Intent.ACTION_MAIN) {
            return null
        }

        // Tasker commands carry no URI data; reject intents that smuggle extras alongside a URI.
        if (intent.data != null) {
            return null
        }

        val raw = intent.getStringExtra(MainActivity.EXTRA_TASKER_COMMAND) ?: return null
        if (raw.length > MAX_RAW_COMMAND_CHARS) return null

        val normalized = raw.trim().lowercase(Locale.US)
        if (!COMMAND_TOKEN.matches(normalized)) return null
        return normalized.takeIf { it in ALLOWED_COMMANDS }
    }
}
