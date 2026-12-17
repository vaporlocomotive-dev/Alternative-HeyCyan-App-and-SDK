package com.fersaiyan.cyanbridge.ui.main

import android.content.Context
import android.content.Intent
import com.fersaiyan.cyanbridge.MainActivity
import java.security.SecureRandom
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

/**
 * Authenticates in-process control intents delivered to exported [MainActivity] so third-party
 * apps cannot trigger glasses camera capture or voice questions via raw extras.
 */
internal object InternalMainIntentPolicy {
    const val EXTRA_INTERNAL_NONCE = "com.fersaiyan.cyanbridge.internal.META_IMAGE_NONCE"

    private val processNonce: String = ByteArray(16).also(SecureRandom()::nextBytes)
        .joinToString("") { "%02x".format(it) }

    fun createMetaImageQuestionIntent(context: Context): Intent =
        Intent(context, MainActivity::class.java).apply {
            putExtra(MainActivity.EXTRA_START_META_IMAGE_QUESTION, true)
            putExtra(EXTRA_INTERNAL_NONCE, processNonce)
            addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        }

    fun consumeAuthorizedMetaImageQuestion(intent: Intent?): Boolean {
        if (intent == null || !intent.getBooleanExtra(MainActivity.EXTRA_START_META_IMAGE_QUESTION, false)) {
            return false
        }
        val token = intent.getStringExtra(EXTRA_INTERNAL_NONCE)
        intent.removeExtra(MainActivity.EXTRA_START_META_IMAGE_QUESTION)
        intent.removeExtra(EXTRA_INTERNAL_NONCE)
        return token != null && java.security.MessageDigest.isEqual(
            token.toByteArray(Charsets.UTF_8),
            processNonce.toByteArray(Charsets.UTF_8),
        )
    }
}
