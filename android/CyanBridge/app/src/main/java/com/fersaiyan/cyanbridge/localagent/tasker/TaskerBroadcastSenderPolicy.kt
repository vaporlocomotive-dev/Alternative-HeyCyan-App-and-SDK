package com.fersaiyan.cyanbridge.localagent.tasker

import android.content.BroadcastReceiver
import android.content.Context
import android.os.Build
import android.os.SystemClock
import java.util.concurrent.ConcurrentHashMap

/**
 * Verifies the sender package of exported Tasker broadcasts on Android 14+ (API 34+), where the
 * platform reports [BroadcastReceiver.getSentFromPackage], and provides pre-API-34 defense-in-depth
 * (payload size/format bounds, package-name validation, and per-receiver rate limiting).
 */
object TaskerBroadcastSenderPolicy {
    const val TASKER_PACKAGE = "net.dinglisch.android.taskerm"
    const val MAX_BROADCAST_PAYLOAD_CHARS = 128 * 1024
    const val MAX_PACKAGE_NAME_LENGTH = 255
    const val DEFAULT_MIN_INTERVAL_MS = 2_000L
    const val MAX_CLOCK_SKEW_MS = 24L * 60L * 60L * 1000L

    private val PACKAGE_NAME_PATTERN = Regex("^[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z][a-zA-Z0-9_]*)+$")
    private val lastAcceptedAtMs = ConcurrentHashMap<String, Long>()

    fun isAllowedSender(receiver: BroadcastReceiver, context: Context): Boolean {
        val sentFrom = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            runCatching { receiver.sentFromPackage }.getOrNull()
        } else {
            null
        }
        return isAllowedSenderPackage(sentFrom, context.packageName)
    }

    internal fun isAllowedSenderPackage(sentFromPackage: String?, ownPackageName: String): Boolean {
        val sender = sentFromPackage?.trim()?.takeIf { it.isNotEmpty() } ?: return true
        return sender == TASKER_PACKAGE ||
            sender == ownPackageName ||
            sender == "$ownPackageName.test"
    }

    /**
     * Enforces a minimum interval between accepted broadcasts for [channelKey] to mitigate
     * broadcast flooding from untrusted apps on Android < 14 (pre-API-34).
     */
    fun allowRateLimited(
        channelKey: String,
        minIntervalMs: Long = DEFAULT_MIN_INTERVAL_MS,
        nowMs: Long = SystemClock.elapsedRealtime(),
    ): Boolean {
        var accepted = false
        lastAcceptedAtMs.compute(channelKey) { _, previous ->
            if (previous == null || nowMs - previous >= minIntervalMs || nowMs < previous) {
                accepted = true
                nowMs
            } else {
                previous
            }
        }
        return accepted
    }

    internal fun resetRateLimitsForTest() {
        lastAcceptedAtMs.clear()
    }

    /** Validates a broadcast JSON payload before parsing (non-blank, bounded size, JSON object framing). */
    fun isAcceptableJsonPayload(payload: String?, maxChars: Int = MAX_BROADCAST_PAYLOAD_CHARS): Boolean {
        val trimmed = payload?.trim() ?: return false
        if (trimmed.isEmpty() || trimmed.length > maxChars) return false
        return trimmed.startsWith("{") && trimmed.endsWith("}")
    }

    /** True only for syntactically valid Android application package names without control/path characters. */
    fun isValidAndroidPackageName(packageName: String?): Boolean {
        val trimmed = packageName?.trim() ?: return false
        if (trimmed.isEmpty() || trimmed.length > MAX_PACKAGE_NAME_LENGTH) return false
        return PACKAGE_NAME_PATTERN.matches(trimmed)
    }

    /** Clamps observation timestamps within [MAX_CLOCK_SKEW_MS] of [nowMs], falling back to [nowMs]. */
    fun sanitizeTimestampMs(rawMs: Long, nowMs: Long = System.currentTimeMillis()): Long {
        if (rawMs <= 0L) return nowMs
        val delta = kotlin.math.abs(nowMs - rawMs)
        return if (delta <= MAX_CLOCK_SKEW_MS) rawMs else nowMs
    }

    /** Strips NUL and non-whitespace C0/DEL control characters from untrusted broadcast strings. */
    fun sanitizeControlChars(raw: String): String = buildString(raw.length) {
        for (ch in raw) {
            if (ch == '\n' || ch == '\t' || (ch.code >= 0x20 && ch.code != 0x7F)) {
                append(ch)
            }
        }
    }
}
