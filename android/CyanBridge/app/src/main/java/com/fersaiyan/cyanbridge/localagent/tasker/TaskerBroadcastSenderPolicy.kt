package com.fersaiyan.cyanbridge.localagent.tasker

import android.content.BroadcastReceiver
import android.content.Context
import android.os.Build

/**
 * Verifies the sender package of exported Tasker broadcasts on Android 14+ (API 34+), where the
 * platform reports [BroadcastReceiver.getSentFromPackage]. Blocks untrusted third-party apps from
 * spoofing Tasker capture triggers while remaining compatible with imported Tasker XML profiles,
 * same-app calls, and instrumentation/Robolectric tests.
 */
object TaskerBroadcastSenderPolicy {
    const val TASKER_PACKAGE = "net.dinglisch.android.taskerm"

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
}
