package com.fersaiyan.cyanbridge.localagent.tasker

import com.fersaiyan.cyanbridge.agent.InAppBrowser
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

@RunWith(RobolectricTestRunner::class)
class TaskerBroadcastSenderPolicyTest {
    @Test
    fun allowsTaskerOwnPackageAndLegacyNullButRejectsThirdPartyApps() {
        val own = "com.fersaiyan.cyanbridge"
        assertTrue(TaskerBroadcastSenderPolicy.isAllowedSenderPackage(null, own))
        assertTrue(TaskerBroadcastSenderPolicy.isAllowedSenderPackage("net.dinglisch.android.taskerm", own))
        assertTrue(TaskerBroadcastSenderPolicy.isAllowedSenderPackage(own, own))
        assertTrue(TaskerBroadcastSenderPolicy.isAllowedSenderPackage("$own.test", own))

        assertFalse(TaskerBroadcastSenderPolicy.isAllowedSenderPackage("com.malicious.spoof", own))
        assertFalse(TaskerBroadcastSenderPolicy.isAllowedSenderPackage("net.dinglisch.android.taskerm.fake", own))
    }

    @Test
    fun inAppBrowserAllowsOnlyHttpAndHttpsSchemes() {
        assertTrue(InAppBrowser.isAllowedBrowserUrl("https://cyanbridgelabs.com/web-subscribe?checkout_session=1"))
        assertTrue(InAppBrowser.isAllowedBrowserUrl("http://192.168.49.1/files/media.config"))
        assertFalse(InAppBrowser.isAllowedBrowserUrl("javascript:alert(1)"))
        assertFalse(InAppBrowser.isAllowedBrowserUrl("file:///data/data/com.fersaiyan.cyanbridge/shared_prefs/x.xml"))
        assertFalse(InAppBrowser.isAllowedBrowserUrl("content://com.fersaiyan.cyanbridge.fileprovider/root/x"))
        assertFalse(InAppBrowser.isAllowedBrowserUrl("intent://evil#Intent;scheme=cyanbridge;end"))
    }
}
