package com.fersaiyan.cyanbridge.localagent.tasker

import com.fersaiyan.cyanbridge.agent.InAppBrowser
import org.junit.Assert.assertEquals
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
    fun preApi34PayloadBoundsPackageNameTimestampAndRateLimitGuardsWork() {
        TaskerBroadcastSenderPolicy.resetRateLimitsForTest()
        assertTrue(TaskerBroadcastSenderPolicy.allowRateLimited("auto_diary", minIntervalMs = 2_000L, nowMs = 10_000L))
        assertFalse(TaskerBroadcastSenderPolicy.allowRateLimited("auto_diary", minIntervalMs = 2_000L, nowMs = 11_000L))
        assertTrue(TaskerBroadcastSenderPolicy.allowRateLimited("auto_diary", minIntervalMs = 2_000L, nowMs = 12_500L))

        assertTrue(TaskerBroadcastSenderPolicy.isAcceptableJsonPayload("""{"package_name":"com.example.app"}"""))
        assertFalse(TaskerBroadcastSenderPolicy.isAcceptableJsonPayload("not json"))
        assertFalse(TaskerBroadcastSenderPolicy.isAcceptableJsonPayload("{" + "a".repeat(TaskerBroadcastSenderPolicy.MAX_BROADCAST_PAYLOAD_CHARS) + "}"))

        assertTrue(TaskerBroadcastSenderPolicy.isValidAndroidPackageName("com.example.app_1"))
        assertFalse(TaskerBroadcastSenderPolicy.isValidAndroidPackageName("../etc/passwd"))
        assertFalse(TaskerBroadcastSenderPolicy.isValidAndroidPackageName("singleword"))
        assertFalse(TaskerBroadcastSenderPolicy.isValidAndroidPackageName("com.bad\nname"))

        val now = 1_700_000_000_000L
        assertEquals(now - 5_000L, TaskerBroadcastSenderPolicy.sanitizeTimestampMs(now - 5_000L, nowMs = now))
        assertEquals(now, TaskerBroadcastSenderPolicy.sanitizeTimestampMs(Long.MAX_VALUE, nowMs = now))
        assertEquals(now, TaskerBroadcastSenderPolicy.sanitizeTimestampMs(1L, nowMs = now))

        assertEquals("hello\n\tworld", TaskerBroadcastSenderPolicy.sanitizeControlChars("he\u0000llo\r\n\twor\u001bld\u007f"))
    }

    @Test
    fun observationParserCapsNodesAndRejectsOversizedJson() {
        val manyNodes = (0 until 500).joinToString(",") { """{"text":"n$it"}""" }
        val obs = TaskerAgentContract.observationFromJson("""{"package_name":"com.example.app","nodes":[$manyNodes]}""")
        assertEquals(TaskerAgentContract.MAX_OBSERVATION_NODES, obs.screenSnapshot?.nodes?.size)

        val huge = "{\"text_summary\":\"" + "x".repeat(TaskerAgentContract.MAX_OBSERVATION_JSON_CHARS + 10) + "\"}"
        var threw = false
        try {
            TaskerAgentContract.observationFromJson(huge)
        } catch (_: IllegalArgumentException) {
            threw = true
        }
        assertTrue(threw)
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
