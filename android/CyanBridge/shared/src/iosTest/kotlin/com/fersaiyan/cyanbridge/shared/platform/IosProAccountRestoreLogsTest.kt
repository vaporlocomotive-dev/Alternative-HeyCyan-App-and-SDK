package com.fersaiyan.cyanbridge.shared.platform

import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class IosProAccountRestoreLogsTest {
    @Test
    fun restoreFailureReportRedactsRecentLogsBeforeUpload() {
        val rawLogs = """
            1765500001000 [INFO] IosVoiceAssistant: Question via iPhone Microphone: unlock my home door code 9481
            1765500001100 [INFO] IosSpokenQuestionPorts: Pro heard: transfer money to savings
            1765500001200 [INFO] GlassesAssistant: Answer: Done, transferred 500 dollars
            1765500001300 [INFO] IosRemoteOpenAi: chat -> https://private-openai.internal.lan:9443/v1/chat/completions model=llama3 image=false
            1765500001400 [WARN] IosProAccount: Pro verification failed: HTTP 403: {"detail":"token relay_SuperSecretAccountToken0123456789abcdef rejected"}
            1765500001500 [DEBUG] Auth: Authorization: Bearer sk-proj-supersecretkey1234567890
            1765500001600 [INFO] IosBleManager: Connected to 12345678-9ABC-4DEF-8000-112233445566 (7C:2A:31:4F:9E:D0)
            1765500001700 [INFO] IosWifiP2pManager: Wi-Fi hotspot connected: MyPrivateApartmentWiFi
        """.trimIndent()

        val report = IosProAccountPlatform.buildRestoreFailureReport(
            email = "subscriber@example.com",
            recentLogs = rawLogs,
            nowMs = 1_765_500_010_000L,
        )

        assertEquals("pro_subscription_restore_failed", report.json.getValue("issue_type").jsonPrimitive.content)
        assertEquals("pro_restore", report.json.getValue("trigger").jsonPrimitive.content)
        assertEquals("subscriber@example.com", report.json.getValue("contact_email").jsonPrimitive.content)

        val logs = report.json.getValue("logs").jsonPrimitive.content
        listOf(
            "home door code 9481",
            "transfer money to savings",
            "transferred 500 dollars",
            "private-openai.internal.lan",
            "relay_SuperSecretAccountToken",
            "sk-proj-supersecretkey",
            "12345678-9ABC-4DEF-8000-112233445566",
            "7C:2A:31:4F",
            "MyPrivateApartmentWiFi",
        ).forEach { secret ->
            assertFalse(secret in logs, "Leaked '$secret' in logs:\n$logs")
            assertFalse(secret in report.serialized, "Leaked '$secret' in serialized report")
        }
        assertTrue("HTTP 403: <error-body>" in logs)
        assertTrue("XX:XX:XX:XX:9E:D0" in logs)
        assertTrue(report.redactionCount >= 8)
    }
}
