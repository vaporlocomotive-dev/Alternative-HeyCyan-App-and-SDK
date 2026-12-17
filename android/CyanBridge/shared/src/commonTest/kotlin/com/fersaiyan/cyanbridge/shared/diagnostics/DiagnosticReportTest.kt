package com.fersaiyan.cyanbridge.shared.diagnostics

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class DiagnosticReportTest {

    @Test
    fun redactionRemovesPersonalDataAndSecrets() {
        // input -> text that must be gone, text that must remain
        val cases = listOf(
            Triple("contact akio+ci@cyanbridgelabs.com now", "akio", "<email>"),
            Triple("Authorization: Bearer relay_AbCdEf0123456789AbCdEf0123456789AbCdEf0123", "relay_AbCd", "<redacted>"),
            Triple("key sk-proj-abcdefghijklmnop1234 used", "sk-proj", "<api-key>"),
            Triple("client AR|1057183300587462|77e92a3d9f02778279c80f220a2d81a2", "77e92a3d", "<client-token>"),
            Triple("GET https://relay.example/v1/x?api_key=AIzaSyB123&q=hello ok", "hello", "https://relay.example/v1/x?<query>"),
            Triple("User transcription: what is on my desk", "my desk", "transcription: <"),
            Triple("""answer="Those are yellow socks" done""", "yellow", "answer=<22 chars>"),
            Triple("connect to 7C:2A:31:4F:9E:D0 failed", "7C:2A:31:4F", "XX:XX:XX:XX:9E:D0"),
            Triple("password=hunter22 retry", "hunter22", "password=<redacted>"),
        )
        cases.forEach { (input, gone, kept) ->
            val out = DiagnosticRedactor.redact(input)
            assertFalse(gone in out.text, "'$gone' left in '${out.text}'")
            assertTrue(kept in out.text, "'$kept' missing in '${out.text}'")
            assertTrue(out.count > 0)
        }
        // Facts that support needs stay untouched.
        val facts = "P2P group formed owner_ip=192.168.49.1 flow=ADAPTIVE fw=1.0.182.20 sha=68906f738fba30621b138ed4e2400e2b"
        assertEquals(facts, DiagnosticRedactor.redactText(facts))
    }

    @Test
    fun redactionCoversIosRestoreLogSurfaceWithoutExposingPromptsKeysUrlsErrorsOrIdentifiers() {
        val rawLogs = """
            1765500001000 [INFO] IosVoiceAssistant: Question via iPhone Microphone: what is my vault passphrase
            1765500001100 [INFO] IosVoiceAssistant: Question via the glasses over Bluetooth: (silence)
            1765500001200 [INFO] IosVoiceAssistant: Partial #2 +340 ms: read my bank balance aloud
            1765500001300 [INFO] GlassesAssistant: SMART: camera for "what does this prescription bottle say" (photo with every question)
            1765500001400 [INFO] IosSpokenQuestionPorts: [search] "private merger announcement": answered with the phone's weather
            1765500001500 [INFO] IosSpokenQuestionPorts: Pro heard: tell me my medical test results
            1765500001600 [INFO] IosSpokenQuestionPorts: On-device voice from the transcript: summarize my confidential meeting
            1765500001700 [INFO] IosSpokenQuestionPorts: Pro voice reply in 412 ms (58 chars): Your test result is negative and your account code is 8842
            1765500001800 [INFO] GlassesAssistant: Answer: Your private note has been saved to the vault
            1765500001900 [INFO] IosSpeech: start (foreground): Your test result is negative and your ac
            1765500002000 [INFO] IosWalkingAid: Walking Aid frame described by the AI provider: Badge reads Jane Doe employee 44910
            1765500002100 [INFO] IosStatusPresence: Notification (msg-9): Bank Alert - Wire transfer of 5000 approved
            1765500002200 [INFO] IosRemoteOpenAi: chat -> https://llm-gateway.corp-internal.example:8443/v1/chat/completions model=qwen2.5 image=false
            1765500002300 [WARN] IosRemoteOpenAi: Unreachable https://admin:s3cr3tPass@my-vllm.tail99.ts.net/v1/models base_url=https://my-vllm.tail99.ts.net/v1
            1765500002400 [WARN] IosProAccount: Pro verification failed: HTTP 401: {"error":"invalid_token","detail":"Bearer relay_SecretTokenValue01234567890123456789","echo":"secret body"}
            1765500002500 [WARN] IosRemoteOpenAi: Remote server HTTP 500: {"upstream_error":"prompt=my secret prompt","key":"sk-live-1234567890abcdefghij"}
            1765500002600 [DEBUG] Http: Authorization: Basic dXNlcjpzdXBlclNlY3JldFBhc3N3b3Jk Cookie: session=abc123xyz; theme=dark X-Relay-Ticket: ticket_9876543210abcdef hf_AbCdEfGhIjKlMnOpQrStUvWxYz012345
            1765500002700 [INFO] IosBleManager: Connected to A1B2C3D4-E5F6-4711-8899-AABBCCDDEEFF override_7C_2A_31_4F_9E_D0 gatt=0000fee0-0000-1000-8000-00805f9b34fb
            1765500002800 [INFO] IosWifiP2pManager: Preparing to join Wi-Fi hotspot: AkioHome5G_Private
            1765500002850 [INFO] IosWifiP2pManager: Wi-Fi hotspot connected: MyPrivateApartmentWiFi
            1765500002900 [INFO] IosHeyCyanGlasses: Glasses announced hotspot HeyCyan_AP_9921 ssid="OfficeCorpWiFi"
            1765500003000 [WARN] IosHeyCyanGlasses: iOS did not join HeyCyan_AP_9921: association timed out
        """.trimIndent()

        val report = DiagnosticReportComposer.compose(
            DiagnosticReportInput(
                trigger = DiagnosticTrigger.PRO_RESTORE,
                issueType = "pro_subscription_restore_failed",
                description = "iOS user tried to restore an existing Pro subscription, but no active subscription was found after email verification.",
                userNote = null,
                contactEmail = "user@example.com",
                requestMetadata = "Pro recovery failed for the verified contact email",
                appVersion = "2.6.1",
                versionCode = 43,
                buildType = "release",
                header = linkedMapOf("app" to mapOf("platform" to "iOS")),
                extraDiagnostics = "Local active=false plan=none provider=server_verified",
                events = emptyList(),
                eventWindowMs = 60_000L,
                lastExit = null,
                logcat = rawLogs,
                createdAtMs = 1_765_500_005_000L,
                destination = "cyanbridge.vercel.app",
            ),
        )

        val logs = report.json.getValue("logs").jsonPrimitive.content
        val forbidden = listOf(
            "vault passphrase",
            "bank balance",
            "prescription bottle",
            "private merger",
            "medical test results",
            "confidential meeting",
            "account code is 8842",
            "private note has been saved",
            "Your test result is negative",
            "Jane Doe",
            "Wire transfer",
            "llm-gateway.corp-internal.example",
            "my-vllm.tail99.ts.net",
            "s3cr3tPass",
            "relay_SecretTokenValue",
            "secret body",
            "my secret prompt",
            "sk-live-1234567890abcdefghij",
            "dXNlcjpzdXBlclNlY3JldFBhc3N3b3Jk",
            "abc123xyz",
            "ticket_9876543210abcdef",
            "hf_AbCdEfGhIjKlMnOpQrStUvWxYz012345",
            "A1B2C3D4-E5F6-4711-8899-AABBCCDDEEFF",
            "7C_2A_31_4F",
            "AkioHome5G_Private",
            "MyPrivateApartmentWiFi",
            "HeyCyan_AP_9921",
            "OfficeCorpWiFi",
        )
        forbidden.forEach { secret ->
            assertFalse(secret in logs, "Leaked '$secret' in redacted logs:\n$logs")
            assertFalse(secret in report.serialized, "Leaked '$secret' in serialized payload")
        }
        // Useful diagnostic signals remain intact.
        assertTrue("(silence)" in logs)
        assertTrue("HTTP 401: <error-body>" in logs)
        assertTrue("Remote server HTTP 500: <error-body>" in logs)
        assertTrue("<openai-url>" in logs)
        assertTrue("XX:XX:XX:XX:9E:D0" in logs)
        assertTrue("0000fee0-0000-1000-8000-00805f9b34fb" in logs, "standard BLE SIG service UUID kept")
        assertEquals("pro_restore", report.json.getValue("trigger").jsonPrimitive.content)
        assertEquals("user@example.com", report.json.getValue("contact_email").jsonPrimitive.content)
    }

    @Test
    fun aNoisySubsystemCannotEvictTheOthers() {
        var now = 0L
        val log = DiagnosticEventLog(maxTotal = 50, perSubsystemCap = 20, foldWindowMs = 0, clock = { now })
        log.record(DiagnosticSubsystem.BLE, DiagnosticLevel.INFO, "glasses connected")
        log.record(DiagnosticSubsystem.SYNC, DiagnosticLevel.ERROR, "sync failed")
        log.record(DiagnosticSubsystem.META_DAT, DiagnosticLevel.ERROR, "registration failed")
        repeat(1_000) { now += 10; log.record(DiagnosticSubsystem.META_DAT, DiagnosticLevel.INFO, "stream frame $it") }
        repeat(30) { now += 10; log.record(DiagnosticSubsystem.QUESTION, DiagnosticLevel.INFO, "route $it") }

        val events = log.snapshot()
        val bySubsystem = events.groupBy { it.subsystem }
        assertTrue(events.size <= 50)
        assertEquals(20, bySubsystem.getValue(DiagnosticSubsystem.META_DAT).size)
        assertTrue(bySubsystem.getValue(DiagnosticSubsystem.META_DAT).any { it.level == DiagnosticLevel.ERROR }, "DAT's own error survives its flood")
        assertEquals("glasses connected", bySubsystem.getValue(DiagnosticSubsystem.BLE).single().message)
        assertEquals("sync failed", bySubsystem.getValue(DiagnosticSubsystem.SYNC).single().message)
        assertEquals("route 29", bySubsystem.getValue(DiagnosticSubsystem.QUESTION).last().message)
        assertEquals(events.map { it.seq }.sorted(), events.map { it.seq }, "oldest first")

        // Identical consecutive events fold into one with a repeat count.
        val folding = DiagnosticEventLog(clock = { now })
        repeat(5) { folding.record(DiagnosticSubsystem.BLE, DiagnosticLevel.INFO, "auto-pair skipped") }
        assertEquals(4, folding.snapshot().single().repeats)
    }

    @Test
    fun reportKeepsLegacyFieldsAddsStructuredOnesAndStaysBounded() {
        val events = (1..700).map { i ->
            DiagnosticEvent(i.toLong(), 1_000L * i, DiagnosticSubsystem.META_DAT, DiagnosticLevel.INFO, "x".repeat(300), mapOf("k" to "v".repeat(200)))
        } + DiagnosticEvent(701, 800_000, DiagnosticSubsystem.SYNC, DiagnosticLevel.ERROR, "sync failed", stack = "java.io.IOException: reset")
        val report = DiagnosticReportComposer.compose(
            DiagnosticReportInput(
                trigger = DiagnosticTrigger.VOLUNTARY,
                issueType = "Other/General",
                description = "",
                userNote = "Sync stopped, mail me at someone@example.com",
                contactEmail = "someone@example.com",
                requestMetadata = null,
                appVersion = "2.3.0",
                versionCode = 31,
                buildType = "release",
                header = linkedMapOf("glasses" to mapOf("family" to "HEY_CYAN", "address" to "7C:2A:31:4F:9E:D0")),
                extraDiagnostics = "Automation diagnostics:\n- Feature enabled: false",
                events = events,
                eventWindowMs = 30 * 60_000L,
                lastExit = DiagnosticLastExit(pid = 42, reason = "CRASH", timeMs = 5_000, stack = "java.lang.IllegalStateException: boom"),
                logcat = "11-17 10:00:00.000  42  42 I AIHijack: Spoken decision route=ANSWER\n".repeat(5_000),
                createdAtMs = 900_000,
                destination = "cyanbridgelabs.com",
            ),
        )
        val json = report.json
        listOf("issue_type", "description", "logs", "device_info", "app_version", "contact_email", "report_version",
            "trigger", "user_note", "app_build", "header", "events", "event_window_ms", "last_exit", "redaction").forEach {
            assertTrue(it in json, "missing $it")
        }
        assertEquals(2, json.getValue("report_version").jsonPrimitive.int)
        assertEquals("voluntary", json.getValue("trigger").jsonPrimitive.content)
        assertEquals("someone@example.com", json.getValue("contact_email").jsonPrimitive.content)
        assertFalse("someone@example.com" in json.getValue("user_note").jsonPrimitive.content)
        assertFalse("someone@example.com" in json.getValue("logs").jsonPrimitive.content)
        assertTrue(json.getValue("logs").jsonPrimitive.content.length <= DiagnosticReportComposer.MAX_LOGS)
        assertTrue(json.getValue("device_info").jsonPrimitive.content.length <= DiagnosticReportComposer.MAX_DEVICE_INFO)
        assertTrue("XX:XX:XX:XX:9E:D0" in (json.getValue("header").jsonObject.getValue("glasses") as JsonObject).toString())
        val sent = json.getValue("events").jsonArray
        assertTrue(sent.size <= DiagnosticReportComposer.MAX_EVENTS)
        assertTrue(sent.toString().length <= DiagnosticReportComposer.MAX_EVENTS_JSON + 10_000)
        assertTrue((sent as JsonArray).any { it.jsonObject.getValue("m").jsonPrimitive.content == "sync failed" }, "errors are kept")
        assertEquals("CRASH", json.getValue("last_exit").jsonObject.getValue("reason").jsonPrimitive.content)
        assertTrue(report.serialized.length < 260_000, "payload ${report.serialized.length}")
        assertTrue(report.preview.startsWith("Sent to CyanBridge support (cyanbridgelabs.com)"))
        assertTrue("Your note: Sync stopped" in report.preview)
    }

    @Test
    fun redactorStripsReminderDueContent() {
        val redacted = DiagnosticRedactor.redactText("IosPlugins: Reminder due: Pick up prescription at 5pm")
        assertFalse("prescription" in redacted)
        assertTrue("Reminder due: <27 chars>" in redacted)
    }

    @Test
    fun redactorStripsWebSocketUserinfoAndQueryTokens() {
        val line = "Connecting wss://alice:s3cr3t@relay.example.com/ws?access_token=topsecret123&foo=bar"
        val redacted = DiagnosticRedactor.redactText(line)
        assertFalse("s3cr3t" in redacted)
        assertFalse("topsecret123" in redacted)
        assertTrue("wss://<redacted>@relay.example.com/ws?<query>" in redacted)
    }
}
