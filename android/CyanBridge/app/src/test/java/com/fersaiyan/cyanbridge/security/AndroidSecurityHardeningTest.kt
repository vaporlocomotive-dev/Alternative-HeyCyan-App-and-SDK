package com.fersaiyan.cyanbridge.security

import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.test.core.app.ApplicationProvider
import com.fersaiyan.cyanbridge.MainActivity
import com.fersaiyan.cyanbridge.agent.ProSubscriptionActivity
import com.fersaiyan.cyanbridge.agent.ProSubscriptionDestination
import com.fersaiyan.cyanbridge.ai.search.WebSearchEngine
import com.fersaiyan.cyanbridge.ai.search.WebSearchUrlPolicy
import com.fersaiyan.cyanbridge.devices.eyevue.EyevueManager
import com.fersaiyan.cyanbridge.devices.eyevue.EyevueMediaSync
import com.fersaiyan.cyanbridge.devices.eyevue.EyevueWifiTransport
import com.fersaiyan.cyanbridge.devices.tunebuds.TuneBudsLocalHotspot
import com.fersaiyan.cyanbridge.devices.tunebuds.TuneBudsManager
import com.fersaiyan.cyanbridge.devices.tunebuds.TuneBudsMediaSync
import com.fersaiyan.cyanbridge.localagent.memory.LocalAgentMemoryStore
import com.fersaiyan.cyanbridge.media.VendorAlbumDownloader
import com.fersaiyan.cyanbridge.media.sync.HeyCyanHotspotSync
import com.fersaiyan.cyanbridge.plugins.mentra.MiniappHttpSecurityPolicy
import com.fersaiyan.cyanbridge.ui.debug.DebugLogSupport
import com.fersaiyan.cyanbridge.ui.main.TaskerCommandPolicy
import com.fersaiyan.cyanbridge.ui.nav.AppRoute
import java.io.File
import java.net.InetAddress
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class AndroidSecurityHardeningTest {
    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun fileProviderPathsDoNotExposeRootDirectories() {
        val xml = File("src/main/res/xml/file_paths.xml").readText()
        assertFalse("file_paths.xml must not expose path=\".\"", Regex("""path="\."""").containsMatchIn(xml))
        assertFalse("file_paths.xml must not expose path=\"/\"", Regex("""path="/"""").containsMatchIn(xml))
        for (expected in listOf("DCIM/", "debug-logs/", "image-questions/", "tasker-downloads/", "tasker/", "oral_lesion/", "oral_lesion_export/")) {
            assertTrue("Expected scoped path $expected in file_paths.xml", xml.contains(expected))
        }
    }

    @Test
    fun routeTrampolineDropsUntrustedCallerExtrasAndPreservesDeepLinkUri() {
        val uri = Uri.parse("fersaiyan://pro-sub/restore")
        val untrusted = Intent(Intent.ACTION_VIEW, uri).apply {
            putExtra(ProSubscriptionDestination.EXTRA_FROM_WEB_CALLBACK, true)
            putExtra(ProSubscriptionDestination.EXTRA_CALLBACK_MESSAGE, "spoofed")
            putExtra(MainActivity.EXTRA_TASKER_COMMAND, "camera")
            putExtra(MainActivity.EXTRA_START_META_IMAGE_QUESTION, true)
            putExtra(MainActivity.EXTRA_DEBUG_GLASSES_EVENT, "wake")
        }
        val controller = Robolectric.buildActivity(ProSubscriptionActivity::class.java, untrusted)
        val forwarded = controller.get().forward(untrusted)

        assertEquals(uri, forwarded.data)
        assertEquals(AppRoute.PRO_SUBSCRIPTION.name, forwarded.getStringExtra(AppRoute.EXTRA_ROUTE))
        assertFalse(forwarded.hasExtra(ProSubscriptionDestination.EXTRA_FROM_WEB_CALLBACK))
        assertFalse(forwarded.hasExtra(ProSubscriptionDestination.EXTRA_CALLBACK_MESSAGE))
        assertFalse(forwarded.hasExtra(MainActivity.EXTRA_TASKER_COMMAND))
        assertFalse(forwarded.hasExtra(MainActivity.EXTRA_START_META_IMAGE_QUESTION))
        assertFalse(forwarded.hasExtra(MainActivity.EXTRA_DEBUG_GLASSES_EVENT))
    }

    @Test
    fun heyCyanHotspotSyncRejectsPathTraversalFilenames() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val sync = HeyCyanHotspotSync(context)

        assertNotNull(sync.mediaFile("http://192.168.31.1/files/20260101.jpg", "20260101.jpg"))
        assertNull(sync.mediaFile("http://192.168.31.1/files/x", "../../../shared_prefs/evil.jpg"))
        assertNull(sync.mediaFile("http://192.168.31.1/files/x", "sub/evil.jpg"))
        assertNull(sync.mediaFile("http://192.168.31.1/files/x", "sub\\evil.jpg"))
        assertNull(sync.mediaFile("http://192.168.31.1/files/x", "..jpg"))
        assertNull(sync.mediaFile("http://192.168.31.1/files/x", "bad\u0000.jpg"))
    }

    @Test
    fun vendorAlbumDownloaderRejectsUnsafeFilenamesAndSchemes() = runBlocking {
        val downloader = VendorAlbumDownloader(tempFolder.root, "test")

        val badScheme = downloader.download("file:///etc/passwd", "photo.jpg")
        assertFalse(badScheme.isSuccess)

        val dotDot = downloader.download("http://192.168.31.1/files/x", "..")
        assertFalse(dotDot.isSuccess)
        assertTrue(tempFolder.root.exists())

        val badName = downloader.download("http://192.168.31.1/files/x", "foo..bar.jpg")
        assertFalse(badName.isSuccess)
    }

    @Test
    fun tuneBudsAndEyevueManifestParsersRejectPathTraversal() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val tuneBuds = TuneBudsMediaSync(TuneBudsManager.getInstance(context), TuneBudsLocalHotspot(context), tempFolder.root)
        val tbItems = tuneBuds.parseManifest("ok.jpg\n../escape.jpg\nsub/../escape2.jpg\n..\\escape3.jpg\nfoo..bar.jpg")
        assertEquals(listOf("ok.jpg"), tbItems.map { it.fileName })

        val eyevue = EyevueMediaSync(EyevueManager.getInstance(context), EyevueWifiTransport(context), tempFolder.root)
        val evXml = """
            <LIST>
                <File><NAME>DCIM/100HUNTI/good.jpg</NAME><SIZE>123</SIZE></File>
                <File><NAME>DCIM/../../evil.jpg</NAME><SIZE>123</SIZE></File>
                <File><NAME>DCIM/foo..bar.jpg</NAME><SIZE>123</SIZE></File>
            </LIST>
        """.trimIndent()
        val evItems = eyevue.parseXmlManifest(evXml)
        assertEquals(listOf("good.jpg"), evItems.map { it.fileName })
    }

    @Test
    fun webSearchUrlPolicyRestrictsMainFrameAndSubresources() {
        assertTrue(WebSearchUrlPolicy.isAllowedMainFrameNavigation(WebSearchEngine.GOOGLE, Uri.parse("https://www.google.com/search?q=weather")))
        assertTrue(WebSearchUrlPolicy.isAllowedMainFrameNavigation(WebSearchEngine.GOOGLE, Uri.parse("https://consent.google.com/m")))
        assertTrue(WebSearchUrlPolicy.isAllowedMainFrameNavigation(WebSearchEngine.GOOGLE, Uri.parse("https://www.google.co.uk/search?q=weather")))
        assertTrue(WebSearchUrlPolicy.isAllowedMainFrameNavigation(WebSearchEngine.DUCKDUCKGO, Uri.parse("https://duckduckgo.com/?q=weather")))
        assertTrue(WebSearchUrlPolicy.isAllowedMainFrameNavigation(WebSearchEngine.DUCKDUCKGO, Uri.parse("https://html.duckduckgo.com/html/")))

        // Block non-HTTPS schemes, non-standard ports, spoofing domains, and cross-engine navigation.
        assertFalse(WebSearchUrlPolicy.isAllowedMainFrameNavigation(WebSearchEngine.GOOGLE, Uri.parse("http://www.google.com/search?q=weather")))
        assertFalse(WebSearchUrlPolicy.isAllowedMainFrameNavigation(WebSearchEngine.GOOGLE, Uri.parse("file:///etc/passwd")))
        assertFalse(WebSearchUrlPolicy.isAllowedMainFrameNavigation(WebSearchEngine.GOOGLE, Uri.parse("content://com.example/secret")))
        assertFalse(WebSearchUrlPolicy.isAllowedMainFrameNavigation(WebSearchEngine.GOOGLE, Uri.parse("intent://scan/#Intent;end")))
        assertFalse(WebSearchUrlPolicy.isAllowedMainFrameNavigation(WebSearchEngine.GOOGLE, Uri.parse("javascript:alert(1)")))
        assertFalse(WebSearchUrlPolicy.isAllowedMainFrameNavigation(WebSearchEngine.GOOGLE, Uri.parse("https://evilgoogle.com/search")))
        assertFalse(WebSearchUrlPolicy.isAllowedMainFrameNavigation(WebSearchEngine.GOOGLE, Uri.parse("https://www.google.com:8443/search")))
        assertFalse(WebSearchUrlPolicy.isAllowedMainFrameNavigation(WebSearchEngine.DUCKDUCKGO, Uri.parse("https://www.google.com/search?q=x")))

        assertTrue(WebSearchUrlPolicy.isAllowedSubresource(Uri.parse("https://www.gstatic.com/og/_/js/app.js")))
        assertFalse(WebSearchUrlPolicy.isAllowedSubresource(Uri.parse("http://www.gstatic.com/og/_/js/app.js")))
        assertFalse(WebSearchUrlPolicy.isAllowedSubresource(Uri.parse("file:///data/data/app/shared_prefs/secret.xml")))
        assertFalse(WebSearchUrlPolicy.isAllowedSubresource(Uri.parse("content://contacts/people")))
    }

    @Test
    fun miniappHttpSecurityPolicyBlocksLocalAndPrivateTargets() {
        assertTrue(MiniappHttpSecurityPolicy.isDisallowedHost("localhost"))
        assertTrue(MiniappHttpSecurityPolicy.isDisallowedHost("sub.localhost"))
        assertTrue(MiniappHttpSecurityPolicy.isDisallowedHost("glasses.local"))
        assertTrue(MiniappHttpSecurityPolicy.isDisallowedHost("192.168.49.1"))
        assertTrue(MiniappHttpSecurityPolicy.isDisallowedHost("10.0.0.1"))
        assertTrue(MiniappHttpSecurityPolicy.isDisallowedHost("172.16.5.2"))
        assertFalse(MiniappHttpSecurityPolicy.isDisallowedHost("api.example.com"))

        for (literal in listOf("127.0.0.1", "0.0.0.0", "169.254.169.254", "192.168.1.1", "10.0.0.1", "100.64.0.1", "::1", "fc00::1", "fd12::1")) {
            assertTrue("Expected $literal to be blocked", MiniappHttpSecurityPolicy.isDisallowedAddress(InetAddress.getByName(literal)))
        }
        assertFalse(MiniappHttpSecurityPolicy.isDisallowedAddress(InetAddress.getByName("93.184.216.34")))

        assertTrue(MiniappHttpSecurityPolicy.isSameOrigin("https://api.example.com/a", "https://api.example.com:443/b"))
        assertFalse(MiniappHttpSecurityPolicy.isSameOrigin("https://api.example.com/a", "https://other.example.com/b"))
        assertFalse(MiniappHttpSecurityPolicy.isSameOrigin("https://api.example.com/a", "http://api.example.com/b"))
    }

    @Test
    fun taskerCommandPolicyEnforcesActionSchemeLengthAndAllowlist() {
        val pkg = "com.fersaiyan.cyanbridge"
        val valid = Intent(MainActivity.actionTaskerCommand(pkg)).apply {
            putExtra(MainActivity.EXTRA_TASKER_COMMAND, "  VIDEO_START ")
        }
        assertEquals("video_start", TaskerCommandPolicy.extractValidatedCommand(valid, pkg))

        // Reject arbitrary actions carrying piggybacked Tasker command extras.
        val viewAction = Intent(Intent.ACTION_VIEW).apply {
            putExtra(MainActivity.EXTRA_TASKER_COMMAND, "camera")
        }
        assertNull(TaskerCommandPolicy.extractValidatedCommand(viewAction, pkg))

        // Reject Tasker command intents carrying URI data.
        val withUri = Intent(MainActivity.actionTaskerCommand(pkg), Uri.parse("file:///etc/passwd")).apply {
            putExtra(MainActivity.EXTRA_TASKER_COMMAND, "camera")
        }
        assertNull(TaskerCommandPolicy.extractValidatedCommand(withUri, pkg))

        // Reject unknown, oversized, or control-character-injected commands.
        for (bad in listOf("shell_exec", "camera\nfake", "../camera", "a".repeat(TaskerCommandPolicy.MAX_RAW_COMMAND_CHARS + 1), "")) {
            val intent = Intent(MainActivity.actionTaskerCommand(pkg)).apply {
                putExtra(MainActivity.EXTRA_TASKER_COMMAND, bad)
            }
            assertNull("Expected '$bad' to be rejected", TaskerCommandPolicy.extractValidatedCommand(intent, pkg))
        }
    }

    @Test
    fun localAgentMemoryStoreRejectsDatePathTraversal() {
        val dir = tempFolder.newFolder("daily_summaries")
        val ok = LocalAgentMemoryStore.safeDateFile(dir, "2026-12-14", "md")
        assertEquals(File(dir, "2026-12-14.md").canonicalPath, ok.canonicalPath)

        for (bad in listOf("../USER_FACTS", "../../etc/passwd", "2026-12-14/../../evil", "..", ".", "2026-12-14\u0000", "not-a-date")) {
            val threw = runCatching { LocalAgentMemoryStore.safeDateFile(dir, bad, "md") }.isFailure
            assertTrue("Expected date key '$bad' to be rejected", threw)
        }
    }

    @Test
    fun debugLogSupportPrunesExpiredAndExcessManualLogs() {
        val dir = tempFolder.newFolder("debug-logs")
        val now = 1_700_000_000_000L
        val expired = File(dir, "cyanbridge_old_20260101_000000.txt").apply {
            writeText("old")
            setLastModified(now - 48L * 60L * 60L * 1000L)
        }
        val keepOther = File(dir, "readme.txt").apply {
            writeText("keep")
            setLastModified(now - 48L * 60L * 60L * 1000L)
        }
        val recent = (1..5).map { idx ->
            File(dir, "cyanbridge_case_${idx}_20261214_00000$idx.txt").apply {
                writeText("log $idx")
                setLastModified(now - idx * 60_000L)
            }
        }
        DebugLogSupport.pruneManualLogFiles(dir, nowMs = now, maxAgeMs = 24L * 60L * 60L * 1000L, maxRetained = 3)
        assertFalse(expired.exists())
        assertTrue(keepOther.exists())
        assertTrue(recent[0].exists())
        assertTrue(recent[1].exists())
        assertTrue(recent[2].exists())
        assertFalse(recent[3].exists())
        assertFalse(recent[4].exists())
    }

    @Test
    fun allRoomDaosUseParameterizedSqlQueries() {
        val daoDir = File("../shared/src/commonMain/kotlin/com/fersaiyan/cyanbridge/data/local/dao")
        assertTrue("DAO directory must exist", daoDir.isDirectory)
        val daoFiles = daoDir.listFiles()?.filter { it.isFile && it.extension == "kt" }.orEmpty()
        assertTrue("Expected Room DAO source files", daoFiles.isNotEmpty())
        val queryAnnotation = Regex("""@Query\s*\(\s*"{1,3}([\s\S]*?)"{1,3}\s*\)""")
        for (file in daoFiles) {
            val text = file.readText()
            queryAnnotation.findAll(text).forEach { match ->
                val sql = match.groupValues[1]
                assertFalse("SQL string interpolation found in ${file.name}: $sql", '$' in sql)
            }
        }
    }
}
