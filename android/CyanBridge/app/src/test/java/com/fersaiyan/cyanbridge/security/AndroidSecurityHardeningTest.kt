package com.fersaiyan.cyanbridge.security

import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.test.core.app.ApplicationProvider
import com.fersaiyan.cyanbridge.MainActivity
import com.fersaiyan.cyanbridge.agent.ProSubscriptionActivity
import com.fersaiyan.cyanbridge.agent.ProSubscriptionDestination
import com.fersaiyan.cyanbridge.devices.eyevue.EyevueManager
import com.fersaiyan.cyanbridge.devices.eyevue.EyevueMediaSync
import com.fersaiyan.cyanbridge.devices.eyevue.EyevueWifiTransport
import com.fersaiyan.cyanbridge.devices.tunebuds.TuneBudsLocalHotspot
import com.fersaiyan.cyanbridge.devices.tunebuds.TuneBudsManager
import com.fersaiyan.cyanbridge.devices.tunebuds.TuneBudsMediaSync
import com.fersaiyan.cyanbridge.media.VendorAlbumDownloader
import com.fersaiyan.cyanbridge.media.sync.HeyCyanHotspotSync
import com.fersaiyan.cyanbridge.ui.nav.AppRoute
import java.io.File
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
}
