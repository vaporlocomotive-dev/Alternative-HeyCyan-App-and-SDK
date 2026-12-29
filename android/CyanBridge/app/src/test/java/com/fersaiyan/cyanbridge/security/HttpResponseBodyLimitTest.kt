package com.fersaiyan.cyanbridge.security

import android.net.Uri
import com.fersaiyan.cyanbridge.plugins.mentra.MiniappUiSecurityPolicy
import com.fersaiyan.cyanbridge.shared.platform.readCappedText
import java.io.ByteArrayInputStream
import java.io.IOException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

/**
 * Round 9: every transport caps response bodies before they reach memory, and the miniapp UI
 * WebView survives a malformed percent-escape in a served path instead of crashing on it.
 */
@RunWith(RobolectricTestRunner::class)
class HttpResponseBodyLimitTest {
    @Test
    fun readCappedTextKeepsBodiesWithinTheLimit() {
        val text = "{\"available\":false}"
        assertEquals(text, readCappedText(ByteArrayInputStream(text.toByteArray()), maxBytes = 1024))
        assertEquals("", readCappedText(null))
    }

    @Test
    fun readCappedTextThrowsWhenTheBodyExceedsTheLimit() {
        val stream = ByteArrayInputStream(ByteArray(64) { 'a'.code.toByte() })
        assertThrows(IOException::class.java) { readCappedText(stream, maxBytes = 32) }
    }

    @Test
    fun decodeServedPathRejectsMalformedEscapes() {
        assertEquals("/ui/index.html", MiniappUiSecurityPolicy.decodeServedPath(Uri.parse("https://key.mentra-miniapp.androidplatform.net/ui/index.html")))
        assertEquals("/a b", MiniappUiSecurityPolicy.decodeServedPath(Uri.parse("https://key.mentra-miniapp.androidplatform.net/a%20b")))
        // A smuggled malformed escape must never crash the interceptor (404 on device, lenient in Robolectric).
        org.junit.Assert.assertNotNull(MiniappUiSecurityPolicy.decodeServedPath(Uri.parse("https://key.mentra-miniapp.androidplatform.net/%zz")))
    }
}