package com.fersaiyan.cyanbridge.shared.platform

import kotlinx.cinterop.ExperimentalForeignApi
import platform.Foundation.NSData
import platform.Foundation.NSHTTPURLResponse
import platform.Foundation.NSMutableURLRequest
import platform.Foundation.NSURL
import platform.Foundation.NSURLRequest
import platform.Foundation.NSURLSession
import platform.Foundation.allHTTPHeaderFields
import platform.Foundation.setValue
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

@OptIn(ExperimentalForeignApi::class)
class IosSecurityHardeningTest {

    @Test
    fun noRedirectDelegateAlwaysRefusesRedirect() {
        val delegate = NoRedirectSessionDelegate()
        val from = NSURL(string = "https://cyanbridgelabs.com/api")
        val to = NSURL(string = "https://evil.example/steal")
        val response = NSHTTPURLResponse(uRL = from, statusCode = 302, HTTPVersion = "HTTP/1.1", headerFields = null)!!
        val next = NSMutableURLRequest(to).apply {
            setValue("Bearer secret", forHTTPHeaderField = "Authorization")
        }
        val task = NSURLSession.sharedSession.dataTaskWithRequest(next)

        var delivered: NSURLRequest? = next
        delegate.URLSession(
            session = NSURLSession.sharedSession,
            task = task,
            willPerformHTTPRedirection = response,
            newRequest = next,
        ) { result ->
            delivered = result
        }
        assertNull(delivered, "NoRedirectSessionDelegate must cancel automatic redirects")
    }

    @Test
    fun httpsCdnRedirectDelegateStripsSecretsCrossOriginAndBlocksHttpDowngrade() {
        val delegate = HttpsCdnDownloadSession.HttpsCdnRedirectDelegate()
        val from = NSURL(string = "https://huggingface.co/org/model/resolve/main/model.litertlm")
        val response = NSHTTPURLResponse(uRL = from, statusCode = 302, HTTPVersion = "HTTP/1.1", headerFields = null)!!

        // 1. Cross-origin HTTPS redirect strips Authorization and Cookie, keeps non-sensitive headers.
        val crossOrigin = NSMutableURLRequest(NSURL(string = "https://cdn-lfs.hf.co/blob/123")).apply {
            setValue("Bearer hf_secret", forHTTPHeaderField = "Authorization")
            setValue("sid=secret", forHTTPHeaderField = "Cookie")
            setValue("application/octet-stream", forHTTPHeaderField = "Accept")
        }
        val task1 = NSURLSession.sharedSession.dataTaskWithRequest(crossOrigin)
        var crossResult: NSURLRequest? = null
        delegate.URLSession(NSURLSession.sharedSession, task1, response, crossOrigin) { crossResult = it }
        val sanitized = assertNotNull(crossResult)
        val headers = sanitized.allHTTPHeaderFields?.mapKeys { it.key.toString() }.orEmpty()
        assertNull(headers["Authorization"], "Authorization must be stripped on cross-origin CDN redirect")
        assertNull(headers["Cookie"], "Cookie must be stripped on cross-origin CDN redirect")
        assertEquals("application/octet-stream", headers["Accept"])

        // 2. HTTPS -> HTTP downgrade redirect is refused completely.
        val downgrade = NSMutableURLRequest(NSURL(string = "http://cdn-lfs.hf.co/blob/123")).apply {
            setValue("Bearer hf_secret", forHTTPHeaderField = "Authorization")
        }
        val task2 = NSURLSession.sharedSession.dataTaskWithRequest(downgrade)
        var downgradeResult: NSURLRequest? = downgrade
        delegate.URLSession(NSURLSession.sharedSession, task2, response, downgrade) { downgradeResult = it }
        assertNull(downgradeResult, "HTTPS -> HTTP downgrade redirect must be refused")

        // 3. Cross-origin HTTPS redirect to loopback or link-local metadata IP is refused.
        for (ssrfUrl in listOf("https://127.0.0.1/secret", "https://169.254.169.254/latest/meta-data/")) {
            val ssrfRequest = NSMutableURLRequest(NSURL(string = ssrfUrl))
            val ssrfTask = NSURLSession.sharedSession.dataTaskWithRequest(ssrfRequest)
            var ssrfResult: NSURLRequest? = ssrfRequest
            delegate.URLSession(NSURLSession.sharedSession, ssrfTask, response, ssrfRequest) { ssrfResult = it }
            assertNull(ssrfResult, "Cross-origin CDN redirect to $ssrfUrl must be refused")
        }

        // 4. Same-origin HTTPS redirect preserves request.
        val sameOrigin = NSMutableURLRequest(NSURL(string = "https://huggingface.co/org/model/resolve/v2/model.litertlm")).apply {
            setValue("Bearer hf_secret", forHTTPHeaderField = "Authorization")
        }
        val task3 = NSURLSession.sharedSession.dataTaskWithRequest(sameOrigin)
        var sameResult: NSURLRequest? = null
        delegate.URLSession(NSURLSession.sharedSession, task3, response, sameOrigin) { sameResult = it }
        val preserved = assertNotNull(sameResult)
        assertEquals("Bearer hf_secret", preserved.allHTTPHeaderFields?.get("Authorization"))
    }

    @Test
    fun httpsCdnRedirectDelegateBlocksNonCanonicalIpAndExpandedIpv6SsrfTargets() {
        val delegate = HttpsCdnDownloadSession.HttpsCdnRedirectDelegate()
        val from = NSURL(string = "https://huggingface.co/org/model/resolve/main/model.litertlm")
        val response = NSHTTPURLResponse(uRL = from, statusCode = 302, HTTPVersion = "HTTP/1.1", headerFields = null)!!

        for (ssrfUrl in listOf(
            "https://127.1/secret",
            "https://0177.0.0.1/secret",
            "https://0x7f000001/secret",
            "https://2130706433/secret",
            "https://[0:0:0:0:0:ffff:127.0.0.1]/secret",
            "https://[64:ff9b::169.254.169.254]/latest/meta-data/",
        )) {
            val request = NSMutableURLRequest(NSURL(string = ssrfUrl))
            val task = NSURLSession.sharedSession.dataTaskWithRequest(request)
            var delivered: NSURLRequest? = request
            delegate.URLSession(NSURLSession.sharedSession, task, response, request) { delivered = it }
            assertNull(delivered, "Expected $ssrfUrl redirect to be refused")
        }
    }

    @Test
    fun emptyNsDataConvertsSafelyToEmptyByteArray() {
        val empty = NSData()
        assertTrue(empty.toKotlinBytes().isEmpty())
    }

    @Test
    fun responseCapChecksUnsignedLengthBeforeConversionAndFormatsNumericLimit() {
        val limit = HttpResponseCap.MAX_BYTES
        assertTrue(isWithinResponseCap(0uL))
        assertTrue(isWithinResponseCap(limit.toULong()))
        assertFalse(isWithinResponseCap((limit + 1L).toULong()))
        assertFalse(isWithinResponseCap(Int.MAX_VALUE.toULong() + 1uL))

        assertTrue(isWithinResponseByteCount(0L, limit))
        assertFalse(isWithinResponseByteCount(limit, 1L))
        assertFalse(isWithinResponseByteCount(limit - 4L, 5L))
        assertFalse(isWithinResponseByteCount(-1L, 1L))
        assertFalse(isWithinResponseByteCount(1L, -1L))

        assertEquals("HTTP response exceeds $limit bytes", responseCapErrorMessage())
    }

    @Test
    fun sanitizeMultipartNameStripsQuotesAndCrlf() {
        assertEquals("file_name__x", sanitizeMultipartName("file\rname\n\"x"))
        assertEquals("photo_1", sanitizeMultipartName("photo_1"))
    }
}
