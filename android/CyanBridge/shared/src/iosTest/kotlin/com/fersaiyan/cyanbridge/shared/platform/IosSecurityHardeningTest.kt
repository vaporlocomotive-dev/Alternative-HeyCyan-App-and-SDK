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
    fun emptyNsDataConvertsSafelyToEmptyByteArray() {
        val empty = NSData()
        assertTrue(empty.toKotlinBytes().isEmpty())
    }
}
