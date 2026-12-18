package com.fersaiyan.cyanbridge.shared.security

import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class UrlSecurityPolicyTest {
    @Test
    fun externalUrlChecksAllowHttpAndHttpsAndRejectUnsafeSchemes() {
        assertTrue(UrlSecurityPolicy.isHttpOrHttpsUrl("https://cyanbridgelabs.com/plugins"))
        assertTrue(UrlSecurityPolicy.isHttpOrHttpsUrl("http://192.168.31.1/files/media.config"))
        assertTrue(UrlSecurityPolicy.isHttpsUrl("https://cyanbridgelabs.com/checkout?id=1"))

        assertFalse(UrlSecurityPolicy.isHttpsUrl("http://cyanbridgelabs.com/checkout"))
        assertFalse(UrlSecurityPolicy.isHttpsUrl("https://user:pass@cyanbridgelabs.com/checkout"))
        assertFalse(UrlSecurityPolicy.isHttpOrHttpsUrl("https://user:pass@cyanbridgelabs.com/plugins"))
        assertFalse(UrlSecurityPolicy.isHttpOrHttpsUrl("http://cyanbridgelabs.com@evil.example/plugins"))
        assertFalse(UrlSecurityPolicy.isHttpOrHttpsUrl("javascript:alert(1)"))
        assertFalse(UrlSecurityPolicy.isHttpOrHttpsUrl("tel:+15551234567"))
        assertFalse(UrlSecurityPolicy.isHttpOrHttpsUrl("itms-services://?action=download-manifest"))
        assertFalse(UrlSecurityPolicy.isHttpOrHttpsUrl("file:///etc/passwd"))
        assertFalse(UrlSecurityPolicy.isHttpOrHttpsUrl("https://evil.example\\@cyanbridgelabs.com"))
        assertFalse(UrlSecurityPolicy.isHttpOrHttpsUrl("https://cyanbridgelabs.com/\r\nX: y"))
    }

    @Test
    fun huggingFaceTokenRuleRequiresHttpsAndExactDomainBoundary() {
        assertTrue(UrlSecurityPolicy.isHuggingFaceHttpsUrl("https://huggingface.co/org/model/resolve/main/m.gguf"))
        assertTrue(UrlSecurityPolicy.isHuggingFaceHttpsUrl("https://cdn-lfs.huggingface.co/blob/123"))

        assertFalse(UrlSecurityPolicy.isHuggingFaceHttpsUrl("http://huggingface.co/org/model.gguf"))
        assertFalse(UrlSecurityPolicy.isHuggingFaceHttpsUrl("https://evilhuggingface.co/org/model.gguf"))
        assertFalse(UrlSecurityPolicy.isHuggingFaceHttpsUrl("https://huggingface.co.evil.example/model.gguf"))
        assertFalse(UrlSecurityPolicy.isHuggingFaceHttpsUrl("https://huggingface.co@evil.example/model.gguf"))
    }

    @Test
    fun rfc1918CheckAcceptsOnlyPrivateIpv4Ranges() {
        assertTrue(UrlSecurityPolicy.isRfc1918PrivateIpv4("10.0.0.1"))
        assertTrue(UrlSecurityPolicy.isRfc1918PrivateIpv4("172.16.0.1"))
        assertTrue(UrlSecurityPolicy.isRfc1918PrivateIpv4("172.31.255.254"))
        assertTrue(UrlSecurityPolicy.isRfc1918PrivateIpv4("192.168.31.1"))

        assertFalse(UrlSecurityPolicy.isRfc1918PrivateIpv4("3.192.168.31"))
        assertFalse(UrlSecurityPolicy.isRfc1918PrivateIpv4("172.15.0.1"))
        assertFalse(UrlSecurityPolicy.isRfc1918PrivateIpv4("172.32.0.1"))
        assertFalse(UrlSecurityPolicy.isRfc1918PrivateIpv4("192.169.0.1"))
        assertFalse(UrlSecurityPolicy.isRfc1918PrivateIpv4("8.8.8.8"))
        assertFalse(UrlSecurityPolicy.isRfc1918PrivateIpv4("192.168.01.1"))
        assertFalse(UrlSecurityPolicy.isRfc1918PrivateIpv4("attacker.example"))
    }

    @Test
    fun safeFilenameRejectsTraversalAndSeparators() {
        assertTrue(UrlSecurityPolicy.isSafeFilename("20260127095159018.jpg"))
        assertTrue(UrlSecurityPolicy.isSafeFilename("gemma-4-E2B.litertlm"))

        assertFalse(UrlSecurityPolicy.isSafeFilename(""))
        assertFalse(UrlSecurityPolicy.isSafeFilename("."))
        assertFalse(UrlSecurityPolicy.isSafeFilename(".."))
        assertFalse(UrlSecurityPolicy.isSafeFilename("../secret.jpg"))
        assertFalse(UrlSecurityPolicy.isSafeFilename("a/b.jpg"))
        assertFalse(UrlSecurityPolicy.isSafeFilename("a\\b.jpg"))
        assertFalse(UrlSecurityPolicy.isSafeFilename("foo..bar.jpg"))
        assertFalse(UrlSecurityPolicy.isSafeFilename("bad\u0000name.jpg"))
        assertFalse(UrlSecurityPolicy.isSafeFilename("C:evil.jpg"))
    }

    @Test
    fun sameOriginAndRedirectPolicyBlockCrossOriginAndDowngrades() {
        assertTrue(UrlSecurityPolicy.isSameOrigin("https://cyanbridgelabs.com/a", "https://cyanbridgelabs.com:443/b"))
        assertTrue(UrlSecurityPolicy.isSameOrigin("http://127.0.0.1:80/a", "http://127.0.0.1/b"))
        assertFalse(UrlSecurityPolicy.isSameOrigin("https://cyanbridgelabs.com/a", "http://cyanbridgelabs.com/a"))
        assertFalse(UrlSecurityPolicy.isSameOrigin("https://cyanbridgelabs.com/a", "https://other.example/a"))
        assertFalse(UrlSecurityPolicy.isSameOrigin("https://cyanbridgelabs.com/a", "https://cyanbridgelabs.com:8443/a"))
        assertFalse(UrlSecurityPolicy.isSameOrigin("https://cyanbridgelabs.com/a", "https://user@cyanbridgelabs.com/a"))

        // API mode (allowCrossOriginHttps = false): only exact same origin allowed.
        assertTrue(UrlSecurityPolicy.isSafeRedirectTarget("https://cyanbridgelabs.com/v1", "https://cyanbridgelabs.com/v2"))
        assertFalse(UrlSecurityPolicy.isSafeRedirectTarget("https://cyanbridgelabs.com/v1", "https://cdn.other.example/v2"))
        assertFalse(UrlSecurityPolicy.isSafeRedirectTarget("https://cyanbridgelabs.com/v1", "http://cyanbridgelabs.com/v2"))

        // CDN mode (allowCrossOriginHttps = true): allows HTTPS cross-host, still blocks HTTP downgrade and userinfo.
        assertTrue(
            UrlSecurityPolicy.isSafeRedirectTarget(
                "https://huggingface.co/org/model.gguf",
                "https://cdn-lfs.hf.co/blob/123",
                allowCrossOriginHttps = true,
            ),
        )
        assertFalse(
            UrlSecurityPolicy.isSafeRedirectTarget(
                "https://huggingface.co/org/model.gguf",
                "http://cdn-lfs.hf.co/blob/123",
                allowCrossOriginHttps = true,
            ),
        )
        assertFalse(
            UrlSecurityPolicy.isSafeRedirectTarget(
                "https://huggingface.co/org/model.gguf",
                "https://user:pass@cdn-lfs.hf.co/blob/123",
                allowCrossOriginHttps = true,
            ),
        )
        for (ssrfTarget in listOf(
            "https://127.0.0.1/secret",
            "https://localhost/secret",
            "https://169.254.169.254/latest/meta-data/",
            "https://192.168.1.1/admin",
            "https://[::1]/secret",
        )) {
            assertFalse(
                UrlSecurityPolicy.isSafeRedirectTarget(
                    "https://huggingface.co/org/model.gguf",
                    ssrfTarget,
                    allowCrossOriginHttps = true,
                ),
                "Expected CDN redirect to $ssrfTarget to be refused",
            )
        }
    }

    @Test
    fun sensitiveHeaderFilteringRemovesAuthCookiesTokensAndApiKeys() {
        val headers = mapOf(
            "Accept" to "application/json",
            "Accept-Language" to "en-US",
            "Authorization" to "Bearer secret",
            "Proxy-Authorization" to "Basic abc",
            "Cookie" to "sid=123",
            "token" to "heycyan-tok",
            "X-API-Key" to "key-1",
            "X-Goog-Api-Key" to "key-2",
            "X-Relay-Ticket" to "ticket-1",
            "X-Free-Cloud-Followup" to "followup-1",
            "X-Custom-Secret" to "shh",
        )
        val filtered = UrlSecurityPolicy.stripSensitiveHeaders(headers)
        assertTrue("Accept" in filtered)
        assertTrue("Accept-Language" in filtered)
        for (secretKey in listOf(
            "Authorization",
            "Proxy-Authorization",
            "Cookie",
            "token",
            "X-API-Key",
            "X-Goog-Api-Key",
            "X-Relay-Ticket",
            "X-Free-Cloud-Followup",
            "X-Custom-Secret",
        )) {
            assertFalse(secretKey in filtered, "Expected $secretKey to be stripped")
        }
    }

    @Test
    fun wssAndPublicHttpsPoliciesRejectCleartextUserinfoAndPrivateHosts() {
        assertTrue(UrlSecurityPolicy.isWssUrl("wss://generativelanguage.googleapis.com/ws/live?access_token=abc"))
        assertTrue(UrlSecurityPolicy.isWssUrl("wss://g/ws"))
        assertFalse(UrlSecurityPolicy.isWssUrl("ws://generativelanguage.googleapis.com/ws/live"))
        assertFalse(UrlSecurityPolicy.isWssUrl("https://generativelanguage.googleapis.com/ws/live"))
        assertFalse(UrlSecurityPolicy.isWssUrl("wss://user:pass@generativelanguage.googleapis.com/ws"))
        assertFalse(UrlSecurityPolicy.isWssUrl("wss://evil\\@generativelanguage.googleapis.com/ws"))

        assertTrue(UrlSecurityPolicy.isPublicHttpsUrl("https://cdn.example.com/guide/loop.mp4"))
        for (bad in listOf(
            "http://cdn.example.com/guide/loop.mp4",
            "https://user:pass@cdn.example.com/guide/loop.mp4",
            "https://localhost/loop.mp4",
            "https://localhost./loop.mp4",
            "https://sub.localhost/loop.mp4",
            "https://glasses.local/loop.mp4",
            "https://127.0.0.1/loop.mp4",
            "https://127.1/loop.mp4",
            "https://10.1/loop.mp4",
            "https://192.168.1/loop.mp4",
            "https://0177.0.0.1/loop.mp4",
            "https://0x7f.0.0.1/loop.mp4",
            "https://0x7f000001/loop.mp4",
            "https://2130706433/loop.mp4",
            "https://2852039166/loop.mp4",
            "https://192.168.1.1/loop.mp4",
            "https://10.0.0.1/loop.mp4",
            "https://172.16.0.1/loop.mp4",
            "https://169.254.169.254/latest/meta-data/",
            "https://100.64.0.1/loop.mp4",
            "https://[::1]/loop.mp4",
            "https://[fe80::1]/loop.mp4",
            "https://[fc00::1]/loop.mp4",
            "https://[fd12:3456::1]/loop.mp4",
            "https://[::ffff:127.0.0.1]/loop.mp4",
            "https://[0:0:0:0:0:ffff:127.0.0.1]/loop.mp4",
            "https://[0:0:0:0:0:ffff:7f00:1]/loop.mp4",
            "https://[::127.0.0.1]/loop.mp4",
            "https://[::ffff:0:169.254.169.254]/loop.mp4",
            "https://[64:ff9b::127.0.0.1]/loop.mp4",
            "https://[64:ff9b:1::10.0.0.1]/loop.mp4",
            "https://[2002:7f00:1::]/loop.mp4",
            "https://abc.mmplugin.androidplatform.net/index.html",
            "https://abc.mentra-miniapp.androidplatform.net/index.html",
        )) {
            assertFalse(UrlSecurityPolicy.isPublicHttpsUrl(bad), "Expected $bad to be rejected")
            assertFalse(
                UrlSecurityPolicy.isSafeRedirectTarget(
                    fromUrl = "https://cyanbridgelabs.com/file",
                    toUrl = bad,
                    allowCrossOriginHttps = true,
                ),
                "Expected redirect target $bad to be rejected",
            )
        }

        // Public IPv6 and strict dotted-quad parser contract remain intact.
        assertTrue(UrlSecurityPolicy.isPublicHttpsUrl("https://[2606:4700:4700::1111]/loop.mp4"))
        assertTrue(UrlSecurityPolicy.isPublicHttpsUrl("https://[::ffff:8.8.8.8]/loop.mp4"))
        assertFalse(UrlSecurityPolicy.isRfc1918PrivateIpv4("012.0.0.1"))
        assertFalse(UrlSecurityPolicy.isRfc1918PrivateIpv4("10.1"))
    }
}
