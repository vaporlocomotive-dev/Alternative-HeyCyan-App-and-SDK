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
}
