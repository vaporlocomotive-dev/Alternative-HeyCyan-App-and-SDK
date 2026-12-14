package com.fersaiyan.cyanbridge.shared.security

/**
 * Shared URL, host, and filename validation rules used across Android and iOS.
 */
object UrlSecurityPolicy {
    /** True only for well-formed `http://` or `https://` URLs without control characters or backslashes. */
    fun isHttpOrHttpsUrl(rawUrl: String?): Boolean {
        val parsed = parseHttpAuthority(rawUrl) ?: return false
        return parsed.scheme == "http" || parsed.scheme == "https"
    }

    /** True only for well-formed `https://` URLs without userinfo, control characters, or backslashes. */
    fun isHttpsUrl(rawUrl: String?): Boolean {
        val parsed = parseHttpAuthority(rawUrl) ?: return false
        return parsed.scheme == "https" && !parsed.hasUserInfo
    }

    /**
     * True only for `https://huggingface.co/...` or `https://<subdomain>.huggingface.co/...` without userinfo.
     * Prevents suffix-spoofing attacks such as `https://evilhuggingface.co/...` and cleartext HTTP token leaks.
     */
    fun isHuggingFaceHttpsUrl(rawUrl: String?): Boolean {
        val parsed = parseHttpAuthority(rawUrl) ?: return false
        if (parsed.scheme != "https" || parsed.hasUserInfo) return false
        val host = parsed.host
        return host == "huggingface.co" || host.endsWith(".huggingface.co")
    }

    /** True for canonical RFC1918 private IPv4 literals (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`). */
    fun isRfc1918PrivateIpv4(host: String?): Boolean {
        val octets = parseIpv4Octets(host) ?: return false
        return isRfc1918(octets)
    }

    internal fun isRfc1918(octets: IntArray): Boolean {
        if (octets.size != 4) return false
        return octets[0] == 10 ||
            (octets[0] == 172 && octets[1] in 16..31) ||
            (octets[0] == 192 && octets[1] == 168)
    }

    internal fun parseIpv4Octets(raw: String?): IntArray? {
        val value = raw?.trim().orEmpty()
        val parts = value.split('.')
        if (parts.size != 4) return null
        val octets = IntArray(4)
        for (i in 0 until 4) {
            val part = parts[i]
            if (part.isEmpty() || part.length > 3 || !part.all(Char::isDigit)) return null
            if (part.length > 1 && part.startsWith('0')) return null
            val num = part.toIntOrNull() ?: return null
            if (num !in 0..255) return null
            octets[i] = num
        }
        return octets
    }

    /**
     * True only when both URLs are well-formed http(s) URLs without userinfo sharing the same
     * normalized scheme, host, and effective port (80 for http, 443 for https).
     */
    fun isSameOrigin(fromUrl: String?, toUrl: String?): Boolean {
        val from = parseHttpAuthority(fromUrl) ?: return false
        val to = parseHttpAuthority(toUrl) ?: return false
        if (from.hasUserInfo || to.hasUserInfo) return false
        return from.scheme == to.scheme && from.host == to.host && from.port == to.port
    }

    /**
     * Validates an HTTP redirect target against downgrade and cross-host credential leakage.
     * - Always rejects malformed URLs, userinfo, non-http(s) schemes, and HTTPS -> HTTP downgrades.
     * - When [allowCrossOriginHttps] is false (default for API/authenticated calls), requires the
     *   exact same origin.
     * - When [allowCrossOriginHttps] is true (e.g. CDN downloads), permits cross-host HTTPS targets
     *   while still forbidding HTTP downgrades.
     */
    fun isSafeRedirectTarget(
        fromUrl: String?,
        toUrl: String?,
        allowCrossOriginHttps: Boolean = false,
    ): Boolean {
        val from = parseHttpAuthority(fromUrl) ?: return false
        val to = parseHttpAuthority(toUrl) ?: return false
        if (from.hasUserInfo || to.hasUserInfo) return false
        if (from.scheme == "https" && to.scheme != "https") return false
        if (allowCrossOriginHttps) {
            return to.scheme == "https"
        }
        return from.scheme == to.scheme && from.host == to.host && from.port == to.port
    }

    /**
     * True for HTTP header names that carry credentials, session cookies, API keys, or relay tickets
     * and must never cross origins or travel over public cleartext HTTP.
     */
    fun isSensitiveHeaderName(name: String): Boolean {
        val lower = name.trim().lowercase()
        if (lower.isEmpty()) return false
        return lower == "authorization" ||
            lower == "proxy-authorization" ||
            lower == "cookie" ||
            lower == "token" ||
            lower == "x-api-key" ||
            lower == "x-goog-api-key" ||
            lower.startsWith("x-relay-") ||
            lower.startsWith("x-free-cloud-") ||
            "token" in lower ||
            "api-key" in lower ||
            "apikey" in lower ||
            "secret" in lower
    }

    /** Returns [headers] with all credential/cookie/token headers removed. */
    fun stripSensitiveHeaders(headers: Map<String, String>): Map<String, String> =
        headers.filterKeys { !isSensitiveHeaderName(it) }

    /**
     * True for a single flat filename safe to append to a directory: non-empty, <= 255 chars,
     * no path separators, no `.` / `..` segments or `..` sequences, and no control characters.
     */
    fun isSafeFilename(name: String?): Boolean {
        val value = name ?: return false
        if (value.isEmpty() || value.length > 255) return false
        if (value == "." || value == "..") return false
        if ('/' in value || '\\' in value || ".." in value || ':' in value) return false
        if (value.any { it.code < 0x20 || it.code == 0x7F }) return false
        return true
    }

    private data class ParsedAuthority(
        val scheme: String,
        val host: String,
        val port: Int,
        val hasUserInfo: Boolean,
    )

    private fun parseHttpAuthority(rawUrl: String?): ParsedAuthority? {
        val text = rawUrl?.trim().orEmpty()
        if (text.isEmpty() || text.any { it.isWhitespace() || it.code < 0x20 || it.code == 0x7F || it == '\\' }) {
            return null
        }
        val schemeEnd = text.indexOf("://")
        if (schemeEnd <= 0) return null
        val scheme = text.substring(0, schemeEnd).lowercase()
        if (scheme != "http" && scheme != "https") return null
        val rest = text.substring(schemeEnd + 3)
        val authority = rest.substringBefore('/').substringBefore('?').substringBefore('#')
        if (authority.isEmpty()) return null
        val hasUserInfo = '@' in authority
        val hostPort = authority.substringAfterLast('@')
        if (hostPort.isEmpty()) return null

        val defaultPort = if (scheme == "https") 443 else 80
        val host: String
        val port: Int
        if (hostPort.startsWith("[")) {
            val close = hostPort.indexOf(']')
            if (close <= 1) return null
            val tail = hostPort.substring(close + 1)
            port = if (tail.isNotEmpty()) {
                if (!tail.startsWith(":")) return null
                tail.substring(1).toIntOrNull()?.takeIf { it in 1..65535 } ?: return null
            } else {
                defaultPort
            }
            host = hostPort.substring(1, close).lowercase()
        } else {
            if (hostPort.count { it == ':' } > 1) return null
            port = if (':' in hostPort) {
                hostPort.substringAfter(':').toIntOrNull()?.takeIf { it in 1..65535 } ?: return null
            } else {
                defaultPort
            }
            host = hostPort.substringBefore(':').lowercase()
        }
        if (host.isBlank()) return null
        return ParsedAuthority(scheme = scheme, host = host, port = port, hasUserInfo = hasUserInfo)
    }
}
