package com.fersaiyan.cyanbridge.shared.security

/**
 * Shared URL, host, and filename validation rules used across Android and iOS.
 */
object UrlSecurityPolicy {
    /** True only for well-formed `http://` or `https://` URLs without userinfo, control characters, or backslashes. */
    fun isHttpOrHttpsUrl(rawUrl: String?): Boolean {
        val parsed = parseHttpAuthority(rawUrl) ?: return false
        return !parsed.hasUserInfo && (parsed.scheme == "http" || parsed.scheme == "https")
    }

    /** True only for well-formed `https://` URLs without userinfo, control characters, or backslashes. */
    fun isHttpsUrl(rawUrl: String?): Boolean {
        val parsed = parseHttpAuthority(rawUrl) ?: return false
        return parsed.scheme == "https" && !parsed.hasUserInfo
    }

    /** True only for well-formed `wss://` URLs without userinfo, control characters, or backslashes. */
    fun isWssUrl(rawUrl: String?): Boolean {
        val parsed = parseAuthority(rawUrl, allowedSchemes = setOf("wss")) ?: return false
        return parsed.scheme == "wss" && !parsed.hasUserInfo
    }

    /**
     * True for loopback, link-local, RFC1918 private, CGNAT, reserved/multicast IP literals, local
     * DNS suffixes (`.localhost`, `.local`), or Android synthetic WebView asset origins.
     */
    fun isDisallowedLocalOrPrivateHost(host: String?): Boolean {
        val raw = host?.trim()?.lowercase()?.trimEnd('.').orEmpty()
        if (raw.isEmpty()) return true
        val lower = if (raw.startsWith("[") && raw.endsWith("]") && raw.length > 2) raw.substring(1, raw.length - 1) else raw
        if (lower.isEmpty()) return true
        if (lower == "localhost" || lower.endsWith(".localhost") || lower.endsWith(".local")) return true
        if (lower == "mmplugin.androidplatform.net" || lower.endsWith(".mmplugin.androidplatform.net")) return true
        if (lower == "mentra-miniapp.androidplatform.net" || lower.endsWith(".mentra-miniapp.androidplatform.net")) return true
        val octets = parseNonCanonicalIpv4Octets(lower)
        if (octets != null) return isDisallowedIpv4(octets)
        if (':' in lower) return parseIpv6Bytes(lower)?.let(::isDisallowedIpv6Bytes) ?: true
        return false
    }

    /** True only for `https://` URLs without userinfo targeting a non-local, non-private host. */
    fun isPublicHttpsUrl(rawUrl: String?): Boolean {
        val parsed = parseHttpAuthority(rawUrl) ?: return false
        return parsed.scheme == "https" && !parsed.hasUserInfo && !isDisallowedLocalOrPrivateHost(parsed.host)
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

    fun parseIpv4Octets(raw: String?): IntArray? {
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
            return to.scheme == "https" && !isDisallowedLocalOrPrivateHost(to.host)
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

    private fun isDisallowedIpv4(octets: IntArray): Boolean {
        if (octets.size != 4) return true
        if (isRfc1918(octets)) return true
        val b0 = octets[0]
        val b1 = octets[1]
        val b2 = octets[2]
        // 0.0.0.0/8 ("this network"), 127.0.0.0/8 (loopback)
        if (b0 == 0 || b0 == 127) return true
        // 100.64.0.0/10 (Carrier-grade NAT)
        if (b0 == 100 && (b1 and 0xC0) == 64) return true
        // 169.254.0.0/16 (link-local / cloud metadata)
        if (b0 == 169 && b1 == 254) return true
        // 192.0.0.0/24 (IETF protocol assignments)
        if (b0 == 192 && b1 == 0 && b2 == 0) return true
        // 198.18.0.0/15 (benchmarking)
        if (b0 == 198 && (b1 and 0xFE) == 18) return true
        // 224.0.0.0/4 (multicast) and 240.0.0.0/4 (reserved / broadcast)
        if (b0 >= 224) return true
        return false
    }

    /**
     * Parses POSIX `inet_aton`-style IPv4 literals (1..4 dot-separated decimal, `0`-octal, or `0x`-hex parts)
     * into 4 octets so SSRF host checks match OS resolvers.
     */
    internal fun parseNonCanonicalIpv4Octets(raw: String?): IntArray? {
        val value = raw?.trim().orEmpty()
        if (value.isEmpty()) return null
        val parts = value.split('.')
        if (parts.size !in 1..4) return null
        val values = LongArray(parts.size)
        for (i in parts.indices) {
            values[i] = parseIpv4Atom(parts[i]) ?: return null
        }
        return when (values.size) {
            1 -> intArrayOf(
                ((values[0] ushr 24) and 0xFFL).toInt(),
                ((values[0] ushr 16) and 0xFFL).toInt(),
                ((values[0] ushr 8) and 0xFFL).toInt(),
                (values[0] and 0xFFL).toInt(),
            )
            2 -> {
                if (values[0] > 0xFFL || values[1] > 0xFFFFFFL) return null
                intArrayOf(
                    values[0].toInt(),
                    ((values[1] ushr 16) and 0xFFL).toInt(),
                    ((values[1] ushr 8) and 0xFFL).toInt(),
                    (values[1] and 0xFFL).toInt(),
                )
            }
            3 -> {
                if (values[0] > 0xFFL || values[1] > 0xFFL || values[2] > 0xFFFFL) return null
                intArrayOf(
                    values[0].toInt(),
                    values[1].toInt(),
                    ((values[2] ushr 8) and 0xFFL).toInt(),
                    (values[2] and 0xFFL).toInt(),
                )
            }
            else -> {
                if (values.any { it > 0xFFL }) return null
                intArrayOf(values[0].toInt(), values[1].toInt(), values[2].toInt(), values[3].toInt())
            }
        }
    }

    private fun parseIpv4Atom(part: String): Long? {
        if (part.isEmpty()) return null
        val (radix, digits) = when {
            part.startsWith("0x") || part.startsWith("0X") -> 16 to part.substring(2)
            part.length > 1 && part.startsWith('0') -> 8 to part.substring(1)
            else -> 10 to part
        }
        if (digits.isEmpty()) return null
        var acc = 0L
        for (ch in digits) {
            val digit = when (ch) {
                in '0'..'7' -> ch - '0'
                in '8'..'9' -> if (radix == 8) return null else ch - '0'
                in 'a'..'f' -> if (radix == 16) 10 + (ch - 'a') else return null
                in 'A'..'F' -> if (radix == 16) 10 + (ch - 'A') else return null
                else -> return null
            }
            acc = acc * radix + digit
            if (acc > 0xFFFFFFFFL) return null
        }
        return acc
    }

    private fun parseIpv6Bytes(raw: String): IntArray? {
        val noZone = raw.substringBefore('%').lowercase()
        if (noZone.isEmpty()) return null
        val doubleColon = noZone.indexOf("::")
        if (doubleColon != -1 && noZone.indexOf("::", doubleColon + 2) != -1) return null

        val headParts: List<String>
        val tailParts: List<String>
        val hasCompression = doubleColon != -1
        if (!hasCompression) {
            headParts = noZone.split(':')
            tailParts = emptyList()
        } else {
            val headRaw = noZone.substring(0, doubleColon)
            val tailRaw = noZone.substring(doubleColon + 2)
            headParts = if (headRaw.isEmpty()) emptyList() else headRaw.split(':')
            tailParts = if (tailRaw.isEmpty()) emptyList() else tailRaw.split(':')
        }

        val headHextets = parseIpv6Side(headParts, allowEmbeddedIpv4 = !hasCompression) ?: return null
        val tailHextets = parseIpv6Side(tailParts, allowEmbeddedIpv4 = hasCompression && tailParts.isNotEmpty()) ?: return null
        val total = headHextets.size + tailHextets.size
        if (hasCompression) {
            if (total >= 8) return null
        } else {
            if (total != 8) return null
        }

        val hextets = IntArray(8)
        var outIdx = 0
        for (h in headHextets) hextets[outIdx++] = h
        if (hasCompression) {
            repeat(8 - total) { hextets[outIdx++] = 0 }
        }
        for (h in tailHextets) hextets[outIdx++] = h

        val bytes = IntArray(16)
        for (i in 0 until 8) {
            bytes[i * 2] = (hextets[i] ushr 8) and 0xFF
            bytes[i * 2 + 1] = hextets[i] and 0xFF
        }
        return bytes
    }

    private fun parseIpv6Side(parts: List<String>, allowEmbeddedIpv4: Boolean): List<Int>? {
        if (parts.isEmpty()) return emptyList()
        val result = ArrayList<Int>(parts.size + 1)
        for (i in parts.indices) {
            val part = parts[i]
            if (part.isEmpty()) return null
            if (allowEmbeddedIpv4 && i == parts.lastIndex && '.' in part) {
                val v4 = parseIpv4Octets(part) ?: return null
                result.add((v4[0] shl 8) or v4[1])
                result.add((v4[2] shl 8) or v4[3])
            } else {
                if (part.length > 4 || !part.all { it in '0'..'9' || it in 'a'..'f' }) return null
                result.add(part.toIntOrNull(16) ?: return null)
            }
        }
        return result
    }

    private fun isDisallowedIpv6Bytes(bytes: IntArray): Boolean {
        if (bytes.size != 16) return true
        // Unspecified (::) and loopback (::1)
        if ((0..14).all { bytes[it] == 0 } && (bytes[15] == 0 || bytes[15] == 1)) return true
        // Unique Local fc00::/7, Link-local fe80::/10, Site-local fec0::/10, Multicast ff00::/8
        if ((bytes[0] and 0xFE) == 0xFC) return true
        if (bytes[0] == 0xFE && (bytes[1] and 0xC0) == 0x80) return true
        if (bytes[0] == 0xFE && (bytes[1] and 0xC0) == 0xC0) return true
        if (bytes[0] == 0xFF) return true

        val embeddedIpv4 = intArrayOf(bytes[12], bytes[13], bytes[14], bytes[15])
        // IPv4-compatible ::/96
        if ((0..11).all { bytes[it] == 0 }) return isDisallowedIpv4(embeddedIpv4)
        // IPv4-mapped ::ffff:0:0/96
        if ((0..9).all { bytes[it] == 0 } && bytes[10] == 0xFF && bytes[11] == 0xFF) {
            return isDisallowedIpv4(embeddedIpv4)
        }
        // IPv4-translated ::ffff:0:0:0/96
        if ((0..7).all { bytes[it] == 0 } && bytes[8] == 0xFF && bytes[9] == 0xFF && bytes[10] == 0 && bytes[11] == 0) {
            return isDisallowedIpv4(embeddedIpv4)
        }
        // NAT64 well-known 64:ff9b::/96 and local-use 64:ff9b:1::/48
        if (bytes[0] == 0x00 && bytes[1] == 0x64 && bytes[2] == 0xFF && bytes[3] == 0x9B &&
            bytes[4] == 0 && (bytes[5] == 0 || bytes[5] == 1)
        ) {
            if ((bytes[5] == 0 && (6..11).all { bytes[it] == 0 }) || bytes[5] == 1) {
                return isDisallowedIpv4(embeddedIpv4)
            }
        }
        // 6to4 2002::/16 (embeds IPv4 in bytes 2..5)
        if (bytes[0] == 0x20 && bytes[1] == 0x02) {
            return isDisallowedIpv4(intArrayOf(bytes[2], bytes[3], bytes[4], bytes[5]))
        }
        return false
    }

    private fun parseHttpAuthority(rawUrl: String?): ParsedAuthority? =
        parseAuthority(rawUrl, allowedSchemes = setOf("http", "https"))

    private fun parseAuthority(rawUrl: String?, allowedSchemes: Set<String>): ParsedAuthority? {
        val text = rawUrl?.trim().orEmpty()
        if (text.isEmpty() || text.any { it.isWhitespace() || it.code < 0x20 || it.code == 0x7F || it == '\\' }) {
            return null
        }
        val schemeEnd = text.indexOf("://")
        if (schemeEnd <= 0) return null
        val scheme = text.substring(0, schemeEnd).lowercase()
        if (scheme !in allowedSchemes) return null
        val rest = text.substring(schemeEnd + 3)
        val authority = rest.substringBefore('/').substringBefore('?').substringBefore('#')
        if (authority.isEmpty()) return null
        val hasUserInfo = '@' in authority
        val hostPort = authority.substringAfterLast('@')
        if (hostPort.isEmpty()) return null

        val defaultPort = if (scheme == "https" || scheme == "wss") 443 else 80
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
