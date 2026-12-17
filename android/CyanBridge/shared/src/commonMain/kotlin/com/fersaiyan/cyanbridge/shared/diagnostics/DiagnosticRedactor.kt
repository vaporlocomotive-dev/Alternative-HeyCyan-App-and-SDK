package com.fersaiyan.cyanbridge.shared.diagnostics

/**
 * Removes personal data and secrets from text that leaves the phone in a support report
 * (LGPD: data minimization). Applied to every logcat line, event, stack trace and free text.
 *
 * - Emails, bearer tokens, API keys (OpenAI, Google, Meta client tokens, relay tokens, JWTs),
 *   `key=value` secrets and long random-looking strings become placeholders.
 * - URL query strings are dropped (they often carry keys); the host and path stay.
 * - Bluetooth MAC addresses keep their last two bytes only. IP addresses stay: the app only logs
 *   LAN and Wi-Fi Direct addresses, which sync diagnosis needs (versions look like IPs too).
 * - Content-bearing `key: value` pairs (transcript, question, answer, prompt, text, message, title,
 *   …) keep only the value's length.
 */
object DiagnosticRedactor {
    const val VERSION = 1

    data class Result(val text: String, val count: Int)

    private class Rule(val regex: Regex, val replace: (MatchResult) -> String)

    private val CONTENT_KEYS =
        "transcript|transcription|question|answer|prompt|reply|response_text|utterance|caption|said|heard|" +
            "text|message|msg|body|error_body|response_body|title|content|query|notification|contact|sender|recipient|subject|ocr|raw"

    private const val SECRET_KEYS =
        "api[_-]?key|apikey|x-api-key|x-goog-api-key|access[_-]?token|refresh[_-]?token|id[_-]?token|" +
            "follow[_-]?up[_-]?token|purchase[_-]?token|hf[_-]?token|client[_-]?token|client[_-]?secret|" +
            "x-relay-ticket|x-free-cloud-followup|reply[_-]?ticket|token|secret|private[_-]?key|" +
            "password|passwd|pwd|wifi[_-]?password|authorization|otp|verification[_-]?code|session[_-]?id"

    private const val BLUETOOTH_BASE_UUID_SUFFIX = "-0000-1000-8000-00805f9b34fb"

    private val rules: List<Rule> = listOf(
        // HTTP error bodies logged from non-2xx responses (keeps status code, strips upstream body).
        Rule(Regex("""(?i)\b((?:Remote server\s+)?HTTP\s+\d{3}\s*:\s*)(?!<error-body>)([^\s\n][^\n]*)""")) { m ->
            "${m.groupValues[1]}<error-body>"
        },
        // Voice questions, partial transcriptions, spoken replies, TTS excerpts and notifications in free-text logs.
        Rule(Regex("""(?i)\b(Question via [^\n:]{1,80}:\s*)(?!\(silence\)|<\d+ chars>)([^\s\n][^\n]*)""")) { m ->
            "${m.groupValues[1]}<${m.groupValues[2].length} chars>"
        },
        Rule(Regex("""(?i)\b(Partial #\d+\s+\+\d+\s*ms:\s*)(?!<\d+ chars>)([^\s\n][^\n]*)""")) { m ->
            "${m.groupValues[1]}<${m.groupValues[2].length} chars>"
        },
        Rule(Regex("""(?i)\b(SMART:\s*[^\n"]{1,40}?\bfor\s+)"([^"\n]*)"""")) { m ->
            "${m.groupValues[1]}<${m.groupValues[2].length} chars>"
        },
        Rule(Regex("""(?i)(\[(?:search|phone|camera)\]\s+)"([^"\n]*)"""")) { m ->
            "${m.groupValues[1]}<${m.groupValues[2].length} chars>"
        },
        Rule(Regex("""(?i)\b((?:Pro\s+\S+|Self-test(?:\s+image)?)\s+reply\s+in\s+[^\n:]{1,60}:\s*)(?!<\d+ chars>)([^\s\n][^\n]*)""")) { m ->
            "${m.groupValues[1]}<${m.groupValues[2].length} chars>"
        },
        Rule(Regex("""(?i)\b(Walking Aid frame described by the AI provider:\s*)(?!<\d+ chars>)([^\s\n][^\n]*)""")) { m ->
            "${m.groupValues[1]}<${m.groupValues[2].length} chars>"
        },
        Rule(Regex("""(?i)\b(On-device\s+[^\n:]{1,60}\s+from the transcript:\s*)(?!<\d+ chars>)([^\s\n][^\n]*)""")) { m ->
            "${m.groupValues[1]}<${m.groupValues[2].length} chars>"
        },
        Rule(Regex("""(?i)\b(IosSpeech(?:\s*:\s*|\s+)(?:start|finish)\s*\([^)\n]{0,60}\):\s*)(?!<\d+ chars>)([^\s\n][^\n]*)""")) { m ->
            "${m.groupValues[1]}<${m.groupValues[2].length} chars>"
        },
        Rule(Regex("""(?i)\b(Notification\s*\([^)\n]{1,80}\):\s*)(?!<\d+ chars>)([^\s\n][^\n]*)""")) { m ->
            "${m.groupValues[1]}<${m.groupValues[2].length} chars>"
        },
        Rule(Regex("""(?i)\b(Reminder\s+due:\s*)(?!<\d+ chars>|chars=\d+)([^\s\n][^\n]*)""")) { m ->
            "${m.groupValues[1]}<${m.groupValues[2].length} chars>"
        },
        // Content-bearing key/value pairs, quoted or to the end of the line.
        Rule(Regex("""(?i)\b($CONTENT_KEYS)(\s*[=:]\s*)"([^"\n]*)"""")) { m ->
            "${m.groupValues[1]}${m.groupValues[2]}<${m.groupValues[3].length} chars>"
        },
        Rule(Regex("""(?i)\b($CONTENT_KEYS)(\s*[=:]\s*)'([^'\n]*)'""")) { m ->
            "${m.groupValues[1]}${m.groupValues[2]}<${m.groupValues[3].length} chars>"
        },
        Rule(Regex("""(?i)\b($CONTENT_KEYS)(\s*[=:]\s*)([^\s"'<][^\n]*)""")) { m ->
            "${m.groupValues[1]}${m.groupValues[2]}<${m.groupValues[3].length} chars>"
        },
        // Custom OpenAI-compatible server URLs and URL userinfo credentials (HTTP(S) and WS(S)).
        Rule(Regex("""(?i)((?:https?|wss?)://)([^/\s:@]+:[^/\s@]+@)""")) { m ->
            "${m.groupValues[1]}<redacted>@"
        },
        Rule(Regex("""(?i)\b((?:chat|chatCompletion|chatCompletionStreaming)\s*->\s*)https?://[^\s"']+""")) { m ->
            "${m.groupValues[1]}<openai-url>"
        },
        Rule(Regex("""(?i)\b(remote[_-]?(?:base[_-]?)?url|openai[_-]?(?:base[_-]?)?url|base[_-]?url|custom[_-]?url)(\s*[=:]\s*)"?https?://[^\s"',;)}\]]+"?""")) { m ->
            "${m.groupValues[1]}${m.groupValues[2]}<redacted-url>"
        },
        Rule(Regex("""(?i)https?://[^\s/?#"']+(?:/[^\s?#"']*)?/v1/(?:chat/completions|completions|models|embeddings|responses|audio/[^\s?#"']+)\b[^\s"']*""")) {
            "<openai-url>"
        },
        // Auth headers (including multi-part values like Authorization: Basic/Bearer/Digest and Cookie).
        Rule(Regex("""(?i)\b(authorization\s*[=:]\s*)(?:bearer|basic|digest|token|apikey|api-key)\s+[^\s",;&)}\]]+""")) { m ->
            "${m.groupValues[1]}<redacted>"
        },
        Rule(Regex("""(?i)\b(set-cookie|cookie)(\s*[=:]\s*)(?!<redacted>)([^\s\n"'][^\n"']*)""")) { m ->
            "${m.groupValues[1]}${m.groupValues[2]}<redacted>"
        },
        Rule(Regex("""[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}""")) { "<email>" },
        Rule(Regex("""(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}""")) { "Bearer <token>" },
        Rule(Regex("""eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}""")) { "<jwt>" },
        Rule(Regex("""\bsk-[A-Za-z0-9_-]{16,}""")) { "<api-key>" },
        Rule(Regex("""\bhf_[A-Za-z0-9]{20,}""")) { "<hf-token>" },
        Rule(Regex("""\bAIza[0-9A-Za-z_-]{30,}""")) { "<api-key>" },
        Rule(Regex("""\bAR\|\d+\|[0-9a-fA-F]{16,}""")) { "<client-token>" },
        Rule(Regex("""\b(gh[pousr]_)[A-Za-z0-9]{20,}""")) { "<github-token>" },
        Rule(Regex("""\brelay_[A-Za-z0-9_-]{30,}""")) { "relay_<token>" },
        Rule(Regex("""(?i)(?<![A-Za-z0-9_])($SECRET_KEYS)(\s*[=:]\s*)"?(?!<(?:redacted|token|api-key|jwt|hf-token|client-token|github-token)>)[^\s",;&)}\]]{4,}"?""")) { m ->
            "${m.groupValues[1]}${m.groupValues[2]}<redacted>"
        },
        Rule(Regex("""(?i)((?:https?|wss?)://[^\s?#"']+)\?[^\s"'#]*""")) { m -> "${m.groupValues[1]}?<query>" },
        // Wi-Fi hotspot SSIDs / BSSIDs and Bluetooth/device identifiers.
        Rule(Regex("""(?i)\b((?:wifi[_-]?)?b?ssid)(\s*[=:]\s*)(?!<ssid>)(?:"[^"\n]*"|'[^'\n]*'|[^\s",;)}\]]+)""")) { m ->
            "${m.groupValues[1]}${m.groupValues[2]}<ssid>"
        },
        Rule(Regex("""(?i)\b((?:(?:Preparing to join|Already connected to)\s+Wi-Fi\s+hotspot|Wi-Fi\s+hotspot\s+connected):\s*)(?!<ssid>)([^\s\n][^\n]*)""")) { m ->
            "${m.groupValues[1]}<ssid>"
        },
        Rule(Regex("""(?i)\b((?:Glasses announced hotspot|the glasses announced)\s+)(?!<ssid>)([^\s\n]+)""")) { m ->
            "${m.groupValues[1]}<ssid>"
        },
        Rule(Regex("""(?i)\b(iOS did not join\s+)(?!<ssid>)([^\s\n:][^\n:]*)(:\s*)""")) { m ->
            "${m.groupValues[1]}<ssid>${m.groupValues[3]}"
        },
        Rule(Regex("""(?i)\b(no announcement;\s*joining\s+)(?!<ssid>)([^\s\n]+)(\s+again\b)""")) { m ->
            "${m.groupValues[1]}<ssid>${m.groupValues[3]}"
        },
        Rule(Regex("""(?i)\b(Still on\s+)(?!<ssid>)([^\s\n]+)(\s+after\s+\d+\s*ms;\s*removing its configuration)""")) { m ->
            "${m.groupValues[1]}<ssid>${m.groupValues[3]}"
        },
        Rule(Regex("""(?<![0-9A-Za-z])[0-9A-Fa-f]{2}([:_-])(?:[0-9A-Fa-f]{2}\1){4}[0-9A-Fa-f]{2}(?![0-9A-Za-z]|\1[0-9A-Fa-f]{2})""")) { m ->
            val parts = m.value.split(':', '-', '_')
            "XX:XX:XX:XX:${parts[4]}:${parts[5]}".uppercase()
        },
        Rule(Regex("""\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b""")) { m ->
            if (m.value.endsWith(BLUETOOTH_BASE_UUID_SUFFIX, ignoreCase = true)) m.value else "<uuid>"
        },
        // Long random-looking runs (tokens, keys) that no rule above named. Requires letters and digits.
        Rule(Regex("""[A-Za-z0-9_+/=-]{40,}""")) { m ->
            val v = m.value
            if (v.any(Char::isDigit) && v.any(Char::isUpperCase) && v.any(Char::isLowerCase)) "<secret:${v.length}>" else v
        },
    )

    fun redact(text: String): Result {
        if (text.isEmpty()) return Result(text, 0)
        var count = 0
        var current = text
        for (rule in rules) {
            current = rule.regex.replace(current) { match ->
                val replacement = rule.replace(match)
                if (replacement != match.value) count++
                replacement
            }
        }
        return Result(current, count)
    }

    fun redactText(text: String): String = redact(text).text
}
