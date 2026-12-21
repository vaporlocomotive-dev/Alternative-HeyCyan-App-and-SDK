package com.fersaiyan.cyanbridge.shared.platform

import com.fersaiyan.cyanbridge.shared.ai.OpenAiCompatible
import com.fersaiyan.cyanbridge.shared.security.UrlSecurityPolicy
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.ObjCSignatureOverride
import kotlinx.cinterop.readBytes
import kotlinx.coroutines.suspendCancellableCoroutine
import platform.Foundation.NSData
import platform.Foundation.NSHTTPURLResponse
import platform.Foundation.NSFileManager
import platform.Foundation.NSFileSize
import platform.Foundation.NSMutableURLRequest
import platform.Foundation.NSNumber
import platform.Foundation.NSString
import platform.Foundation.NSURL
import platform.Foundation.NSURLRequest
import platform.Foundation.NSURLSession
import platform.Foundation.NSURLSessionConfiguration
import platform.Foundation.NSURLSessionTask
import platform.Foundation.NSURLSessionTaskDelegateProtocol
import platform.Foundation.NSUTF8StringEncoding
import platform.Foundation.NSUUID
import platform.Foundation.HTTPBody
import platform.Foundation.HTTPMethod
import platform.Foundation.allHTTPHeaderFields
import platform.Foundation.dataTaskWithRequest
import platform.Foundation.dataUsingEncoding
import platform.Foundation.downloadTaskWithRequest
import platform.Foundation.setValue
import platform.darwin.NSObject

@OptIn(ExperimentalForeignApi::class)
actual class PlatformHttpClient actual constructor() {

    actual suspend fun get(url: String, headers: Map<String, String>): HttpResponse {
        val request = NSMutableURLRequest(NSURL(string = url))
        request.HTTPMethod = "GET"
        safeHeaders(url, headers).forEach { (k, v) -> request.setValue(v, forHTTPHeaderField = k) }
        return executeRequest(request)
    }

    actual suspend fun post(url: String, body: String, headers: Map<String, String>): HttpResponse {
        val request = NSMutableURLRequest(NSURL(string = url))
        request.HTTPMethod = "POST"
        request.HTTPBody = (body as NSString).dataUsingEncoding(NSUTF8StringEncoding)
        val filtered = safeHeaders(url, headers)
        filtered.forEach { (k, v) -> request.setValue(v, forHTTPHeaderField = k) }
        if (filtered.keys.none { it.equals("Content-Type", ignoreCase = true) }) {
            request.setValue("application/json; charset=UTF-8", forHTTPHeaderField = "Content-Type")
        }
        return executeRequest(request)
    }

    actual suspend fun postMultipart(
        url: String,
        parts: Map<String, String>,
        files: Map<String, ByteArray>,
        headers: Map<String, String>,
    ): HttpResponse {
        val boundary = "----CyanBridgeBoundary${NSUUID().UUIDString.replace("-", "")}"
        val request = NSMutableURLRequest(NSURL(string = url))
        request.HTTPMethod = "POST"
        request.setValue("multipart/form-data; boundary=$boundary", forHTTPHeaderField = "Content-Type")
        safeHeaders(url, headers).forEach { (k, v) -> request.setValue(v, forHTTPHeaderField = k) }

        val chunks = mutableListOf<ByteArray>()
        fun appendText(value: String) {
            chunks += value.encodeToByteArray()
        }

        parts.forEach { (name, value) ->
            val safeName = sanitizeMultipartName(name)
            appendText("--$boundary\r\n")
            appendText("Content-Disposition: form-data; name=\"$safeName\"\r\n\r\n")
            appendText("$value\r\n")
        }
        files.forEach { (name, data) ->
            val safeName = sanitizeMultipartName(name)
            appendText("--$boundary\r\n")
            appendText("Content-Disposition: form-data; name=\"$safeName\"; filename=\"$safeName\"\r\n")
            appendText("Content-Type: application/octet-stream\r\n\r\n")
            chunks += data.copyOf()
            appendText("\r\n")
        }
        appendText("--$boundary--\r\n")
        val body = ByteArray(chunks.sumOf { it.size })
        var offset = 0
        chunks.forEach { chunk ->
            chunk.copyInto(body, destinationOffset = offset)
            offset += chunk.size
        }
        request.HTTPBody = body.toIosNSData()
        return executeRequest(request)
    }

    actual suspend fun download(
        url: String,
        destinationPath: String,
        headers: Map<String, String>,
        onProgress: ((bytesReceived: Long, totalBytes: Long?) -> Unit)?,
    ): HttpResponse = suspendCancellableCoroutine { cont ->
        val request = NSMutableURLRequest(NSURL(string = url))
        request.HTTPMethod = "GET"
        safeHeaders(url, headers).forEach { (k, v) -> request.setValue(v, forHTTPHeaderField = k) }
        val task = noRedirectSession.downloadTaskWithRequest(request) { location, response, error ->
            if (error != null) {
                cont.resumeWith(Result.failure(Exception(error.localizedDescription)))
                return@downloadTaskWithRequest
            }
            val httpResponse = response as? NSHTTPURLResponse
            val statusCode = httpResponse?.statusCode?.toInt() ?: -1
            val headerMap = httpResponse?.allHeaderFields?.mapKeys { it.key.toString() }
                ?.mapValues { listOf(it.value.toString()) } ?: emptyMap()
            val downloadedFileSize = if (statusCode in 200..299 && location?.path != null) {
                val tempPath = location.path!!
                val fileManager = NSFileManager.defaultManager
                val fileSize = (fileManager.attributesOfItemAtPath(tempPath, null)?.get(NSFileSize) as? NSNumber)?.longLongValue ?: 0L
                if (fileManager.fileExistsAtPath(destinationPath)) {
                    fileManager.removeItemAtPath(destinationPath, error = null)
                }
                val moved = fileManager.moveItemAtPath(tempPath, toPath = destinationPath, error = null)
                if (!moved) {
                    cont.resumeWith(Result.failure(IllegalStateException("Unable to store downloaded file at $destinationPath")))
                    return@downloadTaskWithRequest
                }
                onProgress?.invoke(fileSize, fileSize)
                fileSize
            } else {
                null
            }
            cont.resumeWith(
                Result.success(
                    HttpResponse(
                        statusCode = statusCode,
                        headers = headerMap,
                        body = "",
                        downloadedFileSize = downloadedFileSize,
                    ),
                ),
            )
        }
        cont.invokeOnCancellation { task.cancel() }
        task.resume()
    }

    actual fun close() {}

    private suspend fun executeRequest(request: NSMutableURLRequest): HttpResponse = suspendCancellableCoroutine { cont ->
        val task = noRedirectSession.dataTaskWithRequest(request) { data, response, error ->
            if (error != null) {
                cont.resumeWith(Result.failure(Exception(error.localizedDescription)))
                return@dataTaskWithRequest
            }
            val httpResponse = response as? NSHTTPURLResponse
            val statusCode = httpResponse?.statusCode?.toInt() ?: -1
            val headerMap = httpResponse?.allHeaderFields?.mapKeys { it.key.toString() }
                ?.mapValues { listOf(it.value.toString()) } ?: emptyMap()
            if (data != null && !isWithinResponseCap(data.length)) {
                cont.resumeWith(Result.failure(Exception(responseCapErrorMessage())))
                return@dataTaskWithRequest
            }
            val bodyBytes = data?.toByteArray()
            val body = bodyBytes?.decodeToString().orEmpty()

            cont.resumeWith(Result.success(
                HttpResponse(
                    statusCode = statusCode,
                    headers = headerMap,
                    body = body,
                    bodyBytes = bodyBytes,
                )
            ))
        }
        cont.invokeOnCancellation { task.cancel() }
        task.resume()
    }

    private fun safeHeaders(url: String, headers: Map<String, String>): Map<String, String> =
        if (OpenAiCompatible.isCredentialTransportAllowed(url)) headers else UrlSecurityPolicy.stripSensitiveHeaders(headers)

    private companion object {
        private val noRedirectDelegate = NoRedirectSessionDelegate()
        private val noRedirectSession: NSURLSession by lazy {
            NSURLSession.sessionWithConfiguration(
                NSURLSessionConfiguration.defaultSessionConfiguration,
                delegate = noRedirectDelegate,
                delegateQueue = null,
            )
        }
    }
}

/** Refuses automatic HTTP redirects so credentials, tokens, and cookies never cross origins or downgrade to HTTP. */
@OptIn(ExperimentalForeignApi::class)
internal class NoRedirectSessionDelegate : NSObject(), NSURLSessionTaskDelegateProtocol {
    @ObjCSignatureOverride
    override fun URLSession(
        session: NSURLSession,
        task: NSURLSessionTask,
        willPerformHTTPRedirection: NSHTTPURLResponse,
        newRequest: NSURLRequest,
        completionHandler: (NSURLRequest?) -> Unit,
    ) {
        completionHandler(null)
    }
}

/**
 * Shared iOS NSURLSession for CDN file downloads (e.g. Hugging Face / GitHub releases) that legitimately redirect
 * across HTTPS origins: blocks any HTTPS -> HTTP downgrade and strips sensitive headers on cross-origin hops.
 */
@OptIn(ExperimentalForeignApi::class)
internal object HttpsCdnDownloadSession {
    private val delegate = HttpsCdnRedirectDelegate()

    val session: NSURLSession by lazy {
        NSURLSession.sessionWithConfiguration(
            NSURLSessionConfiguration.defaultSessionConfiguration,
            delegate = delegate,
            delegateQueue = null,
        )
    }

    internal class HttpsCdnRedirectDelegate : NSObject(), NSURLSessionTaskDelegateProtocol {
        @ObjCSignatureOverride
        override fun URLSession(
            session: NSURLSession,
            task: NSURLSessionTask,
            willPerformHTTPRedirection: NSHTTPURLResponse,
            newRequest: NSURLRequest,
            completionHandler: (NSURLRequest?) -> Unit,
        ) {
            val fromUrl = willPerformHTTPRedirection.URL?.absoluteString
            val toUrl = newRequest.URL?.absoluteString
            if (!UrlSecurityPolicy.isSafeRedirectTarget(fromUrl, toUrl, allowCrossOriginHttps = true)) {
                completionHandler(null)
                return
            }
            if (UrlSecurityPolicy.isSameOrigin(fromUrl, toUrl)) {
                completionHandler(newRequest)
                return
            }
            val stripped = (newRequest.mutableCopy() as? NSMutableURLRequest) ?: run {
                completionHandler(null)
                return
            }
            newRequest.allHTTPHeaderFields?.keys?.forEach { rawKey ->
                val key = rawKey?.toString() ?: return@forEach
                if (UrlSecurityPolicy.isSensitiveHeaderName(key)) {
                    stripped.setValue(null, forHTTPHeaderField = key)
                }
            }
            completionHandler(stripped)
        }
    }
}

@OptIn(ExperimentalForeignApi::class)
private fun NSData.toByteArray(): ByteArray? {
    if (length == 0uL || length > Int.MAX_VALUE.toULong()) return ByteArray(0)
    val ptr = this.bytes ?: return null
    return ptr.readBytes(length.toInt())
}

internal fun sanitizeMultipartName(name: String): String =
    name.replace(Regex("[\\r\\n\"]"), "_")
