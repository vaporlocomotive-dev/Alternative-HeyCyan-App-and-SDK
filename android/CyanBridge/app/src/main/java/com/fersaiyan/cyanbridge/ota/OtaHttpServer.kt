package com.fersaiyan.cyanbridge.ota

import android.util.Log
import java.io.File
import java.net.BindException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket

/**
 * Minimal HTTP server that serves a single file to the glasses during OTA.
 *
 * The glasses' ai_glass_ota agent does a plain HTTP GET to fetch the .swu file.
 * This server binds to the phone's P2P IP and serves the firmware from [serveFile].
 */
class OtaHttpServer(
    private val port: Int = 8080,
) {
    private var serverSocket: ServerSocket? = null
    @Volatile
    private var activeClient: Socket? = null
    private var serveFile: File? = null
    @Volatile
    private var boundHost: String = "127.0.0.1"

    @Volatile
    private var running = false

    val isRunning: Boolean get() = running

    @Synchronized
    fun start(file: File, bindAddress: String) {
        val restarting = running
        if (restarting) {
            Log.w(TAG, "Server already running, stopping previous instance")
            stop()
        }
        val socket = bindSocket(bindAddress, retryAfterClose = restarting)
        boundHost = bindAddress.trim().lowercase()
        serveFile = file
        serverSocket = socket
        running = true
        Log.i(TAG, "Listening on $bindAddress:$port, serving ${file.name} (${file.length()} bytes)")
        Thread(
            {
                try {
                    while (running && serverSocket === socket) {
                        try {
                            val client = socket.accept()
                            client.soTimeout = CLIENT_READ_TIMEOUT_MS
                            val shouldHandle = synchronized(this@OtaHttpServer) {
                                if (running && serverSocket === socket) {
                                    activeClient = client
                                    true
                                } else {
                                    false
                                }
                            }
                            if (!shouldHandle) {
                                client.close()
                                continue
                            }
                            try {
                                handleClient(client, file)
                            } finally {
                                if (activeClient === client) activeClient = null
                            }
                        } catch (e: Exception) {
                            if (running && serverSocket === socket) {
                                Log.e(TAG, "Accept error: ${e.message}")
                            }
                        }
                    }
                } catch (e: Exception) {
                    if (running && serverSocket === socket) Log.e(TAG, "Server error: ${e.message}", e)
                } finally {
                    synchronized(this@OtaHttpServer) {
                        if (serverSocket === socket) {
                            serverSocket = null
                            serveFile = null
                            running = false
                        }
                    }
                }
            },
            "OtaHttpServer",
        ).start()
    }

    @Synchronized
    fun stop() {
        running = false
        val client = activeClient
        activeClient = null
        try {
            serverSocket?.close()
        } catch (_: Exception) {
        }
        serverSocket = null
        try {
            client?.close()
        } catch (_: Exception) {
        }
        serveFile = null
        Log.i(TAG, "Stopped")
    }

    private fun bindSocket(bindAddress: String, retryAfterClose: Boolean): ServerSocket {
        val attempts = if (retryAfterClose) BIND_RETRY_ATTEMPTS else 1
        var lastBindError: BindException? = null
        repeat(attempts) { attempt ->
            val socket = ServerSocket()
            try {
                socket.reuseAddress = true
                socket.bind(InetSocketAddress(InetAddress.getByName(bindAddress), port))
                return socket
            } catch (e: BindException) {
                lastBindError = e
                runCatching { socket.close() }
                if (attempt + 1 < attempts) {
                    try {
                        Thread.sleep(BIND_RETRY_DELAY_MS)
                    } catch (interrupted: InterruptedException) {
                        Thread.currentThread().interrupt()
                        throw e
                    }
                }
            } catch (e: Exception) {
                runCatching { socket.close() }
                throw e
            }
        }
        throw lastBindError ?: BindException("Unable to bind OTA HTTP server to $bindAddress:$port")
    }

    private fun handleClient(socket: Socket, file: File) {
        try {
            val rawHeaders = readBoundedHeaders(socket.getInputStream()) ?: return
            val lines = rawHeaders.split("\r\n").filter { it.isNotEmpty() }
            val requestLine = lines.firstOrNull() ?: return
            val headerLines = lines.drop(1)
            val hasForbiddenBrowserHeader = headerLines.any { line ->
                val name = line.substringBefore(':').trim()
                name.equals("Origin", ignoreCase = true) || name.startsWith("Sec-Fetch-", ignoreCase = true)
            }
            val hostHeader = headerLines.firstOrNull {
                it.substringBefore(':').trim().equals("Host", ignoreCase = true)
            }?.substringAfter(':')?.trim()
            if (hasForbiddenBrowserHeader || (hostHeader != null && !isAllowedHost(hostHeader))) {
                val resp = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                socket.getOutputStream().write(resp.toByteArray())
                return
            }

            val parts = requestLine.split(' ')
            val validGet = parts.size == 3 &&
                parts[0] == "GET" &&
                parts[1].startsWith("/") &&
                (parts[2] == "HTTP/1.1" || parts[2] == "HTTP/1.0")
            if (validGet) {
                val out = socket.getOutputStream()
                val header = buildString {
                    append("HTTP/1.1 200 OK\r\n")
                    append("Content-Type: application/octet-stream\r\n")
                    append("Content-Length: ${file.length()}\r\n")
                    append("Connection: close\r\n")
                    append("\r\n")
                }
                out.write(header.toByteArray())
                file.inputStream().use { fis ->
                    val buf = ByteArray(8192)
                    var read: Int
                    while (fis.read(buf).also { read = it } > 0) {
                        out.write(buf, 0, read)
                        out.flush()
                    }
                }
                Log.i(TAG, "Served ${file.name} to ${socket.inetAddress.hostAddress}")
            } else {
                val resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                socket.getOutputStream().write(resp.toByteArray())
            }
        } catch (e: Exception) {
            if (running && activeClient === socket) Log.e(TAG, "Client error: ${e.message}")
        } finally {
            try {
                socket.close()
            } catch (_: Exception) {
            }
        }
    }

    private fun readBoundedHeaders(input: java.io.InputStream): String? {
        val sb = StringBuilder()
        var lineCount = 0
        var prev = -1
        while (sb.length < MAX_HEADER_BYTES) {
            val b = input.read()
            if (b < 0) break
            sb.append(b.toChar())
            if (b == '\n'.code) {
                lineCount++
                if (lineCount > MAX_HEADER_LINES) return null
                if (sb.endsWith("\r\n\r\n") || prev == '\n'.code) {
                    return sb.toString().replace("\r\n", "\n").replace("\n", "\r\n")
                }
            }
            prev = b
        }
        return null
    }

    private fun isAllowedHost(rawHost: String): Boolean {
        val trimmed = rawHost.trim().lowercase()
        if (trimmed.isEmpty() || '@' in trimmed) return false
        if (trimmed.count { it == ':' } > 1) return false
        val host = trimmed.substringBefore(':')
        val portPart = if (':' in trimmed) trimmed.substringAfter(':') else null
        if (portPart != null && portPart.toIntOrNull() != port) return false
        return host == boundHost || host == "127.0.0.1" || host == "localhost"
    }

    companion object {
        private const val TAG = "OtaHttpServer"
        private const val CLIENT_READ_TIMEOUT_MS = 10_000
        private const val BIND_RETRY_ATTEMPTS = 5
        private const val BIND_RETRY_DELAY_MS = 25L
        private const val MAX_HEADER_BYTES = 8 * 1024
        private const val MAX_HEADER_LINES = 64
    }
}
