package com.fersaiyan.cyanbridge.ota

import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(manifest = Config.NONE, sdk = [34])
class OtaHttpServerTest {
    @Test
    fun `server binds synchronously serves file and stops`() {
        val firmware = Files.createTempFile("ota-http-", ".swu").toFile().apply {
            writeBytes("firmware-body".toByteArray())
        }
        val port = unusedLoopbackPort()
        val server = OtaHttpServer(port)

        try {
            server.start(firmware, "127.0.0.1")
            assertTrue(server.isRunning)

            val response = request(port)
            assertTrue(response.startsWith("HTTP/1.1 200 OK\r\n"))
            assertTrue(response.endsWith("firmware-body"))

            server.stop()
            assertFalse(server.isRunning)
        } finally {
            server.stop()
            firmware.delete()
        }
    }

    @Test
    fun `restarting the same instance does not let the old thread stop the new server`() {
        val firmware = Files.createTempFile("ota-http-restart-", ".swu").toFile().apply {
            writeBytes("restart-body".toByteArray())
        }
        val port = unusedLoopbackPort()
        val server = OtaHttpServer(port)

        try {
            server.start(firmware, "127.0.0.1")
            server.start(firmware, "127.0.0.1")
            Thread.sleep(100)

            assertTrue(server.isRunning)
            val response = request(port)
            assertTrue(response.endsWith("restart-body"))
            assertFalse(response.contains("Access-Control-Allow-Origin", ignoreCase = true))
        } finally {
            server.stop()
            firmware.delete()
        }
    }

    @Test
    fun `rejects cross-origin headers and dns-rebound Host headers`() {
        val firmware = Files.createTempFile("ota-http-sec-", ".swu").toFile().apply {
            writeBytes("secret-firmware".toByteArray())
        }
        val port = unusedLoopbackPort()
        val server = OtaHttpServer(port)

        try {
            server.start(firmware, "127.0.0.1")

            val withOrigin = rawRequest(port, "GET /firmware.swu HTTP/1.1\r\nHost: 127.0.0.1:$port\r\nOrigin: https://evil.example\r\n\r\n")
            assertTrue(withOrigin.startsWith("HTTP/1.1 403 Forbidden\r\n"))
            assertFalse(withOrigin.contains("secret-firmware"))

            val withSecFetch = rawRequest(port, "GET /firmware.swu HTTP/1.1\r\nHost: 127.0.0.1:$port\r\nSec-Fetch-Site: cross-site\r\n\r\n")
            assertTrue(withSecFetch.startsWith("HTTP/1.1 403 Forbidden\r\n"))

            val reboundHost = rawRequest(port, "GET /firmware.swu HTTP/1.1\r\nHost: rebind.attacker.example:$port\r\n\r\n")
            assertTrue(reboundHost.startsWith("HTTP/1.1 403 Forbidden\r\n"))
            assertFalse(reboundHost.contains("secret-firmware"))
        } finally {
            server.stop()
            firmware.delete()
        }
    }

    private fun request(port: Int): String = rawRequest(port, "GET /firmware.swu HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")

    private fun rawRequest(port: Int, raw: String): String = Socket().use { socket ->
        socket.soTimeout = 2_000
        socket.connect(InetSocketAddress("127.0.0.1", port), 2_000)
        socket.getOutputStream().apply {
            write(raw.toByteArray(StandardCharsets.ISO_8859_1))
            flush()
        }
        String(socket.getInputStream().readBytes(), StandardCharsets.ISO_8859_1)
    }

    private fun unusedLoopbackPort(): Int = ServerSocket(0).use { it.localPort }
}
