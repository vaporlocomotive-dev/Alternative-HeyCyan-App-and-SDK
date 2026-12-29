package com.fersaiyan.cyanbridge.shared.platform

import com.fersaiyan.cyanbridge.shared.backup.BackupZipLimits
import com.fersaiyan.cyanbridge.shared.devices.memomind.webplugin.RawInflater
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.UByteVar
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.alloc
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.reinterpret
import kotlinx.cinterop.usePinned
import platform.zlib.MAX_WBITS
import platform.zlib.Z_FINISH
import platform.zlib.Z_NO_FLUSH
import platform.zlib.Z_OK
import platform.zlib.Z_STREAM_END
import platform.zlib.inflate
import platform.zlib.inflateEnd
import platform.zlib.inflateInit2
import platform.zlib.z_stream

/**
 * Raw DEFLATE (ZIP method 8) through the system zlib, for backups written by Android's ZipOutputStream.
 * Rejects sizes beyond [MAX_INFLATE_BYTES] up front, grows output buffers incrementally so an unverified or
 * spoofed [expectedSize] never triggers a huge upfront heap allocation, and fails if the stream produces more
 * or fewer than [expectedSize] bytes.
 */
@OptIn(ExperimentalForeignApi::class)
object IosZlibInflater : RawInflater {
    const val MAX_INFLATE_BYTES: Int = BackupZipLimits.MAX_ENTRY_BYTES
    private const val INITIAL_BUFFER_BYTES: Int = 64 * 1024

    override fun inflate(compressed: ByteArray, expectedSize: Int): ByteArray {
        require(expectedSize in 0..MAX_INFLATE_BYTES) {
            "Invalid or oversized entry size: $expectedSize (max $MAX_INFLATE_BYTES)"
        }
        if (compressed.isEmpty()) {
            if (expectedSize == 0) return ByteArray(0)
            error("Corrupt compressed entry")
        }
        var output = ByteArray(minOf(expectedSize, INITIAL_BUFFER_BYTES))
        var written = 0
        val extraProbe = ByteArray(1)
        var inputOffset = 0
        memScoped {
            val stream = alloc<z_stream>()
            stream.zalloc = null
            stream.zfree = null
            stream.opaque = null
            stream.avail_in = 0u
            stream.next_in = null
            // Negative window bits: a raw stream without the zlib header, as ZIP stores it.
            check(inflateInit2(stream.ptr, -MAX_WBITS) == Z_OK) { "zlib could not start" }
            try {
                while (true) {
                    if (written == expectedSize) {
                        val result = compressed.usePinned { input ->
                            extraProbe.usePinned { out ->
                                stream.next_in = if (inputOffset < compressed.size) {
                                    input.addressOf(inputOffset).reinterpret<UByteVar>()
                                } else {
                                    null
                                }
                                stream.avail_in = (compressed.size - inputOffset).toUInt()
                                stream.next_out = out.addressOf(0).reinterpret<UByteVar>()
                                stream.avail_out = 1u
                                val rc = inflate(stream.ptr, Z_FINISH)
                                inputOffset = compressed.size - stream.avail_in.toInt()
                                rc
                            }
                        }
                        val extraProduced = 1 - stream.avail_out.toInt()
                        check(extraProduced == 0 && result == Z_STREAM_END) { "Compressed entry has the wrong size" }
                        break
                    }
                    if (written == output.size) {
                        val nextCapacity = minOf(expectedSize, maxOf(output.size * 2, INITIAL_BUFFER_BYTES))
                        output = output.copyOf(nextCapacity)
                    }
                    val space = output.size - written
                    val result = compressed.usePinned { input ->
                        output.usePinned { out ->
                            stream.next_in = if (inputOffset < compressed.size) {
                                input.addressOf(inputOffset).reinterpret<UByteVar>()
                            } else {
                                null
                            }
                            stream.avail_in = (compressed.size - inputOffset).toUInt()
                            stream.next_out = out.addressOf(written).reinterpret<UByteVar>()
                            stream.avail_out = space.toUInt()
                            val rc = inflate(stream.ptr, Z_NO_FLUSH)
                            inputOffset = compressed.size - stream.avail_in.toInt()
                            rc
                        }
                    }
                    val produced = space - stream.avail_out.toInt()
                    written += produced
                    if (result == Z_STREAM_END) {
                        check(written == expectedSize) { "Compressed entry has the wrong size" }
                        break
                    }
                    check(result == Z_OK && (produced > 0 || inputOffset < compressed.size)) {
                        "Corrupt compressed entry (zlib $result)"
                    }
                }
                check(stream.total_out.toLong() == expectedSize.toLong()) { "Compressed entry has the wrong size" }
            } finally {
                inflateEnd(stream.ptr)
            }
        }
        return if (output.size == expectedSize) output else output.copyOf(expectedSize)
    }
}
