package com.fersaiyan.cyanbridge.shared.security

import com.fersaiyan.cyanbridge.shared.devices.eyevue.EyevueProtocol
import com.fersaiyan.cyanbridge.shared.devices.memomind.webplugin.MmpkgException
import com.fersaiyan.cyanbridge.shared.devices.memomind.webplugin.MmpkgFixture
import com.fersaiyan.cyanbridge.shared.devices.memomind.webplugin.MmpkgZip
import com.fersaiyan.cyanbridge.shared.devices.tunebuds.TuneBudsFrameDecoder
import com.fersaiyan.cyanbridge.shared.glasses.HeyCyanThumbnailFrames
import com.fersaiyan.cyanbridge.shared.media.rtmp.RtmpChunkDecoder
import com.fersaiyan.cyanbridge.shared.media.rtmp.RtmpProtocolException
import com.fersaiyan.cyanbridge.shared.media.rtsp.RtspDescription
import com.fersaiyan.cyanbridge.shared.media.rtsp.RtspFormatException
import com.fersaiyan.cyanbridge.shared.media.rtsp.RtspMessage
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class ParserSecurityHardeningTest {
    @Test
    fun mmpkgZipRejectsSignedOverflowCompressedSize() {
        val archive = MmpkgFixture.zip(listOf(MmpkgFixture.Entry("index.html", "ok".encodeToByteArray())))
        // Locate central directory header (PK\x01\x02) and patch compressedSize (offset +20) to 0x80000000 (negative Int).
        var cdOffset = -1
        for (i in 0 until archive.size - 4) {
            if (archive[i] == 0x50.toByte() && archive[i + 1] == 0x4B.toByte() &&
                archive[i + 2] == 0x01.toByte() && archive[i + 3] == 0x02.toByte()
            ) {
                cdOffset = i
                break
            }
        }
        assertTrue(cdOffset >= 0)
        val mutated = archive.copyOf()
        mutated[cdOffset + 20] = 0x00
        mutated[cdOffset + 21] = 0x00
        mutated[cdOffset + 22] = 0x00
        mutated[cdOffset + 23] = 0x80.toByte()

        assertFailsWith<MmpkgException> {
            MmpkgZip.read(mutated, MmpkgFixture.noInflate)
        }
    }

    @Test
    fun heyCyanThumbnailAssemblerEnforcesPacketAndByteCaps() {
        val overPacketCap = HeyCyanThumbnailFrames.Assembler(maxBytes = 1024, maxPackets = 2)
        assertFailsWith<IllegalArgumentException> {
            overPacketCap.accept(HeyCyanThumbnailFrames.Packet(total = 3, index = 0, data = ByteArray(10)))
        }

        val overByteCap = HeyCyanThumbnailFrames.Assembler(maxBytes = 16, maxPackets = 4)
        overByteCap.accept(HeyCyanThumbnailFrames.Packet(total = 2, index = 0, data = ByteArray(12)))
        assertFailsWith<IllegalArgumentException> {
            overByteCap.accept(HeyCyanThumbnailFrames.Packet(total = 2, index = 1, data = ByteArray(12)))
        }
    }

    @Test
    fun tuneBudsFrameDecoderDropsOversizedUnterminatedAiEnvelope() {
        val decoder = TuneBudsFrameDecoder()
        val start = byteArrayOf(0x55, 0xAA.toByte()) + ByteArray(TuneBudsFrameDecoder.MAX_BUFFERED_BYTES - 10)
        assertTrue(decoder.append(start).isEmpty())
        val before = decoder.malformedFrameCount
        assertTrue(decoder.append(ByteArray(1024)).isEmpty())
        assertTrue(decoder.malformedFrameCount > before)
    }

    @Test
    fun rtmpChunkDecoderEnforcesStreamAndInFlightPayloadCaps() {
        // Format-0 first chunk of a 200-byte message (chunkSize=128 -> 128 bytes consumed, 72 remaining in flight).
        fun firstChunkOf(csid: Int, msgLen: Int): ByteArray = byteArrayOf(
            csid.toByte(), // fmt=0, csid
            0, 0, 0, // ts
            ((msgLen shr 16) and 0xFF).toByte(), ((msgLen shr 8) and 0xFF).toByte(), (msgLen and 0xFF).toByte(),
            9, // video
            1, 0, 0, 0, // streamId
        ) + ByteArray(RtmpChunkDecoder.DEFAULT_CHUNK_SIZE)

        val streamCapDecoder = RtmpChunkDecoder(maxMessageBytes = 1024, maxChunkStreams = 2)
        streamCapDecoder.feed(firstChunkOf(3, 200))
        streamCapDecoder.feed(firstChunkOf(4, 200))
        assertFailsWith<RtmpProtocolException> {
            streamCapDecoder.feed(firstChunkOf(5, 200))
        }

        // In-flight payload byte budget across streams (limit = maxMessageBytes * 2 = 512).
        // With default chunkSize=128 and msgLen=200, each stream holds 200 bytes in flight.
        val inflightDecoder = RtmpChunkDecoder(maxMessageBytes = 256, maxChunkStreams = 10)
        inflightDecoder.feed(firstChunkOf(3, 200))
        inflightDecoder.feed(firstChunkOf(4, 200))
        assertFailsWith<RtmpProtocolException> {
            inflightDecoder.feed(firstChunkOf(5, 200))
        }
    }

    @Test
    fun rtspDescriptionRejectsExcessiveTrackCount() {
        val manyTracks = buildString {
            appendLine("v=0")
            appendLine("o=- 1 1 IN IP4 0.0.0.0")
            appendLine("s=Test")
            appendLine("t=0 0")
            repeat(20) { i ->
                appendLine("m=video 0 RTP/AVP 96")
                appendLine("a=control:track${i + 1}")
            }
        }
        assertFailsWith<RtspFormatException> {
            RtspDescription.parse(
                RtspMessage(listOf("RTSP/1.0 200 OK"), manyTracks.encodeToByteArray()),
                "rtsp://127.0.0.1:8554/live/",
            ) { base, control -> "$base$control" }
        }
    }

    @Test
    fun eyevueMediaListDropsUnsafeFilenames() {
        val xml = """
            <LIST>
                <FILE><NAME>20260101_001.jpg</NAME></FILE>
                <FILE><NAME>../../secret..jpg</NAME></FILE>
                <FILE><NAME>bad:name.jpg</NAME></FILE>
            </LIST>
        """.trimIndent()
        assertEquals(listOf("20260101_001.jpg"), EyevueProtocol.parseMediaList(xml))
    }
}
