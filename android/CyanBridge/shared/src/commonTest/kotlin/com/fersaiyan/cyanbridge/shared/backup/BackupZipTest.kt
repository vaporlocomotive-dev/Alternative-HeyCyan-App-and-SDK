package com.fersaiyan.cyanbridge.shared.backup

import com.fersaiyan.cyanbridge.shared.devices.memomind.webplugin.RawInflater
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class BackupZipTest {
    private val noInflate = RawInflater { _, _ -> error("stored entries need no inflater") }

    private fun write(entries: List<Pair<String, ByteArray>>, modifiedAtMs: Long = 1_765_190_430_000L): ByteArray {
        val parts = mutableListOf<ByteArray>()
        val writer = BackupZipWriter({ bytes, offset, length -> parts += bytes.copyOfRange(offset, offset + length) }, modifiedAtMs)
        entries.forEach { (name, content) -> writer.putEntry(name, content) }
        writer.finish()
        return parts.fold(ByteArray(0)) { archive, part -> archive + part }
    }

    private fun u16(data: ByteArray, offset: Int) = (data[offset].toInt() and 0xFF) or ((data[offset + 1].toInt() and 0xFF) shl 8)

    private fun u32(data: ByteArray, offset: Int) = u16(data, offset).toLong() or (u16(data, offset + 2).toLong() shl 16)

    @Test
    fun writtenArchiveReadsBack() {
        val audio = ByteArray(1_000) { (it * 31).toByte() }
        val archive = write(
            listOf(
                LocalDataBackupFormat.MANIFEST_ENTRY to "{}".encodeToByteArray(),
                LocalDataBackupFormat.MEMORY_PREFIX + "daily_facts/2026-12-08.md" to "- Olá café ☕".encodeToByteArray(),
                LocalDataBackupFormat.RECORDINGS_PREFIX + "meeting-1.m4a" to audio,
                LocalDataBackupFormat.MEMORY_PREFIX + "empty.md" to ByteArray(0),
            ),
        )
        assertTrue(BackupZipReader.isZip(archive))
        val entries = BackupZipReader.entries(archive)
        assertEquals(4, entries.size)
        assertEquals(LocalDataBackupFormat.MEMORY_PREFIX + "daily_facts/2026-12-08.md", entries[1].name)
        assertEquals("- Olá café ☕", BackupZipReader.read(archive, entries[1], noInflate).decodeToString())
        assertContentEquals(audio, BackupZipReader.read(archive, entries[2], noInflate))
        assertEquals(0, BackupZipReader.read(archive, entries[3], noInflate).size)
    }

    /** java.util.zip.ZipInputStream (Android's import) needs STORED entries with sizes in the local header. */
    @Test
    fun localHeadersCarrySizesAndNoDataDescriptor() {
        val content = "hello".encodeToByteArray()
        val archive = write(listOf("cyanbridge_backup_v1/chats.json" to content))
        assertEquals(0x04034b50L, u32(archive, 0))
        val flags = u16(archive, 6)
        assertEquals(0x0800, flags and 0x0800, "UTF-8 names")
        assertEquals(0, flags and 0x0008, "no data descriptor")
        assertEquals(0, u16(archive, 8), "STORED")
        assertEquals(0x3610a686L, u32(archive, 14), "CRC-32 of hello")
        assertEquals(5L, u32(archive, 18))
        assertEquals(5L, u32(archive, 22))
    }

    @Test
    fun readsDeflatedEntriesWithSizesFromTheCentralDirectory() {
        // An Android-style entry: method 8, data descriptor flag, zero sizes in the local header.
        val content = "compressed elsewhere".encodeToByteArray()
        val archive = write(listOf("a.txt" to content))
        val central = archive.size - 22 - (46 + "a.txt".length)
        fun put16(offset: Int, value: Int) {
            archive[offset] = value.toByte()
            archive[offset + 1] = (value shr 8).toByte()
        }
        put16(6, 0x0808)
        put16(8, 8)
        for (offset in 14 until 26) archive[offset] = 0
        put16(central + 8, 0x0808)
        put16(central + 10, 8)
        var inflated = false
        val identity = RawInflater { compressed, expectedSize ->
            inflated = true
            assertEquals(content.size, expectedSize)
            compressed
        }
        val entry = BackupZipReader.entries(archive).single()
        assertEquals(8, entry.method)
        assertContentEquals(content, BackupZipReader.read(archive, entry, identity))
        assertTrue(inflated)
    }

    @Test
    fun checksumMismatchIsRefused() {
        val archive = write(listOf("a.txt" to "abcdef".encodeToByteArray()))
        archive[30 + "a.txt".length] = 'z'.code.toByte()
        val entry = BackupZipReader.entries(archive).single()
        assertFailsWith<BackupFormatException> { BackupZipReader.read(archive, entry, noInflate) }
    }

    @Test
    fun directoriesAreSkippedAndNonArchivesRefused() {
        val archive = write(listOf("dir/" to ByteArray(0), "dir/file.md" to "x".encodeToByteArray()))
        assertEquals(listOf("dir/file.md"), BackupZipReader.entries(archive).map { it.name })
        assertFalse(BackupZipReader.isZip("{\"format\":\"cyanbridge-ios-backup-v1\"}".encodeToByteArray()))
        assertFailsWith<BackupFormatException> { BackupZipReader.entries("not a zip".encodeToByteArray()) }
    }

    @Test
    fun duplicateNamesAreRefused() {
        val writer = BackupZipWriter({ _, _, _ -> }, 0L)
        writer.putText("a.txt", "1")
        assertFailsWith<IllegalArgumentException> { writer.putText("a.txt", "2") }
    }

    @Test
    fun dosTimeMatchesTheLocalWallClock() {
        // 2026-12-08 10:20:30 (wall clock).
        val (date, time) = dosDateTime(1_796_725_230_000L)
        assertEquals(((2026 - 1980) shl 9) or (12 shl 5) or 8, date)
        assertEquals((10 shl 11) or (20 shl 5) or 15, time)
    }

    @Test
    fun oversizedEntrySizeIsRejectedBeforeInflaterAllocates() {
        val content = "tiny".encodeToByteArray()
        val archive = write(listOf(LocalDataBackupFormat.MANIFEST_ENTRY to content))
        val central = archive.size - 22 - (46 + LocalDataBackupFormat.MANIFEST_ENTRY.length)
        fun put16(offset: Int, value: Int) {
            archive[offset] = value.toByte()
            archive[offset + 1] = (value shr 8).toByte()
        }
        fun put32(offset: Int, value: Long) {
            put16(offset, (value and 0xFFFF).toInt())
            put16(offset + 2, ((value ushr 16) and 0xFFFF).toInt())
        }
        // Deflate entry claiming 500 MB uncompressed size in the central directory.
        put16(8, 8)
        put16(central + 10, 8)
        put32(central + 24, 500L * 1024 * 1024)

        var inflaterCalled = false
        val trapInflater = RawInflater { _, _ ->
            inflaterCalled = true
            error("Inflater must never be invoked for an unvalidated huge entry.size")
        }
        val entry = BackupZipReader.entries(archive).single()
        assertFailsWith<BackupFormatException> {
            BackupZipReader.read(archive, entry, trapInflater)
        }
        assertFalse(inflaterCalled, "BackupZipReader.read must reject huge entry.size before calling inflater")
    }

    @Test
    fun cumulativeZipBombAndEntryCountLimitsAreRejectedBeforeAnyClearOrInflation() {
        val partA = ByteArray(700) { 'a'.code.toByte() }
        val partB = ByteArray(700) { 'b'.code.toByte() }
        val archive = write(
            listOf(
                LocalDataBackupFormat.MANIFEST_ENTRY to """{"format":"cyanbridge_backup","version":1}""".encodeToByteArray(),
                LocalDataBackupFormat.MEMORY_PREFIX + "a.md" to partA,
                LocalDataBackupFormat.MEMORY_PREFIX + "b.md" to partB,
            ),
        )
        val tightTotalLimits = BackupZipLimits(
            maxEntryBytes = 1_024,
            maxTextEntryBytes = 1_024,
            maxTotalUncompressedBytes = 1_200L,
            maxEntries = 10,
        )
        var clearedExistingData = false
        var stagedFiles = 0
        assertFailsWith<BackupFormatException> {
            LocalDataBackupFormat.validateAndStageZip(
                archive = archive,
                inflater = noInflate,
                nowMs = 1L,
                limits = tightTotalLimits,
                onMemoryFile = { _, _ -> stagedFiles++ },
            )
            clearedExistingData = true
        }
        assertFalse(clearedExistingData)
        assertEquals(0, stagedFiles, "Total uncompressed cap must fail preflight before staging files")

        val tightCountLimits = BackupZipLimits(maxEntries = 2)
        assertFailsWith<BackupFormatException> {
            LocalDataBackupFormat.validateAndStageZip(archive, noInflate, nowMs = 1L, limits = tightCountLimits)
        }
    }

    @Test
    fun corruptLaterEntryOrInvalidJsonOrUnsafePathAbortsBeforeClearingExistingData() {
        // 1. Corrupt CRC on the second entry must prevent clearFirst().
        val clipEntryName = LocalDataBackupFormat.RECORDINGS_PREFIX + "clip.m4a"
        val archive = write(
            listOf(
                LocalDataBackupFormat.MANIFEST_ENTRY to """{"format":"cyanbridge_backup","version":1}""".encodeToByteArray(),
                clipEntryName to "valid audio bytes".encodeToByteArray(),
            ),
        )
        val clipEntry = BackupZipReader.entries(archive).single { it.name == clipEntryName }
        archive[(clipEntry.localHeaderOffset + 30 + clipEntry.name.length).toInt()] = 'X'.code.toByte()
        var cleared = false
        assertFailsWith<BackupFormatException> {
            LocalDataBackupFormat.validateAndStageZip(archive, noInflate, nowMs = 1L)
            cleared = true
        }
        assertFalse(cleared, "Corrupt entry must fail before existing local data is cleared")

        // 2. Malformed JSON in chats.json must fail before clearing existing data.
        val badJsonArchive = write(
            listOf(
                LocalDataBackupFormat.MANIFEST_ENTRY to """{"format":"cyanbridge_backup","version":1}""".encodeToByteArray(),
                LocalDataBackupFormat.CHATS_ENTRY to "not valid json {{{".encodeToByteArray(),
            ),
        )
        assertFailsWith<BackupFormatException> {
            LocalDataBackupFormat.validateAndStageZip(badJsonArchive, noInflate, nowMs = 1L)
            cleared = true
        }
        assertFalse(cleared)

        // 3. Path traversal entry under MEMORY_PREFIX must fail before clearing existing data.
        val traversalArchive = write(
            listOf(
                LocalDataBackupFormat.MANIFEST_ENTRY to """{"format":"cyanbridge_backup","version":1}""".encodeToByteArray(),
                LocalDataBackupFormat.MEMORY_PREFIX + "../outside.md" to "evil".encodeToByteArray(),
            ),
        )
        assertFailsWith<BackupFormatException> {
            LocalDataBackupFormat.validateAndStageZip(traversalArchive, noInflate, nowMs = 1L)
            cleared = true
        }
        assertFalse(cleared)
    }
}
