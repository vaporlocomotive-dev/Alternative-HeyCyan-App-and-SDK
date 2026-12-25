package com.fersaiyan.cyanbridge.privacy

import com.fersaiyan.cyanbridge.shared.backup.BackupFormatException
import com.fersaiyan.cyanbridge.shared.backup.BackupZipLimits
import com.fersaiyan.cyanbridge.shared.backup.LocalDataBackupFormat
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.nio.file.Files
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class LocalDataBackupManagerSecurityTest {
    private fun zipOf(entries: List<Pair<String, ByteArray>>): ByteArray {
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { zip ->
            for ((name, data) in entries) {
                zip.putNextEntry(ZipEntry(name))
                zip.write(data)
                zip.closeEntry()
            }
        }
        return out.toByteArray()
    }

    @Test
    fun backupPrefsAllowlistExcludesEncryptedSecretsEndpointsAndTraversalNames() {
        assertTrue(LocalDataBackupManager.isAllowedBackupPrefsFile("cyanbridge_prefs"))
        assertTrue(LocalDataBackupManager.isAllowedBackupPrefsFile("appearance_settings"))

        listOf(
            "pro_subscription_server_secrets",
            "remote_openai_secrets",
            "local_agent_secrets",
            "pending_donation_secrets",
            "mentra_broadcast",
            "local_model_settings",
            "remote_openai_prefs",
            "ai_provider_prefs",
            "relay_server",
            "pro_subscription_prefs",
            "pro_subscription_server_prefs",
            "device_profile",
            "external_image_automation",
            "tasker_image_profile",
            "../outside",
            "__androidx_security_crypto_encrypted_prefs__",
            "",
        ).forEach { forbidden ->
            assertFalse("Expected '$forbidden' to be excluded", LocalDataBackupManager.isAllowedBackupPrefsFile(forbidden))
        }
    }

    @Test
    fun stageZipStreamStagesValidBackupAndRejectsBombsTraversalAndMalformedArchives() {
        val tempDir = Files.createTempDirectory("backup_stage_test").toFile()
        try {
            val valid = zipOf(
                listOf(
                    LocalDataBackupFormat.MANIFEST_ENTRY to """{"format":"cyanbridge_backup","version":1}""".toByteArray(),
                    LocalDataBackupFormat.CHATS_ENTRY to """{"threads":[],"messages":{},"message_count":0}""".toByteArray(),
                    LocalDataBackupFormat.MEMORY_PREFIX + "user_facts.md" to "- fact".toByteArray(),
                ),
            )
            val staged = LocalDataBackupManager.stageZipStream(ByteArrayInputStream(valid), tempDir)
            assertEquals(1, staged.memoryFiles)

            // Non-backup ZIP must fail before clear.
            val unrelated = zipOf(listOf("other/readme.txt" to "hi".toByteArray()))
            assertThrows(BackupFormatException::class.java) {
                LocalDataBackupManager.stageZipStream(ByteArrayInputStream(unrelated), tempDir)
            }

            // Path traversal must fail before clear.
            val traversal = zipOf(
                listOf(
                    LocalDataBackupFormat.MANIFEST_ENTRY to """{"format":"cyanbridge_backup","version":1}""".toByteArray(),
                    LocalDataBackupFormat.MEMORY_PREFIX + "../../evil.sh" to "boom".toByteArray(),
                ),
            )
            assertThrows(BackupFormatException::class.java) {
                LocalDataBackupManager.stageZipStream(ByteArrayInputStream(traversal), tempDir)
            }

            // Zip bomb exceeding total uncompressed bytes must fail before clear.
            val bomb = zipOf(
                listOf(
                    LocalDataBackupFormat.MANIFEST_ENTRY to """{"format":"cyanbridge_backup","version":1}""".toByteArray(),
                    LocalDataBackupFormat.MEMORY_PREFIX + "big1.md" to ByteArray(900),
                    LocalDataBackupFormat.MEMORY_PREFIX + "big2.md" to ByteArray(900),
                ),
            )
            val limits = BackupZipLimits(maxEntryBytes = 1024, maxTextEntryBytes = 1024, maxTotalUncompressedBytes = 1500L, maxEntries = 10)
            assertThrows(BackupFormatException::class.java) {
                LocalDataBackupManager.stageZipStream(ByteArrayInputStream(bomb), tempDir, limits)
            }
        } finally {
            tempDir.deleteRecursively()
        }
    }
}
