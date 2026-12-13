package com.fersaiyan.cyanbridge.privacy

import android.content.Context
import android.net.Uri
import com.fersaiyan.cyanbridge.chat.ChatStore
import com.fersaiyan.cyanbridge.memoryvault.MemoryVaultService
import com.fersaiyan.cyanbridge.shared.backup.BackupFormatException
import com.fersaiyan.cyanbridge.shared.backup.BackupPrefsMapper
import com.fersaiyan.cyanbridge.shared.backup.BackupZipLimits
import com.fersaiyan.cyanbridge.shared.backup.LocalDataBackupFormat
import com.fersaiyan.cyanbridge.shared.chat.ChatRole
import com.fersaiyan.cyanbridge.shared.prefs.AllPrefs
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.util.UUID
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream

object LocalDataBackupManager {
    private const val ROOT = LocalDataBackupFormat.ROOT
    private const val MANIFEST_ENTRY = LocalDataBackupFormat.MANIFEST_ENTRY
    private const val CHATS_ENTRY = LocalDataBackupFormat.CHATS_ENTRY
    private const val PREFS_ENTRY = LocalDataBackupFormat.PREFS_ENTRY
    private const val MEMORY_PREFIX = LocalDataBackupFormat.MEMORY_PREFIX
    private const val RECORDINGS_PREFIX = LocalDataBackupFormat.RECORDINGS_PREFIX
    private const val VAULT_ENTRY = LocalDataBackupFormat.VAULT_ENTRY
    private const val NOTES_ENTRY = LocalDataBackupFormat.NOTES_ENTRY

    /**
     * Plain, portable preference files declared in [AllPrefs]. Excludes [com.fersaiyan.cyanbridge.shared.prefs.PrefsFile.secure]
     * stores (EncryptedSharedPreferences / Tink keysets) and [BackupPrefsMapper.PLATFORM_BOUND_FILES] (API tokens,
     * purchase tokens, remote/relay server endpoints, hardware profiles and transient IPC tokens).
     */
    internal val CARRIED_PREF_FILES: Set<String> = AllPrefs.files
        .filter { !it.secure && it.name !in BackupPrefsMapper.PLATFORM_BOUND_FILES }
        .mapTo(LinkedHashSet()) { it.name }

    internal fun isAllowedBackupPrefsFile(name: String): Boolean = name.trim() in CARRIED_PREF_FILES

    internal class StagedBackup(
        val chatsJson: JSONObject?,
        val prefsJson: JSONObject?,
        val vaultJson: JSONObject?,
        val memoryFiles: Int,
        val recordingFiles: Int,
    )

    data class ExportResult(
        val threadCount: Int,
        val messageCount: Int,
        val prefsFileCount: Int,
        val memoryFileCount: Int,
        val recordingFileCount: Int,
        val vaultItemCount: Int,
    )

    data class ImportResult(
        val threadCount: Int,
        val messageCount: Int,
        val prefsFileCount: Int,
        val memoryFileCount: Int,
        val recordingFileCount: Int,
        val vaultItemCount: Int,
    )

    fun exportToZip(context: Context, uri: Uri): ExportResult {
        val appCtx = context.applicationContext
        val resolver = appCtx.contentResolver

        resolver.openOutputStream(uri)?.use { stream ->
            ZipOutputStream(stream.buffered()).use { zip ->
                val chats = buildChatsJson()
                val prefs = buildPrefsJson(appCtx)

                putText(zip, MANIFEST_ENTRY, buildManifestJson().toString(2))
                putText(zip, CHATS_ENTRY, chats.toString(2))
                putText(zip, PREFS_ENTRY, prefs.toString(2))
                val vaultSnapshot = MemoryVaultService.exportSnapshotJsonBlocking()
                putText(zip, VAULT_ENTRY, vaultSnapshot.toString(2))

                val memoryRoot = File(appCtx.filesDir, "local_agent_memory")
                val memoryFiles = addDirectoryRecursively(zip, memoryRoot, MEMORY_PREFIX)

                val recordingsRoot = File(appCtx.getExternalFilesDir(null), "recordings")
                val recordingFiles = addDirectoryRecursively(zip, recordingsRoot, RECORDINGS_PREFIX)

                return ExportResult(
                    threadCount = chats.optJSONArray("threads")?.length() ?: 0,
                    messageCount = chats.optInt("message_count", 0),
                    prefsFileCount = prefs.optJSONArray("files")?.length() ?: 0,
                    memoryFileCount = memoryFiles,
                    recordingFileCount = recordingFiles,
                    vaultItemCount = vaultSnapshot.optJSONArray("vault_items")?.length() ?: 0,
                )
            }
        }

        error("Unable to open output stream for backup destination")
    }

    fun importFromZip(context: Context, uri: Uri): ImportResult {
        val appCtx = context.applicationContext
        val resolver = appCtx.contentResolver

        val localAgentMemoryRoot = File(appCtx.filesDir, "local_agent_memory")
        val recordingsRoot = File(appCtx.getExternalFilesDir(null), "recordings")
        val stagingRoot = File(appCtx.cacheDir, "backup_import_${UUID.randomUUID()}")

        try {
            // Stage, size-check, and parse the backup archive BEFORE wiping any existing user data.
            val staged = resolver.openInputStream(uri)?.use { stream ->
                stageZipStream(stream, stagingRoot)
            } ?: error("Unable to open selected backup file")

            runCatching { localAgentMemoryRoot.deleteRecursively() }
            runCatching { recordingsRoot.deleteRecursively() }

            val clearResult = LocalDataClearer.clearAll(appCtx)
            if (clearResult.errors.isNotEmpty()) {
                throw IllegalStateException("Cannot import because existing data could not be cleared: ${clearResult.errors.joinToString()}")
            }

            copyStagedDirectory(File(stagingRoot, "memory"), localAgentMemoryRoot)
            copyStagedDirectory(File(stagingRoot, "recordings"), recordingsRoot)

            val chatsResult = restoreChats(staged.chatsJson)
            val prefsFileCount = restorePrefs(appCtx, staged.prefsJson)
            staged.vaultJson?.let(MemoryVaultService::importSnapshotJsonBlocking)

            return ImportResult(
                threadCount = chatsResult.first,
                messageCount = chatsResult.second,
                prefsFileCount = prefsFileCount,
                memoryFileCount = staged.memoryFiles,
                recordingFileCount = staged.recordingFiles,
                vaultItemCount = staged.vaultJson?.optJSONArray("vault_items")?.length() ?: 0,
            )
        } finally {
            runCatching { stagingRoot.deleteRecursively() }
        }
    }

    internal fun stageZipStream(
        stream: InputStream,
        stagingRoot: File,
        limits: BackupZipLimits = BackupZipLimits(),
    ): StagedBackup {
        val stagedMemory = File(stagingRoot, "memory")
        val stagedRecordings = File(stagingRoot, "recordings")
        var chatsJson: JSONObject? = null
        var prefsJson: JSONObject? = null
        var vaultJson: JSONObject? = null
        var memoryFiles = 0
        var recordingFiles = 0
        var recognizedEntries = 0
        var rootEntryCount = 0
        var totalBytes = 0L
        val seenNames = HashSet<String>()

        fun accountBytes(added: Int) {
            if (added.toLong() > limits.maxTotalUncompressedBytes - totalBytes) {
                throw BackupFormatException("Backup archive expands beyond the allowed size limit")
            }
            totalBytes += added
        }

        fun parseJsonEntry(entryName: String, text: String): JSONObject =
            runCatching { JSONObject(text) }.getOrElse {
                throw BackupFormatException("Corrupt backup entry $entryName")
            }

        ZipInputStream(stream.buffered()).use { zip ->
            while (true) {
                val entry = zip.nextEntry ?: break
                val name = entry.name

                if (!name.startsWith(ROOT) || entry.isDirectory) {
                    zip.closeEntry()
                    continue
                }

                rootEntryCount += 1
                if (rootEntryCount > limits.maxEntries) {
                    throw BackupFormatException("Backup archive has too many files ($rootEntryCount; max ${limits.maxEntries})")
                }
                if (!seenNames.add(name)) {
                    throw BackupFormatException("Duplicate backup entry $name")
                }

                when {
                    name == MANIFEST_ENTRY || name == NOTES_ENTRY -> {
                        val text = readZipEntryText(zip, name, limits.maxTextEntryBytes, ::accountBytes)
                        parseJsonEntry(name, text)
                        recognizedEntries += 1
                    }

                    name == CHATS_ENTRY -> {
                        val text = readZipEntryText(zip, name, limits.maxTextEntryBytes, ::accountBytes)
                        chatsJson = parseJsonEntry(name, text)
                        recognizedEntries += 1
                    }

                    name == PREFS_ENTRY -> {
                        val text = readZipEntryText(zip, name, limits.maxTextEntryBytes, ::accountBytes)
                        prefsJson = parseJsonEntry(name, text)
                        recognizedEntries += 1
                    }

                    name == VAULT_ENTRY -> {
                        val text = readZipEntryText(zip, name, limits.maxTextEntryBytes, ::accountBytes)
                        vaultJson = parseJsonEntry(name, text)
                        recognizedEntries += 1
                    }

                    name.startsWith(MEMORY_PREFIX) -> {
                        val rel = name.removePrefix(MEMORY_PREFIX)
                        if (!isSafeRelativePath(rel)) throw BackupFormatException("Unsafe path in backup: $name")
                        writeZipEntryFile(zip, name, stagedMemory, rel, limits.maxEntryBytes, ::accountBytes)
                        memoryFiles += 1
                        recognizedEntries += 1
                    }

                    name.startsWith(RECORDINGS_PREFIX) -> {
                        val rel = name.removePrefix(RECORDINGS_PREFIX)
                        if (!isSafeRelativePath(rel)) throw BackupFormatException("Unsafe path in backup: $name")
                        writeZipEntryFile(zip, name, stagedRecordings, rel, limits.maxEntryBytes, ::accountBytes)
                        recordingFiles += 1
                        recognizedEntries += 1
                    }
                }

                zip.closeEntry()
            }
        }

        if (recognizedEntries == 0) {
            throw BackupFormatException(LocalDataBackupFormat.NOT_A_BACKUP)
        }
        return StagedBackup(chatsJson, prefsJson, vaultJson, memoryFiles, recordingFiles)
    }

    private fun buildManifestJson(): JSONObject {
        return JSONObject()
            .put("format", "cyanbridge_backup")
            .put("version", 1)
            .put("created_at_ms", System.currentTimeMillis())
    }

    private fun buildChatsJson(): JSONObject {
        val threads = ChatStore.listThreads().sortedBy { it.createdAt }
        val threadsArray = JSONArray()
        val messagesByThread = JSONObject()
        var messageCount = 0

        for (thread in threads) {
            threadsArray.put(
                JSONObject()
                    .put("id", thread.id)
                    .put("title", thread.title)
                    .put("created_at", thread.createdAt)
                    .put("updated_at", thread.updatedAt)
            )

            val msgs = ChatStore.listMessages(thread.id).sortedBy { it.createdAt }
            val arr = JSONArray()
            for (m in msgs) {
                arr.put(
                    JSONObject()
                        .put("role", m.role.name)
                        .put("content", m.content)
                        .put("created_at", m.createdAt)
                )
                messageCount += 1
            }
            messagesByThread.put(thread.id, arr)
        }

        return JSONObject()
            .put("threads", threadsArray)
            .put("messages", messagesByThread)
            .put("message_count", messageCount)
    }

    private fun buildPrefsJson(context: Context): JSONObject {
        val filesArray = JSONArray()
        val prefsDir = File(context.applicationInfo.dataDir, "shared_prefs")
        val xmlFiles = prefsDir.listFiles { f -> f.isFile && f.name.endsWith(".xml") }
            ?.sortedBy { it.name }
            .orEmpty()

        for (xml in xmlFiles) {
            val name = xml.name.removeSuffix(".xml")
            if (!isAllowedBackupPrefsFile(name)) continue
            val all = context.getSharedPreferences(name, Context.MODE_PRIVATE).all

            val entries = JSONArray()
            for ((key, value) in all) {
                val encoded = encodePrefValue(value) ?: continue
                entries.put(
                    JSONObject()
                        .put("key", key)
                        .put("type", encoded.first)
                        .put("value", encoded.second)
                )
            }

            filesArray.put(
                JSONObject()
                    .put("name", name)
                    .put("entries", entries)
            )
        }

        return JSONObject().put("files", filesArray)
    }

    private fun restoreChats(chatsJson: JSONObject?): Pair<Int, Int> {
        if (chatsJson == null) return 0 to 0

        val threads = chatsJson.optJSONArray("threads") ?: return 0 to 0
        val messagesByThread = chatsJson.optJSONObject("messages") ?: JSONObject()

        var threadCount = 0
        var messageCount = 0

        for (i in 0 until threads.length()) {
            val t = threads.optJSONObject(i) ?: continue
            val oldId = t.optString("id")
            val title = t.optString("title").ifBlank { "New chat" }
            val createdAt = t.optLong("created_at", System.currentTimeMillis())
            val updatedAt = t.optLong("updated_at", createdAt)

            val newThread = ChatStore.createThread(title = title, nowMs = createdAt)
            val messages = messagesByThread.optJSONArray(oldId) ?: JSONArray()

            for (mIdx in 0 until messages.length()) {
                val m = messages.optJSONObject(mIdx) ?: continue
                val role = runCatching {
                    ChatRole.valueOf(m.optString("role").trim().uppercase())
                }.getOrElse { ChatRole.USER }
                val content = m.optString("content").trim()
                if (content.isBlank()) continue
                val msgAt = m.optLong("created_at", updatedAt)

                ChatStore.addMessage(
                    chatId = newThread.id,
                    role = role,
                    content = content,
                    nowMs = msgAt,
                )
                messageCount += 1
            }

            ChatStore.updateThreadTitle(newThread.id, title, nowMs = updatedAt)
            threadCount += 1
        }

        return threadCount to messageCount
    }

    private fun restorePrefs(context: Context, prefsJson: JSONObject?): Int {
        if (prefsJson == null) return 0
        val files = prefsJson.optJSONArray("files") ?: return 0

        var count = 0
        for (i in 0 until files.length()) {
            val fileObj = files.optJSONObject(i) ?: continue
            val name = fileObj.optString("name").trim()
            if (!isAllowedBackupPrefsFile(name)) continue

            val prefs = context.getSharedPreferences(name, Context.MODE_PRIVATE)
            val editor = prefs.edit().clear()

            val entries = fileObj.optJSONArray("entries") ?: JSONArray()
            for (eIdx in 0 until entries.length()) {
                val entry = entries.optJSONObject(eIdx) ?: continue
                val key = entry.optString("key").trim()
                val type = entry.optString("type").trim()
                if (key.isBlank() || type.isBlank()) continue

                when (type) {
                    "string" -> editor.putString(key, entry.optString("value"))
                    "int" -> editor.putInt(key, entry.optInt("value"))
                    "long" -> editor.putLong(key, entry.optLong("value"))
                    "float" -> editor.putFloat(key, entry.optDouble("value", 0.0).toFloat())
                    "boolean" -> editor.putBoolean(key, entry.optBoolean("value"))
                    "string_set" -> {
                        val arr = entry.optJSONArray("value") ?: JSONArray()
                        val set = mutableSetOf<String>()
                        for (sIdx in 0 until arr.length()) {
                            set += arr.optString(sIdx)
                        }
                        editor.putStringSet(key, set)
                    }
                }
            }

            editor.apply()
            count += 1
        }

        return count
    }

    private fun encodePrefValue(value: Any?): Pair<String, Any?>? {
        return when (value) {
            is String -> "string" to value
            is Int -> "int" to value
            is Long -> "long" to value
            is Float -> "float" to value.toDouble()
            is Boolean -> "boolean" to value
            is Set<*> -> {
                val arr = JSONArray()
                value.filterIsInstance<String>().forEach { arr.put(it) }
                "string_set" to arr
            }
            else -> null
        }
    }

    private fun putText(zip: ZipOutputStream, entryName: String, text: String) {
        val e = ZipEntry(entryName)
        zip.putNextEntry(e)
        zip.write(text.toByteArray(Charsets.UTF_8))
        zip.closeEntry()
    }

    private fun addDirectoryRecursively(zip: ZipOutputStream, root: File, entryPrefix: String): Int {
        if (!root.exists() || !root.isDirectory) return 0
        var count = 0

        root.walkTopDown()
            .filter { it.isFile }
            .forEach { file ->
                val rel = file.relativeTo(root).invariantSeparatorsPath
                val entryName = entryPrefix + rel
                val entry = ZipEntry(entryName)
                zip.putNextEntry(entry)
                file.inputStream().use { input -> input.copyTo(zip) }
                zip.closeEntry()
                count += 1
            }

        return count
    }

    private fun readZipEntryText(
        zip: ZipInputStream,
        entryName: String,
        maxBytes: Int,
        accountBytes: (Int) -> Unit,
    ): String {
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(16 * 1024)
        var entryBytes = 0
        while (true) {
            val read = zip.read(buffer)
            if (read < 0) break
            if (read == 0) continue
            if (read > maxBytes - entryBytes) {
                throw BackupFormatException("$entryName is too large to restore")
            }
            entryBytes += read
            accountBytes(read)
            out.write(buffer, 0, read)
        }
        return out.toString(Charsets.UTF_8.name())
    }

    private fun writeZipEntryFile(
        zip: ZipInputStream,
        entryName: String,
        root: File,
        relativePath: String,
        maxBytes: Int,
        accountBytes: (Int) -> Unit,
    ) {
        val target = File(root, relativePath)
        root.mkdirs()
        val rootPrefix = root.canonicalPath + File.separator
        if (!target.canonicalPath.startsWith(rootPrefix)) {
            throw BackupFormatException("Unsafe path in backup: $entryName")
        }
        target.parentFile?.mkdirs()
        val buffer = ByteArray(16 * 1024)
        var entryBytes = 0
        target.outputStream().use { out ->
            while (true) {
                val read = zip.read(buffer)
                if (read < 0) break
                if (read == 0) continue
                if (read > maxBytes - entryBytes) {
                    throw BackupFormatException("$entryName is too large to restore")
                }
                entryBytes += read
                accountBytes(read)
                out.write(buffer, 0, read)
            }
        }
    }

    private fun copyStagedDirectory(stagedRoot: File, destinationRoot: File) {
        if (!stagedRoot.exists() || !stagedRoot.isDirectory) return
        stagedRoot.walkTopDown()
            .filter { it.isFile }
            .forEach { source ->
                val rel = source.relativeTo(stagedRoot).invariantSeparatorsPath
                val target = File(destinationRoot, rel)
                target.parentFile?.mkdirs()
                source.copyTo(target, overwrite = true)
            }
    }

    private fun isSafeRelativePath(path: String): Boolean = LocalDataBackupFormat.isSafeRelativePath(path)
}
