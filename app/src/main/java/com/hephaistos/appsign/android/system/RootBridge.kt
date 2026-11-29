package com.hephaistos.appsign.android.system

import com.hephaistos.appsign.core.crypto.CryptoSupport
import com.hephaistos.appsign.core.model.OsBackupEntry
import com.hephaistos.appsign.core.model.OsBackupManifest
import com.hephaistos.appsign.core.ossign.OsSignResignEngine
import java.io.File
import java.util.UUID
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

data class RootProbeResult(
  val available: Boolean,
  val identity: String = "",
  val error: String? = null,
)

data class RootApkCandidate(
  val packageFolder: String,
  val apkPath: String,
  val displayLabel: String,
)

data class RootStageResult(
  val stagedCount: Int,
  val symlinksIgnoredCount: Int,
  val sidecarRelativePaths: List<String>,
)

private enum class RootNamespaceMode {
  MOUNT_MASTER_LONG,
  MOUNT_MASTER_SHORT,
  NSENTER_PID1,
  PLAIN,
}

private data class RootExecResult(
  val exitCode: Int,
  val output: String,
  val timedOut: Boolean,
)

object RootBridge {

  private const val ROOT_BATCH_SIZE = 80

  @Volatile
  private var resolvedMode: RootNamespaceMode? = null

  private fun buildSuProcessBuilder(mode: RootNamespaceMode): ProcessBuilder {
    return when (mode) {
      RootNamespaceMode.MOUNT_MASTER_LONG -> ProcessBuilder("su", "--mount-master", "-c", "sh -s")
      RootNamespaceMode.MOUNT_MASTER_SHORT -> ProcessBuilder("su", "-mm", "-c", "sh -s")
      RootNamespaceMode.NSENTER_PID1 -> ProcessBuilder("su", "-c", "nsenter -t 1 -m -- sh -s")
      RootNamespaceMode.PLAIN -> ProcessBuilder("su", "-c", "sh -s")
    }
  }

  /**
   * Executes a shell script over su without pipe-buffer deadlocks:
   * - stdin is written and closed on a daemon thread
   * - stdout+stderr is drained concurrently line-by-line on the caller thread
   * - a watchdog timer forcibly terminates the process on timeout so readLine() cannot hang forever.
   */
  private fun executeWithMode(
    mode: RootNamespaceMode,
    script: String,
    timeoutSeconds: Long,
    onLine: ((String) -> Unit)? = null,
  ): RootExecResult {
    val process = buildSuProcessBuilder(mode).redirectErrorStream(true).start()
    val finished = AtomicBoolean(false)
    val timedOut = AtomicBoolean(false)

    val writerThread =
      Thread {
        runCatching {
          process.outputStream.bufferedWriter(Charsets.UTF_8).use { writer ->
            writer.write(script)
            writer.newLine()
            writer.write("exit")
            writer.newLine()
            writer.flush()
          }
        }
      }.apply {
        isDaemon = true
        name = "appsign-su-writer"
        start()
      }

    val watchdogThread =
      Thread {
        try {
          Thread.sleep(timeoutSeconds * 1000L)
          if (!finished.get()) {
            timedOut.set(true)
            process.destroyForcibly()
          }
        } catch (_: InterruptedException) {
          // Normal completion interrupted watchdog
        }
      }.apply {
        isDaemon = true
        name = "appsign-su-watchdog"
        start()
      }

    val collected = StringBuilder()
    try {
      process.inputStream.bufferedReader(Charsets.UTF_8).use { reader ->
        while (true) {
          val line = reader.readLine() ?: break
          collected.append(line).append('\n')
          onLine?.invoke(line)
        }
      }
    } catch (_: Exception) {
      // Stream closed when watchdog destroys a timed-out process
    } finally {
      finished.set(true)
      watchdogThread.interrupt()
      runCatching { writerThread.join(1_000L) }
    }

    val exited =
      runCatching { process.waitFor(5, TimeUnit.SECONDS) }.getOrDefault(false)
    if (!exited) {
      timedOut.set(true)
      process.destroyForcibly()
    }
    val exitCode =
      if (exited && !timedOut.get()) {
        runCatching { process.exitValue() }.getOrDefault(-1)
      } else {
        -1
      }

    return RootExecResult(
      exitCode = exitCode,
      output = collected.toString(),
      timedOut = timedOut.get(),
    )
  }

  private fun ensureRootNamespaceMode(): RootNamespaceMode {
    resolvedMode?.let { return it }
    val testScript = "id; echo __CNT__=$(ls -1A /data/data 2>/dev/null | wc -l)"
    var bestMode: RootNamespaceMode = RootNamespaceMode.PLAIN
    var bestCount = -1

    for (candidate in listOf(
      RootNamespaceMode.MOUNT_MASTER_LONG,
      RootNamespaceMode.MOUNT_MASTER_SHORT,
      RootNamespaceMode.NSENTER_PID1,
      RootNamespaceMode.PLAIN,
    )) {
      val run =
        runCatching {
          val res = executeWithMode(candidate, testScript, timeoutSeconds = 4)
          if (!res.timedOut && res.exitCode == 0 && res.output.contains("uid=0")) {
            Regex("""__CNT__=(\d+)""").find(res.output)?.groupValues?.get(1)?.toIntOrNull() ?: 0
          } else {
            null
          }
        }.getOrNull()
      if (run != null && run > bestCount) {
        bestCount = run
        bestMode = candidate
      }
    }

    resolvedMode = bestMode
    return bestMode
  }

  private fun executeRootScript(
    script: String,
    timeoutSeconds: Long,
    onLine: ((String) -> Unit)? = null,
  ): RootExecResult {
    val mode = ensureRootNamespaceMode()
    return executeWithMode(mode, script, timeoutSeconds, onLine)
  }

  suspend fun probeRootAccess(): RootProbeResult =
    withContext(Dispatchers.IO) {
      resolvedMode = null
      runCatching {
        val res = executeRootScript("id", timeoutSeconds = 5)
        if (res.timedOut) {
          return@runCatching RootProbeResult(available = false, error = "su timed out")
        }
        val output = res.output.trim()
        val ok = res.exitCode == 0 && output.contains("uid=0")
        RootProbeResult(
          available = ok,
          identity = if (ok) "$output (${resolvedMode?.name})" else output,
          error = if (ok) null else output.ifBlank { "Exit code ${res.exitCode}" },
        )
      }.getOrElse { err ->
        RootProbeResult(available = false, error = err.message ?: "su binary not found")
      }
    }

  suspend fun listInstalledApksViaRoot(): Result<List<RootApkCandidate>> =
    withContext(Dispatchers.IO) {
      runCatching {
        val res = executeRootScript(
          "find /data/app -maxdepth 4 -type f -name 'base.apk' 2>/dev/null | head -n 120",
          timeoutSeconds = 12,
        )
        if (res.timedOut) {
          throw IllegalStateException("Root scan timed out.")
        }
        val lines = res.output.lineSequence().map { it.trim() }.filter { it.isNotBlank() }.toList()
        if (res.exitCode != 0 && lines.isEmpty()) {
          throw IllegalStateException("Root access denied or no APKs accessible.")
        }
        lines.map { path ->
          val parent = File(path).parentFile?.name ?: path
          val cleanPkg = parent.removePrefix("~~").substringBefore("-")
          RootApkCandidate(
            packageFolder = parent,
            apkPath = path,
            displayLabel = if (cleanPkg.isNotBlank()) "$cleanPkg (base.apk)" else path,
          )
        }.sortedBy { it.displayLabel.lowercase() }
      }
    }

  suspend fun listDirectoryViaRoot(
    dirPath: String,
    directoriesOnly: Boolean = false,
  ): Result<List<FileBrowserEntry>> =
    withContext(Dispatchers.IO) {
      runCatching {
        val normalized = dirPath.trim().ifBlank { "/" }
        val qDir = shellQuote(normalized)
        // Strict symlink-aware child listing: never dereference child symlinks
        val script =
          """
          DIR=$qDir
          [ -d "${'$'}DIR" ] || { echo "__ERR__:Directory not found: ${'$'}DIR"; exit 1; }
          for item in "${'$'}DIR"/* "${'$'}DIR"/.[!.]*; do
            name=${'$'}{item##*/}
            [ "${'$'}name" = "*" ] || [ "${'$'}name" = ".[!.]*" ] && [ ! -e "${'$'}item" ] && [ ! -L "${'$'}item" ] && continue
            if [ -L "${'$'}item" ]; then
              echo "L|0|${'$'}name"
            elif [ -d "${'$'}item" ]; then
              echo "D|0|${'$'}name"
            elif [ -e "${'$'}item" ]; then
              sz=${'$'}(stat -c %s "${'$'}item" 2>/dev/null || wc -c < "${'$'}item" 2>/dev/null || echo 0)
              echo "F|${'$'}sz|${'$'}name"
            fi
          done
          """.trimIndent()

        val res = executeRootScript(script, timeoutSeconds = 20)
        if (res.timedOut) {
          throw IllegalStateException("Root directory listing timed out for $normalized")
        }
        val lines = res.output.lineSequence().filter { it.isNotBlank() }.toList()
        val errLine = lines.firstOrNull { it.startsWith("__ERR__:") }
        if (errLine != null) {
          throw IllegalStateException(errLine.removePrefix("__ERR__:"))
        }
        if (res.exitCode != 0 && lines.isEmpty()) {
          throw IllegalStateException("Root access denied reading $normalized")
        }

        val entries =
          lines.mapNotNull { line ->
            val parts = line.split("|", limit = 3)
            if (parts.size < 3) return@mapNotNull null
            val kind = parts[0]
            val size = parts[1].trim().toLongOrNull() ?: 0L
            val name = parts[2]
            if (name == "." || name == "..") return@mapNotNull null
            val isSym = kind == "L"
            val isDir = kind == "D"
            if (directoriesOnly && !isDir && !isSym) return@mapNotNull null
            val fullPath = if (normalized == "/") "/$name" else "${normalized.trimEnd('/')}/$name"
            FileBrowserEntry(
              name = name,
              path = fullPath,
              isDirectory = isDir,
              sizeBytes = size,
              lastModifiedMs = 0L,
              isSymlink = isSym,
            )
          }
        entries.sortedWith(compareBy<FileBrowserEntry> { !it.isDirectory }.thenBy { it.name.lowercase() })
      }
    }

  suspend fun copyProtectedApkToStaging(remotePath: String, stagingDir: File): File =
    withContext(Dispatchers.IO) {
      stagingDir.mkdirs()
      val parentName = File(remotePath).parentFile?.name?.replace(Regex("[^a-zA-Z0-9._-]"), "_") ?: "app"
      val destFile = File(stagingDir, "${parentName}_base.apk")
      val cmd = "cp ${shellQuote(remotePath)} ${shellQuote(destFile.absolutePath)} && chmod 644 ${shellQuote(destFile.absolutePath)}"
      val res = executeRootScript(cmd, timeoutSeconds = 15)
      if (res.timedOut) {
        throw IllegalStateException("Root copy timed out for $remotePath")
      }
      if (res.exitCode != 0 || !destFile.exists()) {
        throw IllegalStateException("Root copy failed: ${res.output.trim()}")
      }
      destFile
    }

  private val knownPartitionNames =
    setOf("system", "system_ext", "product", "vendor", "odm", "vendor_dlkm", "odm_dlkm")

  suspend fun discoverGsiPartitionsViaRoot(selectedDir: String): List<Pair<String, String>> =
    withContext(Dispatchers.IO) {
      val clean = selectedDir.trim().trimEnd('/').ifBlank { "/" }
      val file = File(clean)
      val baseName = file.name.lowercase()
      val parentPath = file.parent?.trimEnd('/') ?: "/"
      if (baseName !in knownPartitionNames || parentPath.isBlank() || parentPath == clean) {
        return@withContext listOf((file.name.ifBlank { "root" }) to clean)
      }
      val qParent = shellQuote(parentPath)
      val script =
        """
        PARENT=$qParent
        [ -d "${'$'}PARENT" ] || exit 0
        for item in "${'$'}PARENT"/*; do
          [ ! -L "${'$'}item" ] && [ -d "${'$'}item" ] || continue
          name=${'$'}{item##*/}
          case "${'$'}name" in
            system|system_ext|product|vendor|odm|vendor_dlkm|odm_dlkm)
              echo "PART|${'$'}name|${'$'}item"
              ;;
          esac
        done
        """.trimIndent()
      val res = executeRootScript(script, timeoutSeconds = 10)
      val found =
        if (!res.timedOut && res.exitCode == 0) {
          res.output
            .lineSequence()
            .filter { it.startsWith("PART|") }
            .mapNotNull { line ->
              val parts = line.split("|", limit = 3)
              if (parts.size == 3 && parts[1].isNotBlank() && parts[2].isNotBlank()) {
                parts[1] to parts[2]
              } else {
                null
              }
            }
            .sortedBy { it.first.lowercase() }
            .toList()
        } else {
          emptyList()
        }
      if (found.size > 1) found else listOf((file.name.ifBlank { "root" }) to clean)
    }

  suspend fun stageDirectoryTreeViaRoot(remoteDir: String, stagingRoot: File): RootStageResult =
    stageMultiRootsViaRoot(
      roots = listOf((File(remoteDir).name.ifBlank { "root" }) to remoteDir),
      stagingRoot = stagingRoot,
    )

  suspend fun stageMultiRootsViaRoot(
    roots: List<Pair<String, String>>,
    stagingRoot: File,
  ): RootStageResult =
    withContext(Dispatchers.IO) {
      if (roots.isEmpty()) {
        throw IllegalArgumentException("No remote partition root specified.")
      }
      if (stagingRoot.exists()) stagingRoot.deleteRecursively()
      stagingRoot.mkdirs()

      val multiRoot = roots.size > 1
      val appUid = android.os.Process.myUid()
      var totalStaged = 0
      var totalSymlinks = 0
      val allSidecars = mutableListOf<String>()

      for ((tag, remoteDir) in roots) {
        val cleanRemote = remoteDir.trim().trimEnd('/').ifBlank { "/" }
        val targetStageDir = if (multiRoot) File(stagingRoot, tag).apply { mkdirs() } else stagingRoot
        val prefix = if (multiRoot) "$tag/" else ""
        val qSrc = shellQuote(cleanRemote)
        val qDst = shellQuote(targetStageDir.absolutePath)

        // Strictly never follow symlinks inside traversal (-type l -prune)
        val script =
          """
          SRC=$qSrc
          DST=$qDst
          APP_UID=$appUid
          [ -d "${'$'}SRC" ] || { echo "__ERR__:Directory not found under root: ${'$'}SRC"; exit 1; }
          cd "${'$'}SRC" || { echo "__ERR__:Cannot enter directory: ${'$'}SRC"; exit 1; }
          SYM_CNT=${'$'}(find . -mindepth 1 -type l -prune 2>/dev/null | wc -l | tr -d ' ')
          find . -mindepth 1 -type l -prune -o -type f ! -name '*.appsign.bak' ! -name '*.bak' \( -name '*.apk' -o -name '*.apex' -o -name '*.capex' -o -name '*.jar' -o -name '*.idsig' -o -name '*.xml' -o -name '*.pem' -o -name '*.crt' -o -name '*.cer' -o -name '*.der' -o -name '*.avbpubkey' -o -name '*.pubkey' -o -name '*.conf' -o -name '*.cfg' -o -name '*.json' -o -name '*.txt' -o -name '*.prop' -o -name '*.rc' -o -name '*.policy' -o -name '*.info' -o -name 'otacerts.zip' \) -print | while IFS= read -r f; do
            rel="${'$'}{f#./}"
            dir_rel="${'$'}(dirname "${'$'}rel")"
            mkdir -p "${'$'}DST/${'$'}dir_rel"
            cp -f "${'$'}f" "${'$'}DST/${'$'}rel"
          done
          find . -mindepth 1 -type l -prune -o -type f \( -name '*.odex' -o -name '*.vdex' -o -name '*.art' -o -name '*.fsv_meta' \) -print | while IFS= read -r sf; do
            echo "__SIDECAR__:${'$'}{sf#./}"
          done
          chown -R "${'$'}APP_UID" "${'$'}DST" 2>/dev/null || true
          chmod -R u+rwX,go+rX "${'$'}DST" 2>/dev/null || true
          STAGED_REAL=${'$'}(find "${'$'}DST" -type f 2>/dev/null | wc -l | tr -d ' ')
          echo "SYMLINKS=${'$'}SYM_CNT"
          echo "STAGED=${'$'}STAGED_REAL"
          """.trimIndent()

        val res = executeRootScript(script, timeoutSeconds = 240)
        if (res.timedOut) {
          throw IllegalStateException("Root staging timed out for $cleanRemote")
        }
        val output = res.output
        val errLine = output.lineSequence().firstOrNull { it.startsWith("__ERR__:") }
        if (errLine != null) {
          throw IllegalStateException(errLine.removePrefix("__ERR__:"))
        }
        if (res.exitCode != 0) {
          throw IllegalStateException("Root staging failed for $cleanRemote: $output")
        }
        totalStaged += Regex("""STAGED=(\d+)""").find(output)?.groupValues?.get(1)?.toIntOrNull() ?: 0
        totalSymlinks += Regex("""SYMLINKS=(\d+)""").find(output)?.groupValues?.get(1)?.toIntOrNull() ?: 0
        output
          .lineSequence()
          .filter { it.startsWith("__SIDECAR__:") }
          .map { it.removePrefix("__SIDECAR__:").trim() }
          .filter { it.isNotBlank() }
          .forEach { rel -> allSidecars += "$prefix$rel" }
      }

      RootStageResult(
        stagedCount = totalStaged,
        symlinksIgnoredCount = totalSymlinks,
        sidecarRelativePaths = allSidecars,
      )
    }

  suspend fun applyStagedFilesInPlaceViaRoot(
    stagedRoot: File,
    remoteRootDir: File,
    relativePaths: List<String>,
    createBackups: Boolean,
    sidecarRelativePathsToRemove: List<String> = emptyList(),
    onProgress: (done: Int, total: Int, label: String) -> Unit = { _, _, _ -> },
  ): OsBackupManifest? =
    applyStagedRootsInPlaceViaRoot(
      stagedRoot = stagedRoot,
      partitionRoots = listOf((remoteRootDir.name.ifBlank { "root" }) to remoteRootDir.absolutePath),
      relativePaths = relativePaths,
      createBackups = createBackups,
      sidecarRelativePathsToRemove = sidecarRelativePathsToRemove,
      onProgress = onProgress,
    )

  suspend fun applyStagedRootsInPlaceViaRoot(
    stagedRoot: File,
    partitionRoots: List<Pair<String, String>>,
    relativePaths: List<String>,
    createBackups: Boolean,
    sidecarRelativePathsToRemove: List<String> = emptyList(),
    onProgress: (done: Int, total: Int, label: String) -> Unit = { _, _, _ -> },
  ): OsBackupManifest? =
    withContext(Dispatchers.IO) {
      if (partitionRoots.isEmpty()) return@withContext null
      val distinctModified = relativePaths.distinct()
      val distinctSidecars = sidecarRelativePathsToRemove.distinct()
      if (distinctModified.isEmpty() && distinctSidecars.isEmpty()) return@withContext null

      val multiRoot = partitionRoots.size > 1
      val rootByTag = partitionRoots.toMap()

      fun resolveRemotePath(rel: String): String {
        if (multiRoot) {
          val tag = rel.substringBefore('/', "")
          val subRel = rel.substringAfter('/', "")
          val remoteBase = rootByTag[tag]
          if (remoteBase != null && subRel.isNotBlank()) {
            return File(remoteBase, subRel).absolutePath
          }
        }
        return File(partitionRoots.first().second, rel).absolutePath
      }

      val backupEntries = mutableListOf<OsBackupEntry>()
      val totalItems = distinctModified.size + distinctSidecars.size
      var processedItems = 0

      // 1. Write back modified binaries/configs in bounded batches (fast & deadlock-free)
      for (chunk in distinctModified.chunked(ROOT_BATCH_SIZE)) {
        val commands = StringBuilder()
        commands.appendLine("set -e")
        for (rel in chunk) {
          val stagedFile = File(stagedRoot, rel)
          if (!stagedFile.exists() || !stagedFile.isFile) continue
          val remoteOrig = resolveRemotePath(rel)
          val remoteBak = "${remoteOrig}${OsSignResignEngine.BACKUP_SUFFIX}"
          val qStaged = shellQuote(stagedFile.absolutePath)
          val qOrig = shellQuote(remoteOrig)
          val qBak = shellQuote(remoteBak)
          val qTmp = shellQuote("${remoteOrig}.appsign.tmp")

          commands.appendLine("if [ ! -L $qOrig ] && [ -f $qOrig ]; then")
          if (createBackups) {
            commands.appendLine("  if [ ! -e $qBak ] && [ ! -L $qBak ]; then cp -p $qOrig $qBak; fi")
            backupEntries += OsBackupEntry(originalPath = remoteOrig, backupPath = remoteBak, kind = "ROOT_FILE")
          }
          commands.appendLine("  MODE=$(stat -c %a $qOrig 2>/dev/null || echo 644)")
          commands.appendLine("  OWNER=$(stat -c %u:%g $qOrig 2>/dev/null || echo '')")
          commands.appendLine("  cp $qStaged $qTmp")
          commands.appendLine("  chmod \"\$MODE\" $qTmp 2>/dev/null || chmod 644 $qTmp")
          commands.appendLine("  [ -n \"\$OWNER\" ] && chown \"\$OWNER\" $qTmp 2>/dev/null || true")
          commands.appendLine("  chcon --reference=$qOrig $qTmp 2>/dev/null || true")
          commands.appendLine("  mv -f $qTmp $qOrig")
          commands.appendLine("fi")
        }
        val res = executeRootScript(commands.toString(), timeoutSeconds = 90)
        if (res.timedOut) {
          throw IllegalStateException("Root write-back timed out.")
        }
        if (res.exitCode != 0) {
          throw IllegalStateException("Root write-back failed: ${res.output}")
        }
        processedItems += chunk.size
        onProgress(processedItems, totalItems, "Root write: ${chunk.last()}")
      }

      // 2. Backup & delete obsolete OAT / fsv_meta sidecars in bounded batches
      for (chunk in distinctSidecars.chunked(ROOT_BATCH_SIZE)) {
        val commands = StringBuilder()
        commands.appendLine("set -e")
        for (sRel in chunk) {
          val remoteSidecar = resolveRemotePath(sRel)
          val remoteBak = "${remoteSidecar}${OsSignResignEngine.BACKUP_SUFFIX}"
          val qSidecar = shellQuote(remoteSidecar)
          val qBak = shellQuote(remoteBak)
          commands.appendLine("if [ ! -L $qSidecar ] && [ -f $qSidecar ]; then")
          if (createBackups) {
            commands.appendLine("  if [ ! -e $qBak ] && [ ! -L $qBak ]; then cp -p $qSidecar $qBak; fi")
            backupEntries += OsBackupEntry(originalPath = remoteSidecar, backupPath = remoteBak, kind = "DELETED_BACKUP")
          }
          commands.appendLine("  rm -f $qSidecar")
          commands.appendLine("fi")
        }
        val res = executeRootScript(commands.toString(), timeoutSeconds = 60)
        if (res.timedOut) {
          throw IllegalStateException("Root sidecar cleanup timed out.")
        }
        if (res.exitCode != 0) {
          throw IllegalStateException("Root sidecar cleanup failed: ${res.output}")
        }
        processedItems += chunk.size
        onProgress(processedItems, totalItems, "Sidecars: ${chunk.last()}")
      }

      if (createBackups && backupEntries.isNotEmpty()) {
        OsBackupManifest(
          sessionId = UUID.randomUUID().toString(),
          rootDirectory = partitionRoots.joinToString(" + ") { it.second },
          createdAtIso = CryptoSupport.nowIso(),
          entries = backupEntries.distinctBy { it.originalPath },
          rootDirectories = partitionRoots.map { it.second },
        )
      } else {
        null
      }
    }

  suspend fun restoreRootBackups(
    manifest: OsBackupManifest,
    onProgress: (done: Int, total: Int, label: String) -> Unit = { _, _, _ -> },
  ): Pair<Int, List<String>> =
    withContext(Dispatchers.IO) {
      val errors = mutableListOf<String>()
      var restored = 0
      val total = manifest.entries.size
      var processed = 0

      for (chunk in manifest.entries.chunked(ROOT_BATCH_SIZE)) {
        val script = buildString {
          for (entry in chunk) {
            val qOrig = shellQuote(entry.originalPath)
            val qBak = shellQuote(entry.backupPath)
            val qParent = shellQuote(File(entry.originalPath).parent ?: "/")
            val qName = shellQuote(File(entry.originalPath).name)
            appendLine("if [ ! -L $qOrig ] && [ ! -L $qBak ] && [ -f $qBak ]; then")
            appendLine("  mkdir -p $qParent 2>/dev/null || true")
            appendLine("  if mv -f $qBak $qOrig; then echo \"__R_OK__\"; else echo \"__R_ERR__:${'$'}(printf '%s' $qName)\"; fi")
            appendLine("fi")
          }
        }
        val res = executeRootScript(script, timeoutSeconds = 60) { line ->
          if (line == "__R_OK__") restored++
          else if (line.startsWith("__R_ERR__:")) errors += "Failed ${line.removePrefix("__R_ERR__:")}"
        }
        if (res.timedOut) {
          errors += "Root restore batch timed out (${chunk.size} items)."
        }
        processed += chunk.size
        onProgress(processed, total, "Restaurer ${chunk.lastOrNull()?.let { File(it.originalPath).name } ?: ""}")
      }
      restored to errors
    }

  suspend fun deleteRootBackups(
    manifest: OsBackupManifest,
    onProgress: (done: Int, total: Int, label: String) -> Unit = { _, _, _ -> },
  ): Pair<Int, List<String>> =
    withContext(Dispatchers.IO) {
      val errors = mutableListOf<String>()
      var deleted = 0
      val total = manifest.entries.size
      var processed = 0

      for (chunk in manifest.entries.chunked(ROOT_BATCH_SIZE)) {
        val script = buildString {
          for (entry in chunk) {
            val qBak = shellQuote(entry.backupPath)
            val qName = shellQuote(File(entry.backupPath).name)
            appendLine("if [ ! -L $qBak ] && [ -f $qBak ]; then")
            appendLine("  if rm -f $qBak; then echo \"__D_OK__\"; else echo \"__D_ERR__:${'$'}(printf '%s' $qName)\"; fi")
            appendLine("fi")
          }
        }
        val res = executeRootScript(script, timeoutSeconds = 45) { line ->
          if (line == "__D_OK__") deleted++
          else if (line.startsWith("__D_ERR__:")) errors += "Failed ${line.removePrefix("__D_ERR__:")}"
        }
        if (res.timedOut) {
          errors += "Root backup cleanup batch timed out (${chunk.size} items)."
        }
        processed += chunk.size
        onProgress(processed, total, "Suppression .appsign.bak ($processed/$total)")
      }

      // Sweep any remaining orphaned regular *.appsign.bak across all rootDirectories (never following symlinks)
      val sweepRoots =
        manifest.rootDirectories
          .ifEmpty { listOf(manifest.rootDirectory) }
          .map { it.trim() }
          .filter { it.isNotBlank() }
          .distinct()
      if (sweepRoots.isNotEmpty() && errors.isEmpty()) {
        for (rootPath in sweepRoots) {
          val qRoot = shellQuote(rootPath)
          val sweepScript =
            """
            if [ -d $qRoot ]; then
              EXTRA=${'$'}(find $qRoot -mindepth 1 -type l -prune -o -type f -name '*.appsign.bak' -print 2>/dev/null | wc -l | tr -d ' ')
              find $qRoot -mindepth 1 -type l -prune -o -type f -name '*.appsign.bak' -exec rm -f {} + 2>/dev/null || true
              echo "__SWEEP__=${'$'}EXTRA"
            fi
            """.trimIndent()
          val sweepRes = executeRootScript(sweepScript, timeoutSeconds = 45)
          val extra = Regex("""__SWEEP__=(\d+)""").find(sweepRes.output)?.groupValues?.get(1)?.toIntOrNull() ?: 0
          deleted += extra
        }
      }

      deleted to errors
    }

  private fun shellQuote(arg: String): String = "'" + arg.replace("'", "'\\''") + "'"
}
