package com.hephaistos.appsign.android.ui.viewmodel

import android.content.Context
import android.net.Uri
import com.hephaistos.appsign.android.data.local.ManagedKeyEntity
import com.hephaistos.appsign.android.data.repository.HistoryRepository
import com.hephaistos.appsign.android.data.repository.KeyRegistryRepository
import com.hephaistos.appsign.android.system.DeviceStorageHelper
import com.hephaistos.appsign.android.system.RootBridge
import com.hephaistos.appsign.core.ask.AskKeyManager
import com.hephaistos.appsign.core.model.AskContainer
import com.hephaistos.appsign.core.model.IdentityInput
import com.hephaistos.appsign.core.model.OsBackupManifest
import com.hephaistos.appsign.core.model.OsResignKeyStrategy
import com.hephaistos.appsign.core.model.OsSignInspectionReport
import com.hephaistos.appsign.core.model.OsSignResignReport
import com.hephaistos.appsign.core.model.ResignProResult
import com.hephaistos.appsign.core.model.TargetSignatureProfile
import com.hephaistos.appsign.core.ossign.OsResignPlan
import com.hephaistos.appsign.core.ossign.OsSignAnalyzerEngine
import com.hephaistos.appsign.core.ossign.OsSignResignEngine
import com.hephaistos.appsign.core.pro.ResignProEngine
import com.hephaistos.appsign.core.report.ReportFormatters
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable

import com.hephaistos.appsign.core.model.OsDisposition
import com.hephaistos.appsign.core.model.OsProLogEntry
import com.hephaistos.appsign.core.model.OsProLogLevel
import com.hephaistos.appsign.core.model.OsProSourceMode
import com.hephaistos.appsign.core.ossign.OsSignProEngine
import com.hephaistos.appsign.core.ossign.PartitionRootSpec
import java.time.LocalTime
import java.time.format.DateTimeFormatter

data class OsSignUiState(
  val targetDirPath: String = "",
  val viaRoot: Boolean = false,
  val isRunning: Boolean = false,
  val progressLabel: String = "",
  val progressCurrent: Int = 0,
  val progressTotal: Int = 0,
  val inspectionReport: OsSignInspectionReport? = null,
  val resignReport: OsSignResignReport? = null,
  val activeBackupManifest: OsBackupManifest? = null,
  val activeBackupViaRoot: Boolean = false,
  val showStrategyDialog: Boolean = false,
  val createBackups: Boolean = true,
  val statusMessage: String? = null,
  val errorMessage: String? = null,
)

data class OsSignProUiState(
  val sourceMode: OsProSourceMode = OsProSourceMode.GSI_UNIFIED,
  val targetDirPath: String = "",
  val partitionPaths: List<String> = emptyList(),
  val viaRoot: Boolean = false,
  val isRunning: Boolean = false,
  val progressLabel: String = "",
  val progressCurrent: Int = 0,
  val progressTotal: Int = 0,
  val logs: List<OsProLogEntry> = emptyList(),
  val inspectionReport: OsSignInspectionReport? = null,
  val selectedGroupIds: Set<String> = emptySet(),
  val resignReport: OsSignResignReport? = null,
  val activeBackupManifest: OsBackupManifest? = null,
  val activeBackupViaRoot: Boolean = false,
  val showStrategyDialog: Boolean = false,
  val createBackups: Boolean = true,
  val archivedKeyPaths: List<String> = emptyList(),
  val statusMessage: String? = null,
  val errorMessage: String? = null,
)

@Serializable
data class PersistedOsBackupState(
  val viaRoot: Boolean,
  val manifest: OsBackupManifest,
)

class OsSignAndProCoordinator(
  private val appContext: Context,
  private val keyRepo: KeyRegistryRepository,
  private val historyRepo: HistoryRepository,
) {
  private val askKeysDir: File
    get() = File(appContext.filesDir, "appsign_keys").apply { mkdirs() }

  private val osStagingDir: File
    get() = File(appContext.cacheDir, "appsign_os_staging")

  private val osProStagingDir: File
    get() = File(appContext.cacheDir, "appsign_os_pro_staging")

  private val persistedManifestFile: File
    get() = File(appContext.filesDir, "appsign_os_backups.json")

  private val persistedProManifestFile: File
    get() = File(appContext.filesDir, "appsign_os_pro_backups.json")

  private val logTimeFmt = DateTimeFormatter.ofPattern("HH:mm:ss")

  fun loadPersistedBackupState(): PersistedOsBackupState? = loadBackupFile(persistedManifestFile)

  fun loadPersistedProBackupState(): PersistedOsBackupState? = loadBackupFile(persistedProManifestFile)

  private fun loadBackupFile(file: File): PersistedOsBackupState? =
    runCatching {
      if (!file.exists()) return null
      ReportFormatters.json.decodeFromString(
        PersistedOsBackupState.serializer(),
        file.readText(Charsets.UTF_8),
      )
    }.getOrNull()

  fun savePersistedBackupState(viaRoot: Boolean, manifest: OsBackupManifest?) =
    saveBackupFile(persistedManifestFile, viaRoot, manifest)

  fun savePersistedProBackupState(viaRoot: Boolean, manifest: OsBackupManifest?) =
    saveBackupFile(persistedProManifestFile, viaRoot, manifest)

  private fun saveBackupFile(file: File, viaRoot: Boolean, manifest: OsBackupManifest?) {
    if (manifest == null || manifest.entries.isEmpty()) {
      file.delete()
      return
    }
    val payload = PersistedOsBackupState(viaRoot = viaRoot, manifest = manifest)
    file.writeText(
      ReportFormatters.json.encodeToString(PersistedOsBackupState.serializer(), payload),
      Charsets.UTF_8,
    )
  }

  private fun resolvePublicAskArchiveDir(): File {
    return if (DeviceStorageHelper.hasFullStorageAccess(appContext)) {
      File(DeviceStorageHelper.defaultSdcardPath(), "APPSIGN/KEY")
    } else {
      File(appContext.getExternalFilesDir(null) ?: appContext.filesDir, "APPSIGN/KEY")
    }
  }

  suspend fun analyzeResignProTarget(apkFile: File): TargetSignatureProfile =
    withContext(Dispatchers.IO) { ResignProEngine.analyzeTarget(apkFile) }

  suspend fun executeResignPro(
    targets: List<SelectedApkTarget>,
    analyzedProfile: TargetSignatureProfile?,
    identities: List<IdentityInput>,
    workDir: File,
    safTreeUri: Uri?,
  ): ResignProResult {
    val createdContainers = mutableListOf<AskContainer>()
    var primaryProResult: ResignProResult? = null

    for ((idx, target) in targets.withIndex()) {
      val outFile = File(workDir, "${target.localFile.nameWithoutExtension}-resignpro.apk")
      val result =
        withContext(Dispatchers.IO) {
          ResignProEngine.resignPro(
            inputApk = target.localFile,
            outputApk = outFile,
            identities = identities,
            askOutputDir = askKeysDir,
            targetProfileOverride = if (idx == 0) analyzedProfile else null,
            onAskCreated = { container, _ -> createdContainers += container },
          )
        }
      if (result.resignResult.success && safTreeUri != null) {
        withContext(Dispatchers.IO) {
          runCatching {
            DeviceStorageHelper.copyFileToSafTree(
              appContext,
              outFile,
              safTreeUri,
              "application/vnd.android.package-archive",
            )
            result.resignResult.v4IdsigOutputPath?.let { idsig ->
              DeviceStorageHelper.copyFileToSafTree(appContext, File(idsig), safTreeUri)
            }
          }
        }
      }
      if (primaryProResult == null) primaryProResult = result
      historyRepo.logOperation(
        operationType = "RESIGNPRO",
        fileNames = target.displayName,
        keyAlias = result.generatedAskContainers.firstOrNull()?.metadata?.alias,
        status = if (result.resignResult.success) "SUCCESS" else "FAILED",
        detailsSummary =
          if (result.resignResult.success) {
            val spec = result.targetProfile.signerProfiles.firstOrNull()?.keySpec
            "Cloned ${spec?.keyAlgorithm} ${spec?.keySizeBits}-bit -> ${outFile.name}"
          } else {
            result.resignResult.errorMessage ?: "RESIGNPRO failed"
          },
        reportJson = ReportFormatters.resignProToJson(result),
      )
    }

    createdContainers.distinctBy { it.keyId }.forEach { container ->
      keyRepo.registerContainer(container)
    }
    return primaryProResult ?: throw IllegalStateException("No target APK processed.")
  }

  private suspend fun resolveEffectiveViaRoot(targetDirPath: String, requestedViaRoot: Boolean): Boolean {
    if (requestedViaRoot) return true
    val localDir = File(targetDirPath)
    if (localDir.exists() && localDir.isDirectory && localDir.canRead()) {
      return false
    }
    val probe = RootBridge.probeRootAccess()
    if (probe.available) {
      return true
    }
    throw IllegalArgumentException(
      "Directory not found or inaccessible (${targetDirPath}). If this path is under /data or system partitions, enable Root (su) in Settings."
    )
  }

  suspend fun runOsVerify(
    targetDirPath: String,
    viaRoot: Boolean,
    onResolvedRootMode: (Boolean) -> Unit = {},
    onProgress: (Int, String) -> Unit,
  ): OsSignInspectionReport {
    val effectiveViaRoot = resolveEffectiveViaRoot(targetDirPath, viaRoot)
    onResolvedRootMode(effectiveViaRoot)

    var extraSymlinks = 0
    val scanRoot =
      if (effectiveViaRoot) {
        onProgress(0, "Root staging (global mount namespace)...")
        val stageRes = RootBridge.stageDirectoryTreeViaRoot(targetDirPath, osStagingDir)
        extraSymlinks = stageRes.symlinksIgnoredCount
        osStagingDir
      } else {
        File(targetDirPath)
      }

    val rawReport = withContext(Dispatchers.IO) { OsSignAnalyzerEngine.analyzeDirectory(scanRoot, onProgress) }
    val normalizedReport =
      if (effectiveViaRoot) {
        rawReport.copy(
          rootDirectory = targetDirPath,
          symlinksIgnoredCount = rawReport.symlinksIgnoredCount + extraSymlinks,
        )
      } else {
        rawReport
      }
    historyRepo.logOperation(
      operationType = "OS_VERIFY",
      fileNames = File(targetDirPath).name.ifBlank { targetDirPath },
      keyAlias = "${normalizedReport.groups.size} groups",
      status = "SUCCESS",
      detailsSummary =
        "Signed=${normalizedReport.signedArtifactsCount}, Preserved=${normalizedReport.preservedUnsignedCount}, SymlinksIgnored=${normalizedReport.symlinksIgnoredCount}",
      reportJson = ReportFormatters.osSignInspectionToText(normalizedReport).take(8_192),
    )
    return normalizedReport
  }

  suspend fun runOsResign(
    targetDirPath: String,
    viaRoot: Boolean,
    existingInspection: OsSignInspectionReport?,
    strategy: OsResignKeyStrategy,
    identitiesPerGroup: Map<String, IdentityInput>,
    selectedKeysPerGroup: Map<String, ManagedKeyEntity>,
    passphrasesPerGroup: Map<String, CharArray>,
    clonePassphrase: CharArray?,
    createBackups: Boolean,
    onResolvedRootMode: (Boolean) -> Unit = {},
    onProgress: (Int, Int, String) -> Unit,
  ): OsSignResignReport {
    val effectiveViaRoot = resolveEffectiveViaRoot(targetDirPath, viaRoot)
    onResolvedRootMode(effectiveViaRoot)

    val inspection =
      if (existingInspection != null && (!effectiveViaRoot || osStagingDir.exists())) {
        existingInspection
      } else {
        runOsVerify(targetDirPath, effectiveViaRoot, onResolvedRootMode) { count, label ->
          onProgress(count, 0, label)
        }
      }

    val unlockedMap =
      if (strategy == OsResignKeyStrategy.USE_EXISTING_KEYS) {
        withContext(Dispatchers.IO) {
          inspection.groups.associate { grp ->
            val entity =
              selectedKeysPerGroup[grp.groupId]
                ?: throw IllegalArgumentException("Missing key for group ${grp.label}")
            grp.groupId to keyRepo.unlockKey(entity, passphrasesPerGroup[grp.groupId])
          }
        }
      } else {
        emptyMap()
      }

    val createdContainers = mutableListOf<AskContainer>()
    val plan =
      OsResignPlan(
        strategy = strategy,
        identityPerGroup = identitiesPerGroup,
        existingKeyPerGroup = unlockedMap,
        clonePassphrase = clonePassphrase,
        createBackups = if (effectiveViaRoot) false else createBackups,
      )

    val rawReport =
      withContext(Dispatchers.IO) {
        OsSignResignEngine.executeResign(
          inspection = inspection,
          plan = plan,
          askOutputDir = askKeysDir,
          onAskCreated = { container, _ -> createdContainers += container },
          onProgress = onProgress,
        )
      }

    createdContainers.distinctBy { it.keyId }.forEach { container ->
      keyRepo.registerContainer(container)
    }

    val finalManifest =
      if (effectiveViaRoot) {
        val changedRelPaths =
          (rawReport.outcomes.filter { it.success }.map { it.relativePath } +
            rawReport.updatedReferencePaths).distinct()
        RootBridge.applyStagedFilesInPlaceViaRoot(
          stagedRoot = osStagingDir,
          remoteRootDir = File(targetDirPath),
          relativePaths = changedRelPaths,
          createBackups = createBackups,
          onProgress = onProgress,
        )
      } else {
        rawReport.backupManifest
      }

    val finalReport =
      rawReport.copy(
        rootDirectory = targetDirPath,
        backupManifest = finalManifest,
      )

    if (finalManifest != null) {
      savePersistedBackupState(viaRoot = effectiveViaRoot, manifest = finalManifest)
    }

    historyRepo.logOperation(
      operationType = "OS_RESIGN",
      fileNames = File(targetDirPath).name.ifBlank { targetDirPath },
      keyAlias = strategy.name,
      status = if (finalReport.totalFailed == 0) "SUCCESS" else "WARNING",
      detailsSummary =
        "Succeeded=${finalReport.totalSucceeded}/${finalReport.totalResigned}, Refs=${finalReport.totalReferencesUpdated}, SymlinksIgnored=${finalReport.symlinksIgnoredCount}",
      reportJson = ReportFormatters.osSignResignToText(finalReport).take(8_192),
    )
    return finalReport
  }

  // --- OS SIGN PRO ---

  private fun buildUniquePartitionTags(paths: List<String>): List<Pair<String, String>> {
    val used = mutableMapOf<String, Int>()
    return paths.map { raw ->
      val clean = raw.trim().trimEnd('/').ifBlank { "/" }
      val base = File(clean).name.replace(Regex("[^a-zA-Z0-9._-]+"), "_").ifBlank { "part" }
      val count = (used[base] ?: 0) + 1
      used[base] = count
      val tag = if (count == 1) base else "${base}_$count"
      tag to clean
    }
  }

  private suspend fun resolveEffectiveViaRootForPaths(
    paths: List<String>,
    requestedViaRoot: Boolean,
  ): Boolean {
    if (requestedViaRoot) return true
    val cleanPaths = paths.map { it.trim() }.filter { it.isNotBlank() }
    if (cleanPaths.isNotEmpty() && cleanPaths.all { p -> File(p).let { it.exists() && it.isDirectory && it.canRead() } }) {
      return false
    }
    val probe = RootBridge.probeRootAccess()
    if (probe.available) {
      return true
    }
    val missing = cleanPaths.firstOrNull { p -> !File(p).let { it.exists() && it.isDirectory && it.canRead() } } ?: ""
    throw IllegalArgumentException(
      "Directory not found or inaccessible ($missing). If this path is under /data or system partitions, enable Root (su) in Settings."
    )
  }

  suspend fun runOsProVerify(
    sourceMode: OsProSourceMode,
    targetDirPath: String,
    partitionPaths: List<String>,
    viaRoot: Boolean,
    onResolvedRootMode: (Boolean) -> Unit = {},
    onLog: (OsProLogEntry) -> Unit = {},
    onProgress: (Int, String) -> Unit,
  ): OsSignInspectionReport {
    val rawSelectedPaths =
      when (sourceMode) {
        OsProSourceMode.GSI_UNIFIED -> listOf(targetDirPath.trim()).filter { it.isNotBlank() }
        OsProSourceMode.MULTI_PARTITION ->
          partitionPaths.map { it.trim() }.filter { it.isNotBlank() }.distinct().ifEmpty {
            listOf(targetDirPath.trim()).filter { it.isNotBlank() }
          }
      }
    if (rawSelectedPaths.isEmpty()) {
      throw IllegalArgumentException("Aucun répertoire ou partition sélectionné.")
    }

    val effectiveViaRoot = resolveEffectiveViaRootForPaths(rawSelectedPaths, viaRoot)
    onResolvedRootMode(effectiveViaRoot)

    val taggedRoots: List<Pair<String, String>> =
      when (sourceMode) {
        OsProSourceMode.GSI_UNIFIED -> {
          val mainPath = rawSelectedPaths.first()
          if (effectiveViaRoot) {
            RootBridge.discoverGsiPartitionsViaRoot(mainPath)
          } else {
            val local = OsSignProEngine.discoverLocalGsiPartitions(File(mainPath))
            if (local.isNotEmpty()) local.map { it.partitionTag to it.originalPath }
            else buildUniquePartitionTags(listOf(mainPath))
          }
        }
        OsProSourceMode.MULTI_PARTITION -> buildUniquePartitionTags(rawSelectedPaths)
      }

    val displayLabel =
      if (taggedRoots.size > 1) taggedRoots.joinToString(" + ") { it.second }
      else taggedRoots.first().second

    if (taggedRoots.size > 1) {
      onLog(
        OsProLogEntry(
          id = OsProLogEntry.nextId(),
          timestamp = LocalTime.now().format(logTimeFmt),
          level = OsProLogLevel.ANALYZE,
          message =
            "Mode ${sourceMode.name} : ${taggedRoots.size} partitions liées (${taggedRoots.joinToString(", ") { it.first }})",
        )
      )
    }

    var extraSymlinks = 0
    var remoteSidecars = emptyList<String>()
    val partitionSpecs: List<PartitionRootSpec> =
      if (effectiveViaRoot) {
        onLog(
          OsProLogEntry(
            id = OsProLogEntry.nextId(),
            timestamp = LocalTime.now().format(logTimeFmt),
            level = OsProLogLevel.INFO,
            message = "Staging Root (su global mount namespace) sur ${taggedRoots.size} racine(s)...",
          )
        )
        onProgress(0, "Root staging (${taggedRoots.joinToString("+") { it.first }})...")
        val stageRes = RootBridge.stageMultiRootsViaRoot(taggedRoots, osProStagingDir)
        extraSymlinks = stageRes.symlinksIgnoredCount
        remoteSidecars = stageRes.sidecarRelativePaths
        onLog(
          OsProLogEntry(
            id = OsProLogEntry.nextId(),
            timestamp = LocalTime.now().format(logTimeFmt),
            level = OsProLogLevel.ANALYZE,
            message = "Staging terminé : ${stageRes.stagedCount} fichiers copiés, ${stageRes.sidecarRelativePaths.size} sidecars, $extraSymlinks symlinks ignorés.",
          )
        )
        val multiRoot = taggedRoots.size > 1
        taggedRoots.map { (tag, remotePath) ->
          PartitionRootSpec(
            partitionTag = tag,
            scanDir = if (multiRoot) File(osProStagingDir, tag) else osProStagingDir,
            originalPath = remotePath,
          )
        }
      } else {
        taggedRoots.map { (tag, localPath) ->
          PartitionRootSpec(
            partitionTag = tag,
            scanDir = File(localPath),
            originalPath = localPath,
          )
        }
      }

    val report =
      withContext(Dispatchers.IO) {
        OsSignProEngine.analyzeRootsPro(
          partitionSpecs = partitionSpecs,
          sourceMode = sourceMode,
          displayRootLabel = displayLabel,
          extraSymlinksIgnored = extraSymlinks,
          remoteSidecarRelativePaths = remoteSidecars,
          onLog = onLog,
          onProgress = onProgress,
        )
      }

    historyRepo.logOperation(
      operationType = "OS_PRO_VERIFY",
      fileNames = taggedRoots.joinToString("+") { it.first },
      keyAlias = "${report.groups.count { it.disposition == OsDisposition.CRITICAL_AOSP }}/${report.groups.size} AOSP",
      status = "SUCCESS",
      detailsSummary =
        "Mode=${sourceMode.name}, Partitions=${taggedRoots.size}, Signed=${report.signedArtifactsCount}, Sidecars=${report.sidecarItems.size}, Symlinks=${report.symlinksIgnoredCount}",
      reportJson = ReportFormatters.osSignInspectionToText(report).take(8_192),
    )
    return report
  }

  suspend fun runOsProResign(
    sourceMode: OsProSourceMode,
    targetDirPath: String,
    partitionPaths: List<String>,
    viaRoot: Boolean,
    existingInspection: OsSignInspectionReport?,
    selectedGroupIds: Set<String>,
    strategy: OsResignKeyStrategy,
    identitiesPerGroup: Map<String, IdentityInput>,
    selectedKeysPerGroup: Map<String, ManagedKeyEntity>,
    passphrasesPerGroup: Map<String, CharArray>,
    clonePassphrase: CharArray?,
    createBackups: Boolean,
    onResolvedRootMode: (Boolean) -> Unit = {},
    onLog: (OsProLogEntry) -> Unit = {},
    onProgress: (Int, Int, String) -> Unit,
  ): OsSignResignReport {
    val rawSelectedPaths =
      when (sourceMode) {
        OsProSourceMode.GSI_UNIFIED -> listOf(targetDirPath.trim()).filter { it.isNotBlank() }
        OsProSourceMode.MULTI_PARTITION ->
          partitionPaths.map { it.trim() }.filter { it.isNotBlank() }.distinct().ifEmpty {
            listOf(targetDirPath.trim()).filter { it.isNotBlank() }
          }
      }
    val effectiveViaRoot = resolveEffectiveViaRootForPaths(rawSelectedPaths, viaRoot)
    onResolvedRootMode(effectiveViaRoot)

    val inspection =
      if (
        existingInspection != null &&
          existingInspection.sourceMode == sourceMode &&
          (!effectiveViaRoot || osProStagingDir.exists())
      ) {
        existingInspection
      } else {
        runOsProVerify(
          sourceMode = sourceMode,
          targetDirPath = targetDirPath,
          partitionPaths = partitionPaths,
          viaRoot = effectiveViaRoot,
          onResolvedRootMode = onResolvedRootMode,
          onLog = onLog,
        ) { count, label ->
          onProgress(count, 0, label)
        }
      }

    val effectiveSelectedGroupIds =
      selectedGroupIds.ifEmpty {
        inspection.groups.filter { it.disposition == OsDisposition.CRITICAL_AOSP }.map { it.groupId }.toSet()
      }

    val targetGroups = inspection.groups.filter { it.groupId in effectiveSelectedGroupIds }
    val unlockedMap =
      if (strategy == OsResignKeyStrategy.USE_EXISTING_KEYS) {
        withContext(Dispatchers.IO) {
          targetGroups.associate { grp ->
            val entity =
              selectedKeysPerGroup[grp.groupId]
                ?: throw IllegalArgumentException("Clé .ask manquante pour ${grp.label}")
            grp.groupId to keyRepo.unlockKey(entity, passphrasesPerGroup[grp.groupId])
          }
        }
      } else {
        emptyMap()
      }

    val createdContainers = mutableListOf<AskContainer>()
    val plan =
      OsResignPlan(
        strategy = strategy,
        identityPerGroup = identitiesPerGroup,
        existingKeyPerGroup = unlockedMap,
        clonePassphrase = clonePassphrase,
        createBackups = if (effectiveViaRoot) false else createBackups,
      )

    val publicArchiveDir = resolvePublicAskArchiveDir()
    val rawReport =
      withContext(Dispatchers.IO) {
        OsSignProEngine.executeResignPro(
          inspection = inspection,
          selectedGroupIds = effectiveSelectedGroupIds,
          plan = plan,
          askOutputDir = askKeysDir,
          publicAskArchiveDir = publicArchiveDir,
          deferSidecarDeletionToCaller = effectiveViaRoot,
          onAskCreated = { container, _ -> createdContainers += container },
          onLog = onLog,
          onProgress = onProgress,
        )
      }

    createdContainers.distinctBy { it.keyId }.forEach { container ->
      keyRepo.registerContainer(container)
    }

    val partitionRootsForWriteback =
      buildUniquePartitionTags(
        inspection.partitionRoots.ifEmpty { rawSelectedPaths }
      )

    val finalManifest =
      if (effectiveViaRoot) {
        val changedRelPaths =
          (rawReport.outcomes.filter { it.success }.map { it.relativePath } +
            rawReport.updatedReferencePaths).distinct()
        onLog(
          OsProLogEntry(
            id = OsProLogEntry.nextId(),
            timestamp = LocalTime.now().format(logTimeFmt),
            level = OsProLogLevel.INFO,
            message = "Application Root sur place (${partitionRootsForWriteback.size} partition(s)) : ${changedRelPaths.size} fichier(s) modifié(s), ${rawReport.removedSidecarPaths.size} sidecar(s) à supprimer...",
          )
        )
        val rootManifest =
          RootBridge.applyStagedRootsInPlaceViaRoot(
            stagedRoot = osProStagingDir,
            partitionRoots = partitionRootsForWriteback,
            relativePaths = changedRelPaths,
            createBackups = createBackups,
            sidecarRelativePathsToRemove = rawReport.removedSidecarPaths,
            onProgress = onProgress,
          )
        onLog(
          OsProLogEntry(
            id = OsProLogEntry.nextId(),
            timestamp = LocalTime.now().format(logTimeFmt),
            level = OsProLogLevel.OK,
            message = "Écriture Root terminée (${rootManifest?.entries?.size ?: 0} sauvegarde(s) .appsign.bak créée(s)).",
          )
        )
        rootManifest
      } else {
        rawReport.backupManifest
      }

    val finalReport =
      rawReport.copy(
        rootDirectory = inspection.rootDirectory,
        backupManifest = finalManifest,
      )

    if (finalManifest != null) {
      savePersistedProBackupState(viaRoot = effectiveViaRoot, manifest = finalManifest)
    }

    historyRepo.logOperation(
      operationType = "OS_SIGN_PRO",
      fileNames = partitionRootsForWriteback.joinToString("+") { it.first },
      keyAlias = strategy.name,
      status = if (finalReport.totalFailed == 0 && finalReport.coherenceReport?.passed != false) "SUCCESS" else "WARNING",
      detailsSummary =
        "Mode=${sourceMode.name}, Resigned=${finalReport.totalSucceeded}/${finalReport.totalResigned}, Refs=${finalReport.totalReferencesUpdated}, SidecarsRemoved=${finalReport.removedSidecarPaths.size}",
      reportJson = ReportFormatters.osSignResignToText(finalReport).take(8_192),
    )
    return finalReport
  }

  suspend fun restoreBackups(
    manifest: OsBackupManifest,
    viaRoot: Boolean,
    isPro: Boolean = false,
    onProgress: (Int, Int, String) -> Unit = { _, _, _ -> },
  ): Pair<Int, List<String>> {
    val result =
      withContext(Dispatchers.IO) {
        if (viaRoot) RootBridge.restoreRootBackups(manifest, onProgress)
        else OsSignResignEngine.restoreFromBackups(manifest, onProgress)
      }
    if (result.second.isEmpty()) {
      if (isPro) persistedProManifestFile.delete() else persistedManifestFile.delete()
    }
    return result
  }

  suspend fun deleteBackups(
    manifest: OsBackupManifest,
    viaRoot: Boolean,
    isPro: Boolean = false,
    onProgress: (Int, Int, String) -> Unit = { _, _, _ -> },
  ): Pair<Int, List<String>> {
    val result =
      withContext(Dispatchers.IO) {
        if (viaRoot) RootBridge.deleteRootBackups(manifest, onProgress)
        else OsSignResignEngine.deleteBackups(manifest, onProgress)
      }
    if (result.second.isEmpty()) {
      if (isPro) persistedProManifestFile.delete() else persistedManifestFile.delete()
    }
    return result
  }
}
