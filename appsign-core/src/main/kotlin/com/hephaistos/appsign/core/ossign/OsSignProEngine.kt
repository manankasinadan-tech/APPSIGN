package com.hephaistos.appsign.core.ossign

import com.hephaistos.appsign.core.apk.ApkSignerEngine
import com.hephaistos.appsign.core.apk.ApkVerifierEngine
import com.hephaistos.appsign.core.apk.JarSignerEngine
import com.hephaistos.appsign.core.ask.AskKeyManager
import com.hephaistos.appsign.core.crypto.CryptoSupport
import com.hephaistos.appsign.core.model.AskContainer
import com.hephaistos.appsign.core.model.AskInspectResult
import com.hephaistos.appsign.core.model.CertificateDetails
import com.hephaistos.appsign.core.model.IdentityInput
import com.hephaistos.appsign.core.model.OsArtifactKind
import com.hephaistos.appsign.core.model.OsArtifactResignOutcome
import com.hephaistos.appsign.core.model.OsBackupEntry
import com.hephaistos.appsign.core.model.OsBackupManifest
import com.hephaistos.appsign.core.model.OsCoherenceCheck
import com.hephaistos.appsign.core.model.OsCoherenceReport
import com.hephaistos.appsign.core.model.OsDisposition
import com.hephaistos.appsign.core.model.OsPermissionReference
import com.hephaistos.appsign.core.model.OsProLogEntry
import com.hephaistos.appsign.core.model.OsProLogLevel
import com.hephaistos.appsign.core.model.OsReferenceFormat
import com.hephaistos.appsign.core.model.OsResignKeyStrategy
import com.hephaistos.appsign.core.model.OsScannedArtifact
import com.hephaistos.appsign.core.model.OsSidecarItem
import com.hephaistos.appsign.core.model.OsSidecarKind
import com.hephaistos.appsign.core.model.OsSignInspectionReport
import com.hephaistos.appsign.core.model.OsSignResignReport
import com.hephaistos.appsign.core.model.OsSignatureGroup
import com.hephaistos.appsign.core.model.OsTrustAction
import com.hephaistos.appsign.core.model.SignatureSchemeVersion
import com.hephaistos.appsign.core.model.SigningOptions
import com.hephaistos.appsign.core.model.UnlockedKeyMaterial
import com.hephaistos.appsign.core.model.VerificationStatus
import com.hephaistos.appsign.core.pro.ResignProEngine
import java.io.File
import java.io.IOException
import java.nio.file.FileVisitOption
import java.nio.file.FileVisitResult
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.SimpleFileVisitor
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.BasicFileAttributes
import java.security.cert.X509Certificate
import java.time.Duration
import java.time.Instant
import java.time.LocalTime
import java.time.format.DateTimeFormatter
import java.util.EnumSet
import java.util.UUID
import java.util.concurrent.atomic.AtomicLong
import java.util.zip.ZipFile

object OsSignProEngine {

  private const val MAX_TEXT_SCAN_BYTES = 4L * 1024L * 1024L
  private val timeFmt = DateTimeFormatter.ofPattern("HH:mm:ss")
  private val logCounter = AtomicLong(1L)

  private val hexCertRegex = Regex("""\b(308[0-9a-fA-F]{120,})\b""")
  private val pemCertRegex =
    Regex("""-----BEGIN CERTIFICATE-----[\r\n\sA-Za-z0-9+/=]+-----END CERTIFICATE-----""")
  private val seinfoRegex = Regex("""<seinfo\s+value="([^"]+)"\s*/?>""", RegexOption.IGNORE_CASE)

  private val binarySkipExtensions =
    setOf(
      "so", "odex", "vdex", "art", "oat", "dex", "png", "jpg", "jpeg", "webp",
      "gif", "ogg", "mp3", "mp4", "wav", "ttf", "otf", "woff", "woff2", "img",
      "bin", "dat", "db", "gz", "xz", "lz4", "zst", "fsv_meta",
    )

  private val textLikeExtensions =
    setOf("xml", "conf", "cfg", "pem", "crt", "cer", "txt", "json", "prop", "rc", "policy", "info")

  private val criticalSharedUserIds =
    setOf(
      "android.uid.system",
      "android.uid.phone",
      "android.uid.bluetooth",
      "android.uid.nfc",
      "android.uid.networkstack",
      "android.uid.se",
      "android.uid.shell",
      "android.uid.systemui",
      "android.media",
      "android.uid.shared",
    )

  private fun emitLog(
    onLog: (OsProLogEntry) -> Unit,
    level: OsProLogLevel,
    message: String,
  ) {
    onLog(
      OsProLogEntry(
        id = logCounter.getAndIncrement(),
        timestamp = LocalTime.now().format(timeFmt),
        level = level,
        message = message,
      )
    )
  }

  fun analyzeDirectoryPro(
    rootDir: File,
    displayRootPath: String? = null,
    extraSymlinksIgnored: Int = 0,
    remoteSidecarRelativePaths: List<String> = emptyList(),
    onLog: (OsProLogEntry) -> Unit = {},
    onProgress: (scannedCount: Int, currentName: String) -> Unit = { _, _ -> },
  ): OsSignInspectionReport {
    if (!rootDir.exists() || !rootDir.isDirectory) {
      throw IllegalArgumentException("Target directory not found: ${rootDir.absolutePath}")
    }
    val startNs = System.nanoTime()
    val rootPath = rootDir.toPath()
    val effectiveRootLabel = displayRootPath ?: rootDir.absolutePath

    emitLog(onLog, OsProLogLevel.INFO, "Analyse OS SIGN PRO démarrée : $effectiveRootLabel")

    var totalVisited = 0
    var localSymlinksIgnored = 0
    val binaryCandidates = mutableListOf<File>()
    val refCandidates = mutableListOf<File>()
    val localSidecarFiles = mutableListOf<Pair<String, File>>()

    Files.walkFileTree(
      rootPath,
      EnumSet.noneOf(FileVisitOption::class.java),
      Int.MAX_VALUE,
      object : SimpleFileVisitor<Path>() {
        override fun preVisitDirectory(dir: Path, attrs: BasicFileAttributes): FileVisitResult {
          if (Files.isSymbolicLink(dir) || attrs.isSymbolicLink) {
            localSymlinksIgnored++
            val rel = runCatching { rootPath.relativize(dir).toString() }.getOrDefault(dir.fileName.toString())
            emitLog(onLog, OsProLogLevel.SKIP, "Symlink dossier ignoré : $rel")
            return FileVisitResult.SKIP_SUBTREE
          }
          return FileVisitResult.CONTINUE
        }

        override fun visitFile(file: Path, attrs: BasicFileAttributes): FileVisitResult {
          if (Files.isSymbolicLink(file) || attrs.isSymbolicLink) {
            localSymlinksIgnored++
            return FileVisitResult.CONTINUE
          }
          if (!attrs.isRegularFile) return FileVisitResult.CONTINUE

          val f = file.toFile()
          val nameLower = f.name.lowercase()
          if (nameLower.endsWith(".appsign.bak") || nameLower.endsWith(".bak")) {
            return FileVisitResult.CONTINUE
          }
          totalVisited++
          if (totalVisited % 50 == 0) {
            onProgress(totalVisited, f.name)
          }

          val rel = rootPath.relativize(file).toString().replace('\\', '/')
          val ext = f.extension.lowercase()
          when {
            ext == "apk" || ext == "apex" || ext == "jar" || ext == "capex" -> binaryCandidates += f
            ext == "odex" || ext == "vdex" || ext == "art" || ext == "fsv_meta" -> {
              localSidecarFiles += (rel to f)
            }
            ext == "der" || ext == "pem" || ext == "crt" || ext == "cer" || ext == "avbpubkey" || ext == "pubkey" -> {
              refCandidates += f
            }
            ext in textLikeExtensions || (f.length() in 1L..MAX_TEXT_SCAN_BYTES && ext !in binarySkipExtensions && looksLikeTextFile(f)) -> {
              refCandidates += f
            }
          }
          return FileVisitResult.CONTINUE
        }

        override fun visitFileFailed(file: Path, exc: IOException): FileVisitResult {
          if (Files.isSymbolicLink(file)) {
            localSymlinksIgnored++
          }
          return FileVisitResult.CONTINUE
        }
      },
    )

    val totalSymlinksIgnored = localSymlinksIgnored + extraSymlinksIgnored
    emitLog(
      onLog,
      OsProLogLevel.ANALYZE,
      "Inventaire : ${binaryCandidates.size} binaire(s), ${refCandidates.size} config/cert(s), ${localSidecarFiles.size + remoteSidecarRelativePaths.size} sidecar(s), $totalSymlinksIgnored symlink(s) ignoré(s).",
    )

    val scannedArtifacts = mutableListOf<OsScannedArtifact>()
    val certBySha256 = linkedMapOf<String, CertificateDetails>()
    val certsX509BySha256 = linkedMapOf<String, X509Certificate>()

    for ((idx, binFile) in binaryCandidates.withIndex()) {
      onProgress(idx + 1, binFile.name)
      val rel = rootPath.relativize(binFile.toPath()).toString().replace('\\', '/')
      val artifact = inspectBinaryArtifactPro(binFile, rel)
      scannedArtifacts += artifact

      if (artifact.trustAction == OsTrustAction.REQUIRES_RESIGN) {
        val pkgNote = artifact.packageName?.let { " [$it]" } ?: ""
        val uidNote = artifact.sharedUserId?.let { " uid=$it" } ?: ""
        val schemesStr = artifact.schemes.joinToString(",") { it.name }.ifBlank { "?" }
        if (idx < 40 || idx % 25 == 0 || artifact.apexHasEmbeddedPubKey || artifact.sharedUserId != null) {
          emitLog(
            onLog,
            if (artifact.apexHasEmbeddedPubKey) OsProLogLevel.WARN else OsProLogLevel.ANALYZE,
            "${artifact.kind.name} $rel ($schemesStr)$pkgNote$uidNote",
          )
        }
      }

      artifact.apkReport?.allUniqueSigners?.forEach { details ->
        certBySha256.putIfAbsent(details.fingerprints.sha256, details)
        certsX509BySha256.putIfAbsent(
          details.fingerprints.sha256,
          CryptoSupport.parseX509Certificate(details.certificatePem.toByteArray(Charsets.UTF_8)),
        )
      }
      if (artifact.kind == OsArtifactKind.JAR && artifact.trustAction == OsTrustAction.REQUIRES_RESIGN) {
        val jarRes = JarSignerEngine.verifyJar(binFile)
        jarRes.signers.forEach { details ->
          certBySha256.putIfAbsent(details.fingerprints.sha256, details)
          certsX509BySha256.putIfAbsent(
            details.fingerprints.sha256,
            CryptoSupport.parseX509Certificate(details.certificatePem.toByteArray(Charsets.UTF_8)),
          )
        }
      }
    }

    // Scan permission/config/fsverity references
    val refMatches = mutableListOf<OsPermissionReference>()
    val seinfoHintsBySha = mutableMapOf<String, String>()
    val signerSha256ColonToCert = certBySha256.keys.associateBy { it.lowercase() }
    val signerSha256CompactToSha256 = certBySha256.keys.associateBy { it.replace(":", "").lowercase() }
    val signerSha1ColonToSha256 =
      certBySha256.values.associate { it.fingerprints.sha1.lowercase() to it.fingerprints.sha256 }
    val signerSha1CompactToSha256 =
      certBySha256.values.associate { it.fingerprints.sha1.replace(":", "").lowercase() to it.fingerprints.sha256 }

    for (refFile in refCandidates) {
      val rel = rootPath.relativize(refFile.toPath()).toString().replace('\\', '/')
      val hits =
        scanReferenceFile(
          file = refFile,
          relativePath = rel,
          knownCertsBySha256 = certBySha256,
          seinfoHintsBySha = seinfoHintsBySha,
          signerSha256ColonToCert = signerSha256ColonToCert,
          signerSha256CompactToSha256 = signerSha256CompactToSha256,
          signerSha1ColonToSha256 = signerSha1ColonToSha256,
          signerSha1CompactToSha256 = signerSha1CompactToSha256,
        )
      if (hits.isNotEmpty()) {
        emitLog(
          onLog,
          OsProLogLevel.INFO,
          "Référence crypto détectée : $rel (${hits.size} correspondance(s))",
        )
        refMatches += hits
      }
    }
    certBySha256.forEach { (sha, details) ->
      certsX509BySha256.putIfAbsent(
        sha,
        CryptoSupport.parseX509Certificate(details.certificatePem.toByteArray(Charsets.UTF_8)),
      )
    }

    // Link sidecar artifacts (ODEX / VDEX / ART / FSV_META) to owner binaries
    val binaryRelSet = scannedArtifacts.map { it.relativePath }.toSet()
    val mergedSidecarPaths =
      (localSidecarFiles.map { it.first } + remoteSidecarRelativePaths)
        .map { it.replace('\\', '/').trimStart('/') }
        .distinct()
    val linkedSidecars =
      mergedSidecarPaths.mapNotNull { sidecarRel ->
        val owner = resolveSidecarOwner(sidecarRel, binaryRelSet) ?: return@mapNotNull null
        val kind =
          if (sidecarRel.lowercase().endsWith(".fsv_meta")) OsSidecarKind.FSVERITY_META
          else OsSidecarKind.OAT_ARTIFACT
        val absPath =
          localSidecarFiles.firstOrNull { it.first == sidecarRel }?.second?.absolutePath
            ?: File(effectiveRootLabel, sidecarRel).absolutePath
        OsSidecarItem(
          relativePath = sidecarRel,
          absolutePath = absPath,
          kind = kind,
          ownerArtifactRelPath = owner,
        )
      }

    val signedArtifacts = scannedArtifacts.filter { it.trustAction == OsTrustAction.REQUIRES_RESIGN }
    val preservedArtifacts = scannedArtifacts.filter { it.trustAction != OsTrustAction.REQUIRES_RESIGN }

    val groupedBySha = linkedMapOf<String, MutableList<OsScannedArtifact>>()
    for (art in signedArtifacts) {
      val key = art.primarySignerSha256 ?: continue
      groupedBySha.getOrPut(key) { mutableListOf() }.add(art)
      for (coSha in art.allSignerSha256s) {
        if (certBySha256.containsKey(coSha)) {
          groupedBySha.putIfAbsent(coSha, mutableListOf())
        }
      }
    }
    for (ref in refMatches) {
      if (!groupedBySha.containsKey(ref.matchedSignerSha256) && certBySha256.containsKey(ref.matchedSignerSha256)) {
        groupedBySha.putIfAbsent(ref.matchedSignerSha256, mutableListOf())
      }
    }

    val rawLabels =
      groupedBySha.entries.mapIndexed { index, (sha256, members) ->
        sha256 to inferGroupLabel(index, certBySha256.getValue(sha256), members, seinfoHintsBySha[sha256])
      }.toMap()
    val duplicateLabels = rawLabels.values.groupingBy { it }.eachCount().filter { it.value > 1 }.keys

    val rawGroups =
      groupedBySha.entries.map { (sha256, members) ->
        val certDetails = certBySha256.getValue(sha256)
        val x509 = certsX509BySha256.getValue(sha256)
        val keySpec = CryptoSupport.extractExactKeySpec(x509)
        val refsForGroup = refMatches.filter { it.matchedSignerSha256 == sha256 }
        val schemes =
          members
            .flatMap { it.schemes }
            .distinct()
            .sortedBy { it.ordinal }
            .ifEmpty { listOf(SignatureSchemeVersion.V1, SignatureSchemeVersion.V2, SignatureSchemeVersion.V3) }
        val baseLabel = rawLabels.getValue(sha256)
        val shortHex = sha256.replace(":", "").take(4).uppercase()
        val finalLabel = if (baseLabel in duplicateLabels) "$baseLabel · $shortHex" else baseLabel
        val validityDays =
          runCatching {
            val s = Instant.parse(certDetails.notBeforeIso)
            val e = Instant.parse(certDetails.notAfterIso)
            Duration.between(s, e).toDays().coerceIn(365L, 36500L)
          }.getOrDefault(365L * 25L)

        val (disposition, dispReason) = classifyGroupDisposition(certDetails, members, refsForGroup)
        val updatedMembers = members.map { it.copy(disposition = disposition) }.sortedBy { it.relativePath }
        val samplePkgs = updatedMembers.mapNotNull { it.packageName }.distinct().take(8)
        val sharedUids = updatedMembers.mapNotNull { it.sharedUserId }.distinct()

        val logLevel =
          when (disposition) {
            OsDisposition.CRITICAL_AOSP -> OsProLogLevel.OK
            OsDisposition.SKIP_GMS_3P,
            OsDisposition.SKIP_LOCKED_APEX -> OsProLogLevel.SKIP
            OsDisposition.PRESERVED_UNSIGNED -> OsProLogLevel.INFO
          }
        emitLog(
          onLog,
          logLevel,
          "Groupe '$finalLabel' (${updatedMembers.size} binaires, ${refsForGroup.size} réfs) -> ${disposition.name} : $dispReason",
        )

        OsSignatureGroup(
          groupId = "grp_${sha256.replace(":", "").take(12).lowercase()}",
          label = finalLabel,
          sha256 = sha256,
          certificate = certDetails,
          keySpec = keySpec,
          recommendedSchemes = schemes,
          artifacts = updatedMembers,
          permissionReferences = refsForGroup.sortedBy { it.relativePath },
          hasMultipleSignersInMembers = updatedMembers.any { it.allSignerSha256s.size > 1 },
          hasKeyRotationInMembers = updatedMembers.any { it.apkReport?.keyRotation?.hasRotation == true },
          validityDays = validityDays,
          disposition = disposition,
          dispositionReason = dispReason,
          samplePackages = samplePkgs,
          sharedUserIds = sharedUids,
        )
      }.sortedWith(
        compareBy<OsSignatureGroup> {
          when (it.disposition) {
            OsDisposition.CRITICAL_AOSP -> 0
            OsDisposition.SKIP_GMS_3P -> 1
            OsDisposition.SKIP_LOCKED_APEX -> 2
            OsDisposition.PRESERVED_UNSIGNED -> 3
          }
        }.thenByDescending { it.artifacts.size }
      )

    val aospCount = rawGroups.filter { it.disposition == OsDisposition.CRITICAL_AOSP }.sumOf { it.artifacts.size }
    val gmsCount = rawGroups.filter { it.disposition == OsDisposition.SKIP_GMS_3P }.sumOf { it.artifacts.size }
    val apexLockedCount = rawGroups.filter { it.disposition == OsDisposition.SKIP_LOCKED_APEX }.sumOf { it.artifacts.size }
    val oatSidecarCount = linkedSidecars.count { it.kind == OsSidecarKind.OAT_ARTIFACT }
    val fsvSidecarCount = linkedSidecars.count { it.kind == OsSidecarKind.FSVERITY_META }

    val warnings = mutableListOf<String>()
    if (apexLockedCount > 0) {
      warnings += "$apexLockedCount conteneur(s) APEX avec apex_pubkey verrouillée seront ignorés par défaut pour éviter un bootloop apexd."
    }
    if (totalSymlinksIgnored > 0) {
      warnings += "$totalSymlinksIgnored lien(s) symbolique(s) strictement ignorés et intacts."
    }

    val coherenceHints = buildList {
      add("Critiques AOSP ciblés : $aospCount binaire(s) • GMS/3P ignorés : $gmsCount • APEX verrouillés ignorés : $apexLockedCount.")
      if (oatSidecarCount > 0) {
        add("$oatSidecarCount fichier(s) ART/OAT (.odex/.vdex/.art) liés détectés : seront sauvegardés (.bak) et nettoyés lors de la resignature.")
      }
      if (fsvSidecarCount > 0) {
        add("$fsvSidecarCount métadonnée(s) .fsv_meta détectées : seront sauvegardées (.bak) et supprimées après resignature.")
      }
    }

    val trustChainSummary = buildList {
      add("OS SIGN PRO : ${rawGroups.size} groupe(s) de clés détectés sur ${signedArtifacts.size} binaire(s) signé(s).")
      add("Portée AOSP critique : $aospCount binaire(s) • Exclus GMS/3P : $gmsCount • Exclus APEX verrouillés : $apexLockedCount.")
      add("Sidecars détectés : $oatSidecarCount OAT/VDEX/ART • $fsvSidecarCount .fsv_meta • ${refMatches.size} référence(s) XML/PEM/fs-verity.")
      add("Liens symboliques ignorés : $totalSymlinksIgnored • Non signés préservés : ${preservedArtifacts.size}.")
    }

    val durationMs = (System.nanoTime() - startNs) / 1_000_000L
    emitLog(
      onLog,
      OsProLogLevel.OK,
      "Vérification OS SIGN PRO terminée en ${durationMs} ms : $aospCount critiques AOSP prêts, $gmsCount GMS/3P ignorés, $apexLockedCount APEX verrouillés ignorés.",
    )

    return OsSignInspectionReport(
      rootDirectory = effectiveRootLabel,
      scannedAtIso = CryptoSupport.nowIso(),
      durationMs = durationMs,
      totalFilesVisited = totalVisited,
      symlinksIgnoredCount = totalSymlinksIgnored,
      signedArtifactsCount = signedArtifacts.size,
      preservedUnsignedCount = preservedArtifacts.size,
      groups = rawGroups,
      preservedArtifacts = preservedArtifacts.sortedBy { it.relativePath },
      allPermissionReferences = refMatches.sortedBy { it.relativePath },
      trustChainSummary = trustChainSummary,
      warnings = warnings,
      sidecarItems = linkedSidecars.sortedBy { it.relativePath },
      coherenceHints = coherenceHints,
    )
  }

  fun executeResignPro(
    inspection: OsSignInspectionReport,
    selectedGroupIds: Set<String>,
    plan: OsResignPlan,
    askOutputDir: File,
    publicAskArchiveDir: File? = null,
    deferSidecarDeletionToCaller: Boolean = false,
    onAskCreated: (AskContainer, File) -> Unit = { _, _ -> },
    onArchiveAskNote: (String?) -> Unit = {},
    onLog: (OsProLogEntry) -> Unit = {},
    onProgress: (index: Int, total: Int, label: String) -> Unit = { _, _, _ -> },
  ): OsSignResignReport {
    val startNs = System.nanoTime()
    askOutputDir.mkdirs()

    val targetGroups =
      inspection.groups.filter { it.groupId in selectedGroupIds }
    val skippedGroups =
      inspection.groups.filter { it.groupId !in selectedGroupIds }

    emitLog(
      onLog,
      OsProLogLevel.INFO,
      "Lancement RESIGNER PRO (${plan.strategy.name}) : ${targetGroups.size} groupe(s) retenu(s), ${skippedGroups.size} groupe(s) exclus.",
    )
    skippedGroups.forEach { grp ->
      emitLog(
        onLog,
        OsProLogLevel.SKIP,
        "Exclu : '${grp.label}' (${grp.artifacts.size} binaire(s) — ${grp.dispositionReason})",
      )
    }

    val resolvedKeys = linkedMapOf<String, UnlockedKeyMaterial>()
    val generatedAskPaths = mutableListOf<String>()
    val generatedAskInspects = mutableListOf<AskInspectResult>()
    val warnings = mutableListOf<String>()

    // 1. Resolve or generate .ask keys strictly for selected groups
    for (group in targetGroups) {
      when (plan.strategy) {
        OsResignKeyStrategy.USE_EXISTING_KEYS -> {
          val material =
            plan.existingKeyPerGroup[group.groupId]
              ?: throw IllegalArgumentException("Clé .ask manquante pour le groupe '${group.label}'.")
          resolvedKeys[group.groupId] = material
          emitLog(onLog, OsProLogLevel.INFO, "Clé existante assignée pour '${group.label}' : ${material.alias}")
        }
        OsResignKeyStrategy.CREATE_WITH_IDENTITIES -> {
          val identity =
            plan.identityPerGroup[group.groupId]
              ?: plan.identityPerGroup.values.firstOrNull()
              ?: IdentityInput(alias = "ospro_${group.groupId}", commonName = "APPSIGN OS ${group.label}")
          val alias = identity.alias.ifBlank { "ospro_${group.groupId}" }
          val container =
            AskKeyManager.createAskFromExactSpec(
              alias = alias,
              spec = group.keySpec,
              subjectDn = identity.buildSubjectDn(),
              issuerDn = identity.buildSubjectDn(),
              validityDays = group.validityDays,
              passphrase = identity.passphrase,
              notes = "OS SIGN PRO matched spec '${group.label}' (orig=${group.sha256.take(20)})",
            )
          val askFile = OsSignResignEngine.writeAskToDir(container, alias, askOutputDir)
          onAskCreated(container, askFile)
          val mirroredPath = mirrorAskToArchiveDir(container, askFile.name, publicAskArchiveDir, onLog)
          onArchiveAskNote(mirroredPath)
          generatedAskPaths += (mirroredPath ?: askFile.absolutePath)
          generatedAskInspects += AskKeyManager.inspectAsk(container)
          resolvedKeys[group.groupId] = AskKeyManager.unlockAsk(container, identity.passphrase)
          emitLog(
            onLog,
            OsProLogLevel.OK,
            "Clé .ask générée (${group.keySpec.keyAlgorithm} ${group.keySpec.keySizeBits}b) : ${askFile.name}",
          )
        }
        OsResignKeyStrategy.CLONE_DETECTED_KEYS -> {
          val cleanBase =
            group.label.lowercase().replace(Regex("[^a-z0-9_-]+"), "_").trim('_').ifBlank { group.groupId }
          val alias = "clone_${cleanBase}"
          val container =
            AskKeyManager.createAskFromExactSpec(
              alias = alias,
              spec = group.keySpec,
              subjectDn = group.certificate.subjectDn,
              issuerDn = group.certificate.issuerDn,
              validityDays = group.validityDays,
              passphrase = plan.clonePassphrase,
              notes = "OS SIGN PRO CLONED '${group.label}' (orig=${group.sha256.take(20)})",
            )
          val askFile = OsSignResignEngine.writeAskToDir(container, alias, askOutputDir)
          onAskCreated(container, askFile)
          val mirroredPath = mirrorAskToArchiveDir(container, askFile.name, publicAskArchiveDir, onLog)
          onArchiveAskNote(mirroredPath)
          generatedAskPaths += (mirroredPath ?: askFile.absolutePath)
          generatedAskInspects += AskKeyManager.inspectAsk(container)
          resolvedKeys[group.groupId] = AskKeyManager.unlockAsk(container, plan.clonePassphrase)
          emitLog(
            onLog,
            OsProLogLevel.OK,
            "Clé .ask clonée (${group.keySpec.keyAlgorithm} ${group.keySpec.keySizeBits}b) : ${askFile.name}",
          )
        }
      }
    }

    val groupByOldSha = targetGroups.associateBy { it.sha256 }
    val selectedArtifacts = targetGroups.flatMap { grp -> grp.artifacts.map { grp to it } }
    val allTargetRefs =
      inspection.allPermissionReferences.filter { ref ->
        targetGroups.any { it.sha256 == ref.matchedSignerSha256 }
      }
    val uniqueRefPaths = allTargetRefs.groupBy { it.absolutePath }
    val totalSteps = selectedArtifacts.size + uniqueRefPaths.size
    var stepCounter = 0

    val backupEntries = mutableListOf<OsBackupEntry>()
    val outcomes = mutableListOf<OsArtifactResignOutcome>()
    val succeededGroupIds = mutableSetOf<String>()
    val expectedSignerByRelPath = mutableMapOf<String, String>()

    // 2. Resign selected AOSP artifacts in place
    for ((group, artifact) in selectedArtifacts) {
      stepCounter++
      onProgress(stepCounter, totalSteps, artifact.relativePath)

      val targetFile = File(artifact.absolutePath)
      if (Files.isSymbolicLink(targetFile.toPath())) {
        emitLog(onLog, OsProLogLevel.SKIP, "Symlink ignoré en écriture : ${artifact.relativePath}")
        warnings += "Symlink ignoré: ${artifact.relativePath}"
        continue
      }

      val keyMaterial = resolvedKeys.getValue(group.groupId)
      val newCertSha = CryptoSupport.certificateFingerprints(keyMaterial.certificate).sha256

      val outcome =
        runCatching {
          val tempParent =
            targetFile.parentFile?.takeIf { it.exists() && it.canWrite() } ?: askOutputDir
          val tempOut =
            File.createTempFile(
              "appsign_pro_resign_",
              ".${targetFile.extension.ifBlank { "tmp" }}",
              tempParent,
            )
          try {
            when (artifact.kind) {
              OsArtifactKind.JAR -> {
                JarSignerEngine.signJar(targetFile, tempOut, keyMaterial)
                val postJar = JarSignerEngine.verifyJar(tempOut)
                if (!postJar.verified) {
                  throw IllegalStateException("Échec post-vérification JAR pour ${artifact.relativePath}")
                }
                val backedUp =
                  if (plan.createBackups) {
                    OsSignResignEngine.ensureBackup(targetFile, "BINARY", backupEntries)
                  } else {
                    false
                  }
                OsSignResignEngine.replaceInPlaceSafely(tempOut, targetFile)
                succeededGroupIds += group.groupId
                expectedSignerByRelPath[artifact.relativePath] = newCertSha
                emitLog(onLog, OsProLogLevel.OK, "JAR resigné & vérifié : ${artifact.relativePath}")
                OsArtifactResignOutcome(
                  relativePath = artifact.relativePath,
                  absolutePath = artifact.absolutePath,
                  kind = artifact.kind.name,
                  groupLabel = group.label,
                  newKeyAlias = keyMaterial.alias,
                  newKeySha256 = newCertSha,
                  success = true,
                  backedUp = backedUp,
                  details = "Signed JAR v1 & verified",
                )
              }
              OsArtifactKind.APK,
              OsArtifactKind.APEX -> {
                // Only use selected/resolved co-signers; if a secondary co-signer wasn't selected, fall back cleanly to keyMaterial
                val signerList =
                  artifact.allSignerSha256s.mapNotNull { sha ->
                    groupByOldSha[sha]?.let { resolvedKeys[it.groupId] }
                  }.ifEmpty { listOf(keyMaterial) }

                val schemes = artifact.schemes
                val enableV1 = if (schemes.isEmpty()) true else SignatureSchemeVersion.V1 in schemes
                val enableV2 = if (schemes.isEmpty()) true else SignatureSchemeVersion.V2 in schemes
                val hasRotation = artifact.apkReport?.keyRotation?.hasRotation == true && signerList.size >= 2
                val allowV3 = signerList.size == 1 || hasRotation
                val enableV31 = (SignatureSchemeVersion.V3_1 in schemes) && allowV3
                val enableV3 = ((SignatureSchemeVersion.V3 in schemes) || enableV31) && allowV3
                val targetMinSdk = ResignProEngine.extractMinSdkVersion(targetFile)

                val opts =
                  SigningOptions(
                    enableV1 = enableV1,
                    enableV2 = enableV2,
                    enableV3 = enableV3,
                    enableV31 = enableV31,
                    enableV4 = false,
                    alignBeforeSign = true,
                    minSdkVersion = targetMinSdk,
                  )
                val res =
                  ApkSignerEngine.resignWithSigners(
                    inputApk = targetFile,
                    outputApk = tempOut,
                    signers = signerList,
                    options = opts,
                    useKeyRotationLineage = hasRotation,
                  )
                if (!res.success) {
                  throw IllegalStateException(res.errorMessage ?: "Signature APK/APEX échouée")
                }
                val backedUp =
                  if (plan.createBackups) {
                    OsSignResignEngine.ensureBackup(targetFile, "BINARY", backupEntries)
                  } else {
                    false
                  }
                OsSignResignEngine.replaceInPlaceSafely(tempOut, targetFile)
                val verifyMinSdk =
                  targetMinSdk
                    ?: when {
                      enableV1 -> null
                      enableV2 -> 24
                      else -> 28
                    }
                val postVerify = ApkVerifierEngine.verify(targetFile, minSdkOverride = verifyMinSdk)
                if (!postVerify.verified) {
                  throw IllegalStateException("Post-vérification invalide : ${postVerify.errors.joinToString()}")
                }
                succeededGroupIds += group.groupId
                expectedSignerByRelPath[artifact.relativePath] =
                  CryptoSupport.certificateFingerprints(signerList.first().certificate).sha256
                val schemeTag = res.appliedSchemes.joinToString("+") { it.name }
                emitLog(onLog, OsProLogLevel.OK, "${artifact.kind.name} resigné ($schemeTag) : ${artifact.relativePath}")
                OsArtifactResignOutcome(
                  relativePath = artifact.relativePath,
                  absolutePath = artifact.absolutePath,
                  kind = artifact.kind.name,
                  groupLabel = group.label,
                  newKeyAlias = signerList.joinToString(",") { it.alias },
                  newKeySha256 = newCertSha,
                  success = true,
                  backedUp = backedUp,
                  details = "Signed ($schemeTag) & post-verified",
                )
              }
            }
          } finally {
            if (tempOut.exists()) tempOut.delete()
          }
        }.getOrElse { err ->
          val msg = err.message ?: "Erreur inconnue"
          emitLog(onLog, OsProLogLevel.ERROR, "ÉCHEC ${artifact.relativePath} : $msg")
          OsArtifactResignOutcome(
            relativePath = artifact.relativePath,
            absolutePath = artifact.absolutePath,
            kind = artifact.kind.name,
            groupLabel = group.label,
            newKeyAlias = keyMaterial.alias,
            newKeySha256 = newCertSha,
            success = false,
            backedUp = false,
            details = msg,
          )
        }
      outcomes += outcome
    }

    // 3. Update permissions & fsverity certs ONLY for succeeded groups whose bytes actually change
    val newCertByOldSha =
      targetGroups
        .filter { grp -> grp.artifacts.isEmpty() || grp.groupId in succeededGroupIds }
        .associate { grp -> grp.sha256 to resolvedKeys.getValue(grp.groupId).certificate }

    val updatedRefRelPaths = mutableListOf<String>()
    val updatedFsVerityRelPaths = mutableListOf<String>()

    for ((absPath, refsForFile) in uniqueRefPaths) {
      stepCounter++
      val refFile = File(absPath)
      val relPath = refsForFile.first().relativePath
      onProgress(stepCounter, totalSteps, refFile.name)
      if (Files.isSymbolicLink(refFile.toPath()) || !refFile.exists()) continue

      runCatching {
        val newBytes = OsSignResignEngine.computeUpdatedReferenceBytes(refFile, refsForFile, newCertByOldSha)
        if (newBytes != null) {
          if (plan.createBackups) {
            OsSignResignEngine.ensureBackup(refFile, "REFERENCE", backupEntries)
          }
          OsSignResignEngine.writeBytesInPlaceSafely(refFile, newBytes, askOutputDir)
          updatedRefRelPaths += relPath
          if (isFsVerityCertPath(relPath)) {
            updatedFsVerityRelPaths += relPath
            emitLog(onLog, OsProLogLevel.OK, "Certificat fs-verity mis à jour : $relPath")
          } else {
            emitLog(onLog, OsProLogLevel.OK, "Référence permission mise à jour : $relPath")
          }
        }
      }.onFailure { err ->
        val msg = "Erreur MAJ référence $relPath : ${err.message}"
        warnings += msg
        emitLog(onLog, OsProLogLevel.ERROR, msg)
      }
    }

    // 4. Identify and clean up stale OAT/VDEX/ART and .fsv_meta sidecars linked to succeeded binaries
    val succeededRelSet = outcomes.filter { it.success }.map { it.relativePath }.toSet()
    val impactedSidecars = inspection.sidecarItems.filter { it.ownerArtifactRelPath in succeededRelSet }
    val removedSidecarRelPaths = mutableListOf<String>()

    for (sidecar in impactedSidecars) {
      val sFile = File(sidecar.absolutePath)
      if (deferSidecarDeletionToCaller) {
        removedSidecarRelPaths += sidecar.relativePath
        emitLog(
          onLog,
          OsProLogLevel.INFO,
          "Sidecar ${sidecar.kind.name} planifié pour suppression (Root) : ${sidecar.relativePath}",
        )
      } else {
        if (Files.isSymbolicLink(sFile.toPath())) {
          emitLog(onLog, OsProLogLevel.SKIP, "Sidecar symlink ignoré : ${sidecar.relativePath}")
          continue
        }
        if (sFile.exists()) {
          runCatching {
            if (plan.createBackups) {
              OsSignResignEngine.ensureBackup(sFile, "DELETED_BACKUP", backupEntries)
            }
            if (!sFile.delete()) {
              throw IllegalStateException("Suppression refusée pour ${sidecar.relativePath}")
            }
            removedSidecarRelPaths += sidecar.relativePath
            emitLog(
              onLog,
              OsProLogLevel.OK,
              "Sidecar obsolète supprimé (${if (plan.createBackups) "sauvegardé .bak" else "sans bak"}) : ${sidecar.relativePath}",
            )
          }.onFailure { err ->
            val msg = "Échec suppression sidecar ${sidecar.relativePath} : ${err.message}"
            warnings += msg
            emitLog(onLog, OsProLogLevel.WARN, msg)
          }
        }
      }
    }

    // 5. Post-resign coherence verification (binaries + references; local sidecar check when not deferred)
    val coherenceReport =
      verifyPostResignCoherence(
        rootDir = File(inspection.rootDirectory),
        outcomes = outcomes,
        expectedSignerByRelPath = expectedSignerByRelPath,
        updatedRefAbsPaths = updatedRefRelPaths.mapNotNull { rel ->
          uniqueRefPaths.values.flatten().firstOrNull { it.relativePath == rel }?.absolutePath
        }.distinct(),
        oldCertShasReplaced = newCertByOldSha.keys,
        localSidecarsToConfirmDeleted =
          if (deferSidecarDeletionToCaller) emptyList()
          else impactedSidecars.filter { it.relativePath in removedSidecarRelPaths },
        onLog = onLog,
      )

    val backupManifest =
      if (plan.createBackups && backupEntries.isNotEmpty()) {
        OsBackupManifest(
          sessionId = UUID.randomUUID().toString(),
          rootDirectory = inspection.rootDirectory,
          createdAtIso = CryptoSupport.nowIso(),
          entries = backupEntries.distinctBy { it.originalPath },
        )
      } else {
        null
      }

    val durationMs = (System.nanoTime() - startNs) / 1_000_000L
    val succeeded = outcomes.count { it.success }
    val failed = outcomes.count { !it.success }

    emitLog(
      onLog,
      if (failed == 0 && coherenceReport.passed) OsProLogLevel.OK else OsProLogLevel.WARN,
      "OS SIGN PRO terminé en ${durationMs} ms : $succeeded/${outcomes.size} resignés, ${updatedRefRelPaths.size} réfs MàJ, ${removedSidecarRelPaths.size} sidecars nettoyés.",
    )

    return OsSignResignReport(
      rootDirectory = inspection.rootDirectory,
      strategy = plan.strategy,
      durationMs = durationMs,
      totalResigned = outcomes.size,
      totalSucceeded = succeeded,
      totalFailed = failed,
      totalReferencesUpdated = updatedRefRelPaths.size,
      totalPreserved = inspection.preservedUnsignedCount + skippedGroups.sumOf { it.artifacts.size },
      symlinksIgnoredCount = inspection.symlinksIgnoredCount,
      generatedAskPaths = generatedAskPaths,
      generatedAskKeys = generatedAskInspects,
      outcomes = outcomes,
      backupManifest = backupManifest,
      warnings = warnings,
      updatedReferencePaths = updatedRefRelPaths,
      removedSidecarPaths = removedSidecarRelPaths,
      updatedFsVerityPaths = updatedFsVerityRelPaths,
      coherenceReport = coherenceReport,
    )
  }

  private fun verifyPostResignCoherence(
    rootDir: File,
    outcomes: List<OsArtifactResignOutcome>,
    expectedSignerByRelPath: Map<String, String>,
    updatedRefAbsPaths: List<String>,
    oldCertShasReplaced: Set<String>,
    localSidecarsToConfirmDeleted: List<OsSidecarItem>,
    onLog: (OsProLogEntry) -> Unit,
  ): OsCoherenceReport {
    val checks = mutableListOf<OsCoherenceCheck>()

    // Check 1: All resigned outcomes succeeded and match expected new signer
    val failedOutcomes = outcomes.filter { !it.success }
    val signerMismatches = mutableListOf<String>()
    for (out in outcomes.filter { it.success }) {
      val expectedSha = expectedSignerByRelPath[out.relativePath] ?: continue
      val file = File(out.absolutePath)
      if (!file.exists()) {
        signerMismatches += "${out.relativePath} (absent)"
        continue
      }
      val actualSha =
        if (out.kind == OsArtifactKind.JAR.name) {
          JarSignerEngine.verifyJar(file).signers.firstOrNull()?.fingerprints?.sha256
        } else {
          ApkVerifierEngine.verify(file).allUniqueSigners.firstOrNull()?.fingerprints?.sha256
        }
      if (actualSha != expectedSha) {
        signerMismatches += "${out.relativePath} (signer mismatch)"
      }
    }
    checks +=
      OsCoherenceCheck(
        name = "Signatures binaires resignés",
        passed = failedOutcomes.isEmpty() && signerMismatches.isEmpty() && outcomes.isNotEmpty(),
        details =
          when {
            outcomes.isEmpty() -> "Aucun binaire ciblé"
            failedOutcomes.isNotEmpty() -> "${failedOutcomes.size} échec(s) de signature : ${failedOutcomes.take(3).joinToString { it.relativePath }}"
            signerMismatches.isNotEmpty() -> "Empreinte inattendue : ${signerMismatches.take(3).joinToString()}"
            else -> "${outcomes.size}/${outcomes.size} binaires vérifiés avec la nouvelle identité"
          },
      )

    // Check 2: No stale old certificate fingerprints remain in updated permission/fsverity files
    val staleRefHits = mutableListOf<String>()
    for (absPath in updatedRefAbsPaths) {
      val f = File(absPath)
      if (!f.exists()) continue
      val ext = f.extension.lowercase()
      if (ext == "der" || ext == "crt" || ext == "cer") {
        val sha =
          runCatching {
            CryptoSupport.certificateFingerprints(CryptoSupport.parseX509Certificate(f.readBytes())).sha256
          }.getOrNull()
        if (sha != null && sha in oldCertShasReplaced) {
          staleRefHits += f.name
        }
      } else {
        val text = runCatching { f.readText(Charsets.UTF_8) }.getOrNull().orEmpty()
        for (oldSha in oldCertShasReplaced) {
          if (text.contains(oldSha, ignoreCase = true) || text.contains(oldSha.replace(":", ""), ignoreCase = true)) {
            staleRefHits += f.name
          }
        }
      }
    }
    checks +=
      OsCoherenceCheck(
        name = "Références permissions & fs-verity",
        passed = staleRefHits.isEmpty(),
        details =
          if (staleRefHits.isEmpty()) "${updatedRefAbsPaths.size} fichier(s) de confiance synchronisés sans empreinte obsolète"
          else "Empreinte obsolète persistante dans : ${staleRefHits.distinct().joinToString()}",
      )

    // Check 3: Sidecar cleanup verification (when checked locally; Root caller augments after su rm)
    val leftoverSidecars = localSidecarsToConfirmDeleted.filter { File(it.absolutePath).exists() }
    checks +=
      OsCoherenceCheck(
        name = "Nettoyage sidecars (.odex/.vdex/.art/.fsv_meta)",
        passed = leftoverSidecars.isEmpty(),
        details =
          if (leftoverSidecars.isEmpty()) "Aucun sidecar obsolète résiduel"
          else "${leftoverSidecars.size} sidecar(s) encore présents : ${leftoverSidecars.take(3).joinToString { it.relativePath }}",
      )

    val allPassed = checks.all { it.passed }
    val summary =
      if (allPassed) "Partition cohérente (${rootDir.name}) : chaîne AOSP et références validées."
      else "Attention : incohérence détectée dans l'audit post-signature."

    emitLog(
      onLog,
      if (allPassed) OsProLogLevel.OK else OsProLogLevel.WARN,
      "Audit cohérence : $summary",
    )
    return OsCoherenceReport(passed = allPassed, checks = checks, summary = summary)
  }

  private fun mirrorAskToArchiveDir(
    container: AskContainer,
    fileName: String,
    archiveDir: File?,
    onLog: (OsProLogEntry) -> Unit,
  ): String? {
    if (archiveDir == null) return null
    return runCatching {
      archiveDir.mkdirs()
      val target = File(archiveDir, fileName)
      AskKeyManager.writeAsk(container, target)
      emitLog(onLog, OsProLogLevel.OK, "Clé .ask archivée : ${target.absolutePath}")
      target.absolutePath
    }.getOrElse { err ->
      emitLog(onLog, OsProLogLevel.WARN, "Archive /sdcard/APPSIGN/KEY ignorée (${err.message})")
      null
    }
  }

  private fun inspectBinaryArtifactPro(file: File, relativePath: String): OsScannedArtifact {
    val ext = file.extension.lowercase()
    val inferredRole = inferArtifactRole(relativePath)

    if (ext == "jar") {
      val jarRes = JarSignerEngine.verifyJar(file)
      val primary = jarRes.signers.firstOrNull()?.fingerprints?.sha256
      val action =
        if (jarRes.present && jarRes.signers.isNotEmpty()) OsTrustAction.REQUIRES_RESIGN
        else OsTrustAction.PRESERVED_UNSIGNED
      return OsScannedArtifact(
        relativePath = relativePath,
        absolutePath = file.absolutePath,
        kind = OsArtifactKind.JAR,
        sizeBytes = file.length(),
        verified = jarRes.verified,
        status = jarRes.status,
        primarySignerSha256 = primary,
        allSignerSha256s = jarRes.signers.map { it.fingerprints.sha256 },
        schemes = if (jarRes.present) listOf(SignatureSchemeVersion.V1) else emptyList(),
        inferredRole = inferredRole,
        trustAction = action,
        disposition = if (action == OsTrustAction.REQUIRES_RESIGN) OsDisposition.CRITICAL_AOSP else OsDisposition.PRESERVED_UNSIGNED,
        reason =
          if (action == OsTrustAction.REQUIRES_RESIGN) "Archive JAR signée (bootclasspath/framework)"
          else "Archive JAR non signée préservée",
      )
    }

    if (ext == "capex") {
      return OsScannedArtifact(
        relativePath = relativePath,
        absolutePath = file.absolutePath,
        kind = OsArtifactKind.APEX,
        sizeBytes = file.length(),
        verified = false,
        status = VerificationStatus.UNSIGNED,
        inferredRole = inferredRole,
        trustAction = OsTrustAction.UNSUPPORTED_ARCHIVE,
        disposition = OsDisposition.SKIP_LOCKED_APEX,
        reason = "Conteneur CAPEX compressé préservé",
      )
    }

    val (isApex, hasApexPubKey) = detectApexStructure(file)
    val kind = if (isApex) OsArtifactKind.APEX else OsArtifactKind.APK
    val manifestMeta =
      if (kind == OsArtifactKind.APK) BinaryManifestInspector.inspectApkManifest(file)
      else BinaryManifestMetadata()

    val report = runCatching { ApkVerifierEngine.verify(file) }.getOrNull()
    if (report == null) {
      return OsScannedArtifact(
        relativePath = relativePath,
        absolutePath = file.absolutePath,
        kind = kind,
        sizeBytes = file.length(),
        verified = false,
        status = VerificationStatus.UNSIGNED,
        inferredRole = inferredRole,
        trustAction = OsTrustAction.UNSUPPORTED_ARCHIVE,
        disposition = OsDisposition.PRESERVED_UNSIGNED,
        packageName = manifestMeta.packageName,
        sharedUserId = manifestMeta.sharedUserId,
        coreApp = manifestMeta.coreApp,
        reason = "Conteneur illisible ou non-APK préservé",
      )
    }

    val primarySha = report.allUniqueSigners.firstOrNull()?.fingerprints?.sha256
    val presentSchemes = report.schemeResults.filter { it.present }.map { it.scheme }
    val hasSignatures = report.allUniqueSigners.isNotEmpty() && presentSchemes.isNotEmpty()
    val trustAction =
      if (hasSignatures) OsTrustAction.REQUIRES_RESIGN else OsTrustAction.PRESERVED_UNSIGNED

    return OsScannedArtifact(
      relativePath = relativePath,
      absolutePath = file.absolutePath,
      kind = kind,
      sizeBytes = file.length(),
      verified = report.verified,
      status = report.overallStatus,
      primarySignerSha256 = primarySha,
      allSignerSha256s = report.allUniqueSigners.map { it.fingerprints.sha256 },
      schemes = presentSchemes,
      inferredRole = inferredRole,
      trustAction = trustAction,
      reason =
        when {
          trustAction == OsTrustAction.PRESERVED_UNSIGNED -> "Conteneur non signé préservé"
          kind == OsArtifactKind.APEX -> "Conteneur APEX signé"
          else -> "APK signé (${presentSchemes.joinToString(",") { it.name }})"
        },
      apkReport = report,
      apexHasEmbeddedPubKey = hasApexPubKey,
      apexPayloadWarning =
        if (hasApexPubKey) "Contient apex_pubkey / apex_payload.img verrouillé" else null,
      packageName = manifestMeta.packageName,
      sharedUserId = manifestMeta.sharedUserId,
      coreApp = manifestMeta.coreApp,
      disposition =
        when {
          trustAction == OsTrustAction.PRESERVED_UNSIGNED -> OsDisposition.PRESERVED_UNSIGNED
          kind == OsArtifactKind.APEX && hasApexPubKey -> OsDisposition.SKIP_LOCKED_APEX
          else -> OsDisposition.CRITICAL_AOSP
        },
    )
  }

  private fun classifyGroupDisposition(
    cert: CertificateDetails,
    members: List<OsScannedArtifact>,
    refs: List<OsPermissionReference>,
  ): Pair<OsDisposition, String> {
    if (members.isNotEmpty() && members.all { it.kind == OsArtifactKind.APEX }) {
      val hasLocked = members.any { it.apexHasEmbeddedPubKey }
      return if (hasLocked) {
        OsDisposition.SKIP_LOCKED_APEX to "APEX avec apex_pubkey interne (protégé contre bootloop apexd)"
      } else {
        OsDisposition.CRITICAL_AOSP to "APEX sans apex_pubkey verrouillée"
      }
    }

    val dnLower = "${cert.subjectDn} ${cert.issuerDn}".lowercase()
    val hasCriticalRef =
      refs.any { ref ->
        val p = ref.relativePath.lowercase()
        p.contains("mac_permissions") || p.contains("fsverity") || p.contains("otacerts") || p.contains("etc/security")
      }
    val hasCriticalUidOrCore =
      members.any { m ->
        m.coreApp ||
          m.sharedUserId?.lowercase()?.let { uid ->
            uid in criticalSharedUserIds || uid.startsWith("android.uid.") || uid.startsWith("com.android.")
          } == true
      }
    val hasFrameworkOrOverlay =
      members.any { it.inferredRole == "framework" || it.inferredRole == "overlay" || it.kind == OsArtifactKind.JAR }

    val packages = members.mapNotNull { it.packageName?.lowercase() }
    val allGmsOrThirdPartyPkg =
      packages.isNotEmpty() &&
        packages.all { pkg ->
          pkg.startsWith("com.google.android.") ||
            pkg == "com.android.vending" ||
            pkg.startsWith("com.google.mainline.") ||
            pkg.startsWith("com.google.ar.") ||
            (!pkg.startsWith("com.android.") && !pkg.startsWith("android"))
        }
    val gmsCertDn =
      dnLower.contains("o=google inc") ||
        dnLower.contains("o=google llc") ||
        dnLower.contains("cn=gms") ||
        dnLower.contains("ou=google")
    val aospCertDn =
      dnLower.contains("cn=android") ||
        dnLower.contains("ou=android") ||
        dnLower.contains("o=aosp") ||
        dnLower.contains("o=android") ||
        dnLower.contains("testkey") ||
        dnLower.contains("platform") ||
        dnLower.contains("networkstack") ||
        dnLower.contains("media") ||
        dnLower.contains("lineage") ||
        dnLower.contains("axion")

    // Strong boot-critical AOSP signals always win
    if (hasCriticalUidOrCore || hasCriticalRef || hasFrameworkOrOverlay) {
      val why = buildList {
        if (hasCriticalUidOrCore) add("sharedUserId/coreApp système")
        if (hasFrameworkOrOverlay) add("framework/overlay")
        if (hasCriticalRef) add("référencé dans permissions/fs-verity")
      }.joinToString(", ")
      return OsDisposition.CRITICAL_AOSP to "Chaîne de confiance AOSP ($why)"
    }

    // Separate GMS / Google Play / 3P prebuilts that do not gate AOSP boot
    if (gmsCertDn || allGmsOrThirdPartyPkg) {
      return OsDisposition.SKIP_GMS_3P to "GMS / application tierce préinstallée (non critique au boot AOSP)"
    }

    if (aospCertDn || members.any { it.inferredRole == "priv-app" }) {
      return OsDisposition.CRITICAL_AOSP to "Groupe système AOSP / priv-app"
    }

    return OsDisposition.SKIP_GMS_3P to "Signature applicative non liée au socle AOSP"
  }

  internal fun resolveSidecarOwner(
    sidecarRelPath: String,
    binaryRelPaths: Set<String>,
  ): String? {
    val norm = sidecarRelPath.replace('\\', '/').trimStart('/')
    val lower = norm.lowercase()

    if (lower.endsWith(".fsv_meta")) {
      val directOwner = norm.removeSuffix(".fsv_meta")
      if (directOwner in binaryRelPaths) return directOwner
      val fileName = File(directOwner).name
      return binaryRelPaths.firstOrNull { File(it).name == fileName }
    }

    if (lower.endsWith(".odex") || lower.endsWith(".vdex") || lower.endsWith(".art")) {
      val stem = File(norm).nameWithoutExtension
      val oatIdx = norm.indexOf("/oat/", ignoreCase = true)
      if (oatIdx > 0) {
        val ownerBaseDir = norm.substring(0, oatIdx)
        val directMatch =
          binaryRelPaths.firstOrNull { bin ->
            bin.startsWith("$ownerBaseDir/") && File(bin).nameWithoutExtension.equals(stem, ignoreCase = true)
          }
        if (directMatch != null) return directMatch

        // Also handle framework/oat/arm64/boot-<name>.art or <name>.odex
        val strippedBootStem = stem.removePrefix("boot-")
        return binaryRelPaths.firstOrNull { bin ->
          bin.startsWith("$ownerBaseDir/") &&
            (File(bin).nameWithoutExtension.equals(strippedBootStem, ignoreCase = true) ||
              File(bin).nameWithoutExtension.equals(stem, ignoreCase = true))
        }
      }

      // Handle framework/<arch>/boot-framework.art or sibling sidecars
      val parentDir = norm.substringBeforeLast('/', "")
      val grandParentDir = parentDir.substringBeforeLast('/', "")
      val strippedStem = stem.removePrefix("boot-")
      return binaryRelPaths.firstOrNull { bin ->
        (bin.startsWith("$parentDir/") || (grandParentDir.isNotBlank() && bin.startsWith("$grandParentDir/"))) &&
          (File(bin).nameWithoutExtension.equals(stem, ignoreCase = true) ||
            File(bin).nameWithoutExtension.equals(strippedStem, ignoreCase = true))
      }
    }
    return null
  }

  private fun isFsVerityCertPath(relPath: String): Boolean {
    val p = relPath.lowercase()
    return p.contains("fsverity") || p.endsWith(".der") || p.endsWith(".cer") || p.endsWith(".crt") || p.endsWith(".pem")
  }

  private fun detectApexStructure(file: File): Pair<Boolean, Boolean> {
    var hasManifestApex = file.extension.equals("apex", ignoreCase = true)
    var hasPubKey = false
    runCatching {
      ZipFile(file).use { zip ->
        if (zip.getEntry("apex_manifest.pb") != null || zip.getEntry("apex_manifest.json") != null) {
          hasManifestApex = true
        }
        if (zip.getEntry("apex_pubkey") != null || zip.getEntry("apex_payload.img") != null) {
          hasPubKey = true
        }
      }
    }
    return hasManifestApex to hasPubKey
  }

  private fun scanReferenceFile(
    file: File,
    relativePath: String,
    knownCertsBySha256: MutableMap<String, CertificateDetails>,
    seinfoHintsBySha: MutableMap<String, String>,
    signerSha256ColonToCert: Map<String, String>,
    signerSha256CompactToSha256: Map<String, String>,
    signerSha1ColonToSha256: Map<String, String>,
    signerSha1CompactToSha256: Map<String, String>,
  ): List<OsPermissionReference> {
    val results = mutableListOf<OsPermissionReference>()
    val ext = file.extension.lowercase()

    if (ext == "der" || ext == "crt" || ext == "cer") {
      val parsed = runCatching { CryptoSupport.parseX509Certificate(file.readBytes()) }.getOrNull()
      if (parsed != null) {
        val details = CryptoSupport.extractCertificateDetails(parsed)
        val sha = details.fingerprints.sha256
        knownCertsBySha256.putIfAbsent(sha, details)
        results +=
          OsPermissionReference(
            relativePath = relativePath,
            absolutePath = file.absolutePath,
            format = OsReferenceFormat.STANDALONE_CERT_FILE,
            matchedSignerSha256 = sha,
            occurrences = 1,
            previewSnippet = "X.509 Subject: ${details.subjectDn}",
            writableUpdateSupported = true,
          )
        return results
      }
    }

    if (file.length() > MAX_TEXT_SCAN_BYTES) return results
    val text = runCatching { file.readText(Charsets.UTF_8) }.getOrNull() ?: return results

    val hexBySha = linkedMapOf<String, MutableList<String>>()
    for (match in hexCertRegex.findAll(text)) {
      val hex = match.groupValues[1]
      val cert = CryptoSupport.tryParseCertificateHex(hex) ?: continue
      val details = CryptoSupport.extractCertificateDetails(cert)
      val sha = details.fingerprints.sha256
      knownCertsBySha256.putIfAbsent(sha, details)
      val windowEnd = minOf(text.length, match.range.last + 500)
      val tailSnippet = text.substring(match.range.last + 1, windowEnd)
      val stopIdx = tailSnippet.indexOf("</signer>", ignoreCase = true).let { if (it > 0) it else tailSnippet.length }
      seinfoRegex.find(tailSnippet.substring(0, stopIdx))?.groupValues?.getOrNull(1)?.trim()?.takeIf { it.isNotEmpty() }?.let { se ->
        seinfoHintsBySha.putIfAbsent(sha, se)
      }
      hexBySha.getOrPut(sha) { mutableListOf() }.add(extractLinePreview(text, match.range.first))
    }
    hexBySha.forEach { (sha, previews) ->
      results +=
        OsPermissionReference(
          relativePath = relativePath,
          absolutePath = file.absolutePath,
          format = OsReferenceFormat.XML_HEX_CERT,
          matchedSignerSha256 = sha,
          occurrences = previews.size,
          previewSnippet = previews.first(),
          writableUpdateSupported = true,
        )
    }

    val pemBySha = linkedMapOf<String, MutableList<String>>()
    for (match in pemCertRegex.findAll(text)) {
      val cert = runCatching { CryptoSupport.parseX509Certificate(match.value.toByteArray(Charsets.UTF_8)) }.getOrNull() ?: continue
      val details = CryptoSupport.extractCertificateDetails(cert)
      val sha = details.fingerprints.sha256
      knownCertsBySha256.putIfAbsent(sha, details)
      pemBySha.getOrPut(sha) { mutableListOf() }.add(extractLinePreview(text, match.range.first))
    }
    pemBySha.forEach { (sha, previews) ->
      results +=
        OsPermissionReference(
          relativePath = relativePath,
          absolutePath = file.absolutePath,
          format = OsReferenceFormat.PEM_CERT_BLOCK,
          matchedSignerSha256 = sha,
          occurrences = previews.size,
          previewSnippet = previews.first(),
          writableUpdateSupported = true,
        )
    }

    val lower = text.lowercase()
    for ((colonSha, canonicalSha) in signerSha256ColonToCert) {
      val count = countOccurrences(lower, colonSha) + countOccurrences(lower, colonSha.replace(":", ""))
      if (count > 0) {
        results +=
          OsPermissionReference(
            relativePath = relativePath,
            absolutePath = file.absolutePath,
            format = OsReferenceFormat.SHA256_FINGERPRINT,
            matchedSignerSha256 = canonicalSha,
            occurrences = count,
            previewSnippet = "SHA-256 ref: $canonicalSha",
            writableUpdateSupported = true,
          )
      }
    }
    for ((compactSha, canonicalSha) in signerSha256CompactToSha256) {
      if (results.none { it.format == OsReferenceFormat.SHA256_FINGERPRINT && it.matchedSignerSha256 == canonicalSha }) {
        val count = countOccurrences(lower, compactSha)
        if (count > 0) {
          results +=
            OsPermissionReference(
              relativePath = relativePath,
              absolutePath = file.absolutePath,
              format = OsReferenceFormat.SHA256_FINGERPRINT,
              matchedSignerSha256 = canonicalSha,
              occurrences = count,
              previewSnippet = "SHA-256 hex ref: ${compactSha.take(24)}...",
              writableUpdateSupported = true,
            )
        }
      }
    }
    for ((colonSha1, canonicalSha256) in signerSha1ColonToSha256) {
      val count = countOccurrences(lower, colonSha1) + countOccurrences(lower, colonSha1.replace(":", ""))
      if (count > 0) {
        results +=
          OsPermissionReference(
            relativePath = relativePath,
            absolutePath = file.absolutePath,
            format = OsReferenceFormat.SHA1_FINGERPRINT,
            matchedSignerSha256 = canonicalSha256,
            occurrences = count,
            previewSnippet = "SHA-1 ref: ${colonSha1.uppercase()}",
            writableUpdateSupported = true,
          )
      }
    }
    for ((compactSha1, canonicalSha256) in signerSha1CompactToSha256) {
      if (results.none { it.format == OsReferenceFormat.SHA1_FINGERPRINT && it.matchedSignerSha256 == canonicalSha256 }) {
        val count = countOccurrences(lower, compactSha1)
        if (count > 0) {
          results +=
            OsPermissionReference(
              relativePath = relativePath,
              absolutePath = file.absolutePath,
              format = OsReferenceFormat.SHA1_FINGERPRINT,
              matchedSignerSha256 = canonicalSha256,
              occurrences = count,
              previewSnippet = "SHA-1 hex ref: ${compactSha1.take(20)}...",
              writableUpdateSupported = true,
            )
        }
      }
    }
    return results
  }

  private fun inferArtifactRole(relativePath: String): String {
    val parts = relativePath.lowercase().split('/').filter { it.isNotBlank() }
    return when {
      parts.contains("framework") -> "framework"
      parts.contains("priv-app") -> "priv-app"
      parts.contains("apex") -> "apex"
      parts.contains("overlay") -> "overlay"
      parts.contains("app") -> "app"
      else -> parts.firstOrNull() ?: "system"
    }
  }

  private fun inferGroupLabel(
    index: Int,
    cert: CertificateDetails,
    members: List<OsScannedArtifact>,
    seinfoHint: String? = null,
  ): String {
    val dn = cert.subjectDn
    val cnMatch = Regex("""CN=([^,]+)""").find(dn)?.groupValues?.get(1)?.trim()
    val ouMatch = Regex("""OU=([^,]+)""").find(dn)?.groupValues?.get(1)?.trim()
    val base =
      when {
        !seinfoHint.isNullOrBlank() -> seinfoHint
        !cnMatch.isNullOrBlank() && !cnMatch.equals("Android", ignoreCase = true) -> cnMatch
        !ouMatch.isNullOrBlank() -> ouMatch
        !cnMatch.isNullOrBlank() -> cnMatch
        else -> "Signer-${index + 1}"
      }
    val topRole = members.groupingBy { it.inferredRole }.eachCount().maxByOrNull { it.value }?.key
    return if (topRole != null && !base.contains(topRole, ignoreCase = true)) {
      "$base ($topRole)"
    } else {
      base
    }
  }

  private fun looksLikeTextFile(file: File): Boolean {
    return runCatching {
      file.inputStream().use { input ->
        val sample = ByteArray(512)
        val read = input.read(sample)
        if (read <= 0) return@runCatching false
        for (i in 0 until read) {
          val b = sample[i].toInt() and 0xFF
          if (b == 0) return@runCatching false
        }
        true
      }
    }.getOrDefault(false)
  }

  private fun extractLinePreview(text: String, offset: Int): String {
    val start = text.lastIndexOf('\n', offset).let { if (it < 0) 0 else it + 1 }
    val end = text.indexOf('\n', offset).let { if (it < 0) text.length else it }
    return text.substring(start, end).trim().take(120)
  }

  private fun countOccurrences(haystack: String, needle: String): Int {
    if (needle.isEmpty()) return 0
    var count = 0
    var idx = 0
    while (true) {
      val found = haystack.indexOf(needle, idx)
      if (found < 0) break
      count++
      idx = found + needle.length
    }
    return count
  }
}
