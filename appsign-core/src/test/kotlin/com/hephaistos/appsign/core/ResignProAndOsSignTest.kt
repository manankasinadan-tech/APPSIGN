package com.hephaistos.appsign.core

import com.hephaistos.appsign.core.apk.ApkSignerEngine
import com.hephaistos.appsign.core.apk.ApkVerifierEngine
import com.hephaistos.appsign.core.apk.JarSignerEngine
import com.hephaistos.appsign.core.apk.PureJvmZipAligner
import com.hephaistos.appsign.core.ask.AskKeyManager
import com.hephaistos.appsign.core.crypto.CryptoSupport
import com.hephaistos.appsign.core.model.AskMode
import com.hephaistos.appsign.core.model.CreateAskOptions
import com.hephaistos.appsign.core.model.ExactKeySpec
import com.hephaistos.appsign.core.model.IdentityInput
import com.hephaistos.appsign.core.model.KeyAlgorithm
import com.hephaistos.appsign.core.model.OsDisposition
import com.hephaistos.appsign.core.model.OsProLogEntry
import com.hephaistos.appsign.core.model.OsProSourceMode
import com.hephaistos.appsign.core.model.OsReferenceFormat
import com.hephaistos.appsign.core.model.OsResignKeyStrategy
import com.hephaistos.appsign.core.model.OsSidecarKind
import com.hephaistos.appsign.core.model.OsTrustAction
import com.hephaistos.appsign.core.model.SignatureSchemeVersion
import com.hephaistos.appsign.core.model.SigningOptions
import com.hephaistos.appsign.core.ossign.OsResignPlan
import com.hephaistos.appsign.core.ossign.OsSignAnalyzerEngine
import com.hephaistos.appsign.core.ossign.OsSignProEngine
import com.hephaistos.appsign.core.ossign.OsSignResignEngine
import com.hephaistos.appsign.core.ossign.PartitionRootSpec
import com.hephaistos.appsign.core.pro.ResignProEngine
import java.util.zip.CRC32
import java.util.zip.ZipFile
import java.io.File
import java.io.FileOutputStream
import java.nio.file.Files
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ResignProAndOsSignTest {

  private fun createMinimalApk(file: File, extraTag: String = "v1") {
    file.parentFile?.mkdirs()
    ZipOutputStream(FileOutputStream(file)).use { zos ->
      zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
      zos.write(byteArrayOf(0x03, 0x00, 0x08, 0x00))
      zos.closeEntry()
      zos.putNextEntry(ZipEntry("classes.dex"))
      zos.write("dex\n035\u0000$extraTag".toByteArray(Charsets.UTF_8))
      zos.closeEntry()
    }
  }

  private fun createMinimalApex(file: File) {
    file.parentFile?.mkdirs()
    ZipOutputStream(FileOutputStream(file)).use { zos ->
      zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
      zos.write(byteArrayOf(0x03, 0x00, 0x08, 0x00))
      zos.closeEntry()
      zos.putNextEntry(ZipEntry("apex_manifest.json"))
      zos.write("""{"name":"com.test.apex","version":1}""".toByteArray(Charsets.UTF_8))
      zos.closeEntry()
      zos.putNextEntry(ZipEntry("apex_payload.img"))
      zos.write(byteArrayOf(0x01, 0x02, 0x03, 0x04))
      zos.closeEntry()
    }
  }

  private fun createMinimalJar(file: File, className: String = "com/example/Test.class") {
    file.parentFile?.mkdirs()
    ZipOutputStream(FileOutputStream(file)).use { zos ->
      zos.putNextEntry(ZipEntry(className))
      zos.write(byteArrayOf(0xCA.toByte(), 0xFE.toByte(), 0xBA.toByte(), 0xBE.toByte()))
      zos.closeEntry()
    }
  }

  @Test
  fun `resignPro detects exact RSA-3072 and EC-256 multi-signer target and creates ASK-OPEN key with identity only`() {
    val tmpDir = Files.createTempDirectory("resignpro_test_").toFile()
    try {
      // Sign target APK with two signers: RSA 3072 (v1+v2+v3? note multi-signer uses v1+v2!)
      val c1 =
        AskKeyManager.createAsk(
          CreateAskOptions(
            alias = "orig-rsa3072",
            algorithm = KeyAlgorithm.RSA_3072,
            commonName = "Vendor Main",
            organization = "OEM Corp",
            validityYears = 15,
          )
        )
      val c2 =
        AskKeyManager.createAsk(
          CreateAskOptions(
            alias = "orig-ec256",
            algorithm = KeyAlgorithm.EC_P256,
            commonName = "Vendor Secondary",
            organization = "OEM Corp",
            validityYears = 10,
          )
        )
      val k1 = AskKeyManager.unlockAsk(c1, null)
      val k2 = AskKeyManager.unlockAsk(c2, null)

      val unsignedTarget = File(tmpDir, "target-unsigned.apk").also { createMinimalApk(it) }
      val targetApk = File(tmpDir, "target.apk")
      val signRes =
        ApkSignerEngine.resignWithSigners(
          unsignedTarget,
          targetApk,
          listOf(k1, k2),
          SigningOptions(enableV1 = true, enableV2 = true, enableV3 = false),
        )
      assertTrue(signRes.success)

      val profile = ResignProEngine.analyzeTarget(targetApk)
      assertTrue(profile.hasMultipleSigners)
      assertEquals(2, profile.signerProfiles.size)
      assertTrue(profile.enableV1)
      assertTrue(profile.enableV2)
      assertFalse(profile.enableV3)
      assertEquals(3072, profile.signerProfiles[0].keySpec.keySizeBits)
      assertEquals("RSA", profile.signerProfiles[0].keySpec.keyAlgorithm)
      assertEquals(256, profile.signerProfiles[1].keySpec.keySizeBits)
      assertEquals("EC", profile.signerProfiles[1].keySpec.keyAlgorithm)

      val askDir = File(tmpDir, "ask_out")
      val outApk = File(tmpDir, "resigned-pro.apk")
      val proResult =
        ResignProEngine.resignPro(
          inputApk = targetApk,
          outputApk = outApk,
          identities =
            listOf(
              IdentityInput(alias = "new-main", commonName = "New Identity A", organization = "Hephaistos"),
              IdentityInput(alias = "new-sec", commonName = "New Identity B", organization = "Hephaistos"),
            ),
          askOutputDir = askDir,
        )

      assertTrue(proResult.resignResult.success)
      assertEquals(2, proResult.generatedAskPaths.size)
      assertTrue(proResult.generatedAskPaths.all { File(it).exists() })
      assertTrue(proResult.generatedAskContainers.all { it.mode == AskMode.ASK_OPEN })

      val reProfile = ResignProEngine.analyzeTarget(outApk)
      assertTrue(reProfile.verificationReport.verified)
      assertEquals(2, reProfile.signerProfiles.size)
      assertEquals(3072, reProfile.signerProfiles[0].keySpec.keySizeBits)
      assertEquals(256, reProfile.signerProfiles[1].keySpec.keySizeBits)
      assertTrue(reProfile.signerProfiles[0].detectedSubjectDn.contains("New Identity A"))
      assertTrue(reProfile.signerProfiles[1].detectedSubjectDn.contains("New Identity B"))
    } finally {
      tmpDir.deleteRecursively()
    }
  }

  @Test
  fun `osSign analyzes dynamic groups ignores symlinks resigns XML refs and supports restore plus delete bak`() {
    val tmpDir = Files.createTempDirectory("ossign_test_").toFile()
    try {
      // Group 1 (platform): RSA 2048
      val platContainer =
        AskKeyManager.createAsk(
          CreateAskOptions(
            alias = "platform-orig",
            algorithm = KeyAlgorithm.RSA_2048,
            commonName = "Android",
            organizationalUnit = "Android",
            organization = "AOSP",
            country = "US",
          )
        )
      val platKey = AskKeyManager.unlockAsk(platContainer, null)

      // Group 2 (media): EC P-256
      val mediaContainer =
        AskKeyManager.createAsk(
          CreateAskOptions(
            alias = "media-orig",
            algorithm = KeyAlgorithm.EC_P256,
            commonName = "MediaSigner",
            organization = "AOSP",
          )
        )
      val mediaKey = AskKeyManager.unlockAsk(mediaContainer, null)

      // Create unpacked partition layout
      val privAppApk = File(tmpDir, "priv-app/SystemUI/SystemUI.apk")
      val unsignedPriv = File(tmpDir, "tmp_sysui.apk").also { createMinimalApk(it, "sysui") }
      assertTrue(
        ApkSignerEngine.resign(
            unsignedPriv,
            privAppApk,
            platKey,
            SigningOptions(enableV1 = true, enableV2 = true, enableV3 = true),
          )
          .success
      )
      unsignedPriv.delete()

      val appApk = File(tmpDir, "app/Gallery/Gallery.apk")
      val unsignedGal = File(tmpDir, "tmp_gal.apk").also { createMinimalApk(it, "gal") }
      assertTrue(
        ApkSignerEngine.resign(
            unsignedGal,
            appApk,
            mediaKey,
            SigningOptions(enableV1 = false, enableV2 = true, enableV3 = true),
          )
          .success
      )
      unsignedGal.delete()

      val apexFile = File(tmpDir, "apex/com.test.media.apex")
      val unsignedApex = File(tmpDir, "tmp_apex.apex").also { createMinimalApex(it) }
      assertTrue(
        ApkSignerEngine.resign(
            unsignedApex,
            apexFile,
            mediaKey,
            SigningOptions(enableV1 = false, enableV2 = true, enableV3 = true),
          )
          .success
      )
      unsignedApex.delete()

      val signedJar = File(tmpDir, "framework/signed-ext.jar")
      val unsignedJarSrc = File(tmpDir, "tmp_sjar.jar").also { createMinimalJar(it) }
      JarSignerEngine.signJar(unsignedJarSrc, signedJar, platKey)
      unsignedJarSrc.delete()

      val unsignedJar = File(tmpDir, "framework/framework.jar").also { createMinimalJar(it, "android/app/Activity.class") }
      val unsignedJarOrigBytes = unsignedJar.readBytes()

      // Dynamic permission XML with hex DER cert & PEM cert file
      val platHexUpper = CryptoSupport.encodeCertHexDer(platKey.certificate, uppercase = true)
      val macXml = File(tmpDir, "etc/permissions/mac_permissions.xml").apply { parentFile.mkdirs() }
      macXml.writeText(
        """
        <?xml version="1.0" encoding="utf-8"?>
        <policy>
          <signer signature="$platHexUpper">
            <seinfo value="platform"/>
          </signer>
        </policy>
        """.trimIndent(),
        Charsets.UTF_8,
      )
      val platPemFile = File(tmpDir, "etc/security/platform.x509.pem").apply { parentFile.mkdirs() }
      platPemFile.writeText(CryptoSupport.toPem("CERTIFICATE", platKey.certificate.encoded), Charsets.UTF_8)

      // Symlink pointing to SystemUI.apk + dangling symlink inside a subfolder
      val symFile = File(tmpDir, "priv-app/SystemUI/SystemUI_link.apk").toPath()
      Files.createSymbolicLink(symFile, privAppApk.toPath())
      val symDirTarget = Files.createTempDirectory("ossign_ext_target_").toFile()
      File(symDirTarget, "external.apk").also { createMinimalApk(it, "ext") }
      val symDirLink = File(tmpDir, "symlinked_dir").toPath()
      Files.createSymbolicLink(symDirLink, symDirTarget.toPath())

      try {
        // 1. VERIFY
        val inspection = OsSignAnalyzerEngine.analyzeDirectory(tmpDir)
        assertEquals(2, inspection.groups.size)
        assertEquals(4, inspection.signedArtifactsCount) // SystemUI.apk, Gallery.apk, com.test.media.apex, signed-ext.jar
        assertEquals(1, inspection.preservedUnsignedCount) // framework.jar
        assertEquals(2, inspection.symlinksIgnoredCount) // SystemUI_link.apk + symlinked_dir
        assertTrue(inspection.allPermissionReferences.any { it.format == OsReferenceFormat.XML_HEX_CERT })
        assertTrue(inspection.allPermissionReferences.any { it.format == OsReferenceFormat.PEM_CERT_BLOCK })
        assertTrue(inspection.preservedArtifacts.any { it.relativePath == "framework/framework.jar" && it.trustAction == OsTrustAction.PRESERVED_UNSIGNED })

        val sysUiOrigBytes = privAppApk.readBytes()
        val macXmlOrigText = macXml.readText(Charsets.UTF_8)

        // 2. RESIGNER with CREATE_WITH_IDENTITIES + .bak backups
        val askOutDir = File(tmpDir, "_ask_generated")
        val plan =
          OsResignPlan(
            strategy = OsResignKeyStrategy.CREATE_WITH_IDENTITIES,
            identityPerGroup =
              inspection.groups.associate { grp ->
                grp.groupId to IdentityInput(alias = "id_${grp.groupId}", commonName = "Custom ${grp.label}")
              },
            createBackups = true,
          )
        val resignReport = OsSignResignEngine.executeResign(inspection, plan, askOutDir)
        assertEquals(4, resignReport.totalSucceeded)
        assertEquals(0, resignReport.totalFailed)
        assertEquals(2, resignReport.totalReferencesUpdated) // mac_permissions.xml + platform.x509.pem
        assertNotNull(resignReport.backupManifest)
        assertEquals(2, resignReport.generatedAskPaths.size)

        // Verify symlinks were NEVER followed, modified, or turned into backups
        assertTrue(Files.isSymbolicLink(symFile))
        assertTrue(Files.isSymbolicLink(symDirLink))
        assertFalse(File("${symFile.toAbsolutePath()}${OsSignResignEngine.BACKUP_SUFFIX}").exists())

        // Verify unsigned framework.jar remained untouched
        assertTrue(unsignedJarOrigBytes.contentEquals(unsignedJar.readBytes()))

        // Verify SystemUI.apk & XML reference updated coherently
        val newVerifySysUi = ApkVerifierEngine.verify(privAppApk)
        assertTrue(newVerifySysUi.verified)
        val newPlatSha256 = newVerifySysUi.allUniqueSigners.first().fingerprints.sha256
        assertNotEquals(platKey.certificate.let { CryptoSupport.certificateFingerprints(it).sha256 }, newPlatSha256)

        val updatedXml = macXml.readText(Charsets.UTF_8)
        assertNotEquals(macXmlOrigText, updatedXml)
        assertTrue(updatedXml.contains("""<seinfo value="platform"/>"""))
        val newHexMatch = Regex("""signature="([0-9A-F]+)"""").find(updatedXml)!!.groupValues[1]
        val parsedNewXmlCert = CryptoSupport.tryParseCertificateHex(newHexMatch)!!
        assertEquals(newPlatSha256, CryptoSupport.certificateFingerprints(parsedNewXmlCert).sha256)

        // Re-running analyzeDirectory on resigned tree verifies signed JAR & updated groups
        val postInspection = OsSignAnalyzerEngine.analyzeDirectory(tmpDir)
        assertEquals(2, postInspection.groups.size)
        assertTrue(postInspection.groups.flatMap { it.artifacts }.all { it.verified })

        // 3. Test RESTORE from .bak
        val manifest = resignReport.backupManifest!!
        val (restoredCount, restoreErrors) = OsSignResignEngine.restoreFromBackups(manifest)
        assertTrue(restoreErrors.isEmpty())
        assertTrue(restoredCount >= 5)
        assertTrue(sysUiOrigBytes.contentEquals(privAppApk.readBytes()))
        assertEquals(macXmlOrigText, macXml.readText(Charsets.UTF_8))

        // 4. Re-run with CLONE_DETECTED_KEYS + test DELETE .bak
        val cloneReport =
          OsSignResignEngine.executeResign(
            inspection,
            OsResignPlan(strategy = OsResignKeyStrategy.CLONE_DETECTED_KEYS, createBackups = true),
            askOutDir,
          )
        assertEquals(4, cloneReport.totalSucceeded)
        val cloneManifest = cloneReport.backupManifest!!
        assertTrue(File(cloneManifest.entries.first().backupPath).exists())
        val (deletedCount, deleteErrors) = OsSignResignEngine.deleteBackups(cloneManifest)
        assertTrue(deleteErrors.isEmpty())
        assertEquals(cloneManifest.entries.size, deletedCount)
        assertFalse(File(cloneManifest.entries.first().backupPath).exists())
        assertTrue(Files.isSymbolicLink(symFile))
      } finally {
        symDirTarget.deleteRecursively()
      }
    } finally {
      tmpDir.deleteRecursively()
    }
  }

  /**
   * Builds a binary AndroidManifest.xml with android:minSdkVersion compiled cleanly so
   * com.android.apksig reads the real minSdkVersion (>= 28) instead of throwing MinSdkVersionException.
   */
  private fun buildBinaryManifestWithMinSdk(minSdk: Int): ByteArray {
    fun utf16PoolEntry(s: String): ByteArray {
      val chars = s.toCharArray()
      val buf = java.nio.ByteBuffer.allocate(2 + chars.size * 2 + 2).order(java.nio.ByteOrder.LITTLE_ENDIAN)
      buf.putShort(chars.size.toShort())
      for (c in chars) buf.putShort(c.code.toShort())
      buf.putShort(0)
      return buf.array()
    }

    val strings = listOf(
      "minSdkVersion",
      "http://schemas.android.com/apk/res/android",
      "manifest",
      "uses-sdk",
    )
    val encodedStrings = strings.map { utf16PoolEntry(it) }
    val offsets = IntArray(strings.size)
    var curOff = 0
    for (i in encodedStrings.indices) {
      offsets[i] = curOff
      curOff += encodedStrings[i].size
    }
    val rawStringsLen = curOff
    val paddedStringsLen = (rawStringsLen + 3) and 3.inv()
    val spHeaderSize = 28
    val stringsStart = spHeaderSize + strings.size * 4
    val spSize = stringsStart + paddedStringsLen
    val spBuf = java.nio.ByteBuffer.allocate(spSize).order(java.nio.ByteOrder.LITTLE_ENDIAN)
    spBuf.putShort(0x0001).putShort(spHeaderSize.toShort()).putInt(spSize)
    spBuf.putInt(strings.size).putInt(0).putInt(0).putInt(stringsStart).putInt(0)
    for (o in offsets) spBuf.putInt(o)
    for (b in encodedStrings) spBuf.put(b)
    while (spBuf.position() < spSize) spBuf.put(0)

    // Resource Map mapping string 0 ("minSdkVersion") -> android.R.attr.minSdkVersion (0x0101020c)
    val resMapBuf = java.nio.ByteBuffer.allocate(12).order(java.nio.ByteOrder.LITTLE_ENDIAN)
    resMapBuf.putShort(0x0180.toShort()).putShort(8).putInt(12).putInt(0x0101020c)

    fun startElem(nameIdx: Int, hasMinSdkAttr: Boolean): ByteArray {
      val attrCount = if (hasMinSdkAttr) 1 else 0
      val size = 36 + attrCount * 20
      val b = java.nio.ByteBuffer.allocate(size).order(java.nio.ByteOrder.LITTLE_ENDIAN)
      b.putShort(0x0102).putShort(16).putInt(size).putInt(1).putInt(-1)
      b.putInt(-1).putInt(nameIdx).putShort(20).putShort(20)
      b.putShort(attrCount.toShort()).putShort(0).putShort(0).putShort(0)
      if (hasMinSdkAttr) {
        b.putInt(1) // ns -> android
        b.putInt(0) // name -> minSdkVersion
        b.putInt(-1) // rawValue
        b.putShort(8).put(0).put(0x10) // TypedValue TYPE_INT_DEC
        b.putInt(minSdk)
      }
      return b.array()
    }

    fun endElem(nameIdx: Int): ByteArray {
      val b = java.nio.ByteBuffer.allocate(24).order(java.nio.ByteOrder.LITTLE_ENDIAN)
      b.putShort(0x0103).putShort(16).putInt(24).putInt(1).putInt(-1)
      b.putInt(-1).putInt(nameIdx)
      return b.array()
    }

    val chunks = listOf(
      spBuf.array(),
      resMapBuf.array(),
      startElem(2, false),
      startElem(3, true),
      endElem(3),
      endElem(2),
    )
    val totalSize = 8 + chunks.sumOf { it.size }
    val out = java.nio.ByteBuffer.allocate(totalSize).order(java.nio.ByteOrder.LITTLE_ENDIAN)
    out.putShort(0x0003).putShort(8).putInt(totalSize)
    for (c in chunks) out.put(c)
    return out.array()
  }

  private fun createHighMinSdkApk(file: File, minSdk: Int = 30, tag: String = "rom") {
    file.parentFile?.mkdirs()
    ZipOutputStream(FileOutputStream(file)).use { zos ->
      zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
      zos.write(buildBinaryManifestWithMinSdk(minSdk))
      zos.closeEntry()
      zos.putNextEntry(ZipEntry("classes.dex"))
      zos.write("dex\n035\u0000$tag".toByteArray(Charsets.UTF_8))
      zos.closeEntry()
    }
  }

  @Test
  fun `resignPro and osSign infallibly detect and reproduce V1 V2 V3 on minSdk 30 APKs and preserve mixed-scheme grouping`() {
    val tmpDir = Files.createTempDirectory("high_sdk_schemes_").toFile()
    try {
      val platKey = AskKeyManager.unlockAsk(
        AskKeyManager.createAsk(
          CreateAskOptions(alias = "plat30", algorithm = KeyAlgorithm.RSA_2048, commonName = "Platform30")
        ),
        null,
      )
      val mediaKey = AskKeyManager.unlockAsk(
        AskKeyManager.createAsk(
          CreateAskOptions(alias = "media30", algorithm = KeyAlgorithm.EC_P256, commonName = "Media30")
        ),
        null,
      )

      // 1. APK1 with minSdk=30 signed with V1 + V2 + V3
      val apk1Src = File(tmpDir, "src1.apk").also { createHighMinSdkApk(it, minSdk = 30, tag = "ui") }
      val apk1Signed = File(tmpDir, "rom/priv-app/SystemUI/SystemUI.apk")
      assertTrue(
        ApkSignerEngine.resign(
          apk1Src,
          apk1Signed,
          platKey,
          SigningOptions(enableV1 = true, enableV2 = true, enableV3 = true, minSdkVersion = 30),
        ).success
      )

      // 2. APK2 with minSdk=30 signed with V1 + V2 ONLY (same platKey group!)
      val apk2Src = File(tmpDir, "src2.apk").also { createHighMinSdkApk(it, minSdk = 30, tag = "settings") }
      val apk2Signed = File(tmpDir, "rom/priv-app/Settings/Settings.apk")
      assertTrue(
        ApkSignerEngine.resign(
          apk2Src,
          apk2Signed,
          platKey,
          SigningOptions(enableV1 = true, enableV2 = true, enableV3 = false, minSdkVersion = 30),
        ).success
      )

      // 3. APK3 with minSdk=30 signed with V2 + V3 ONLY (mediaKey group)
      val apk3Src = File(tmpDir, "src3.apk").also { createHighMinSdkApk(it, minSdk = 30, tag = "media") }
      val apk3Signed = File(tmpDir, "rom/app/MediaApp/MediaApp.apk")
      assertTrue(
        ApkSignerEngine.resign(
          apk3Src,
          apk3Signed,
          mediaKey,
          SigningOptions(enableV1 = false, enableV2 = true, enableV3 = true, minSdkVersion = 30),
        ).success
      )

      // Verify ApkVerifierEngine & ResignProEngine infallibly detect V1+V2+V3 even though minSdk=30!
      val proProfile = ResignProEngine.analyzeTarget(apk1Signed)
      assertEquals(30, proProfile.minSdkVersion)
      assertTrue("V1 must be detected on minSdk=30 APK", proProfile.enableV1)
      assertTrue("V2 must be detected on minSdk=30 APK", proProfile.enableV2)
      assertTrue("V3 must be detected on minSdk=30 APK", proProfile.enableV3)
      assertTrue(proProfile.verificationReport.schemeResults.first { it.scheme == SignatureSchemeVersion.V1 }.verified)
      assertTrue(proProfile.verificationReport.schemeResults.first { it.scheme == SignatureSchemeVersion.V2 }.verified)
      assertTrue(proProfile.verificationReport.schemeResults.first { it.scheme == SignatureSchemeVersion.V3 }.verified)

      // Run RESIGNPRO and confirm output reproduces V1 + V2 + V3
      val proOut = File(tmpDir, "pro-out.apk")
      val proRes = ResignProEngine.resignPro(
        inputApk = apk1Signed,
        outputApk = proOut,
        identities = listOf(IdentityInput(alias = "new_plat", commonName = "CustomPlat30")),
        askOutputDir = File(tmpDir, "ask_pro"),
      )
      assertTrue(proRes.resignResult.success)
      val proOutReport = ApkVerifierEngine.verify(proOut)
      assertTrue(proOutReport.schemeResults.first { it.scheme == SignatureSchemeVersion.V1 }.present)
      assertTrue(proOutReport.schemeResults.first { it.scheme == SignatureSchemeVersion.V2 }.present)
      assertTrue(proOutReport.schemeResults.first { it.scheme == SignatureSchemeVersion.V3 }.present)

      // Run OS Sign VERIFY + RESIGNER on rom/ and confirm grouping & per-APK schemes are faithfully preserved!
      val romDir = File(tmpDir, "rom")
      val inspection = OsSignAnalyzerEngine.analyzeDirectory(romDir)
      assertEquals(2, inspection.groups.size)
      val uiArt = inspection.groups.flatMap { it.artifacts }.first { it.relativePath.endsWith("SystemUI.apk") }
      val setArt = inspection.groups.flatMap { it.artifacts }.first { it.relativePath.endsWith("Settings.apk") }
      val medArt = inspection.groups.flatMap { it.artifacts }.first { it.relativePath.endsWith("MediaApp.apk") }
      assertEquals(setOf(SignatureSchemeVersion.V1, SignatureSchemeVersion.V2, SignatureSchemeVersion.V3), uiArt.schemes.toSet())
      assertEquals(setOf(SignatureSchemeVersion.V1, SignatureSchemeVersion.V2), setArt.schemes.toSet())
      assertEquals(setOf(SignatureSchemeVersion.V2, SignatureSchemeVersion.V3), medArt.schemes.toSet())

      val osResign = OsSignResignEngine.executeResign(
        inspection = inspection,
        plan = OsResignPlan(
          strategy = OsResignKeyStrategy.CREATE_WITH_IDENTITIES,
          identityPerGroup = inspection.groups.associate { g ->
            g.groupId to IdentityInput(alias = "id_${g.groupId}", commonName = "Resigned ${g.label}")
          },
          createBackups = false,
        ),
        askOutputDir = File(tmpDir, "ask_os"),
      )
      assertEquals(3, osResign.totalSucceeded)

      // Post-verify each resigned ROM APK kept its exact original scheme mask & original grouping!
      val uiPost = ApkVerifierEngine.verify(apk1Signed)
      val setPost = ApkVerifierEngine.verify(apk2Signed)
      val medPost = ApkVerifierEngine.verify(apk3Signed)
      assertEquals(
        setOf(SignatureSchemeVersion.V1, SignatureSchemeVersion.V2, SignatureSchemeVersion.V3),
        uiPost.schemeResults.filter { it.present }.map { it.scheme }.toSet(),
      )
      assertEquals(
        setOf(SignatureSchemeVersion.V1, SignatureSchemeVersion.V2),
        setPost.schemeResults.filter { it.present }.map { it.scheme }.toSet(),
      )
      assertEquals(
        setOf(SignatureSchemeVersion.V2, SignatureSchemeVersion.V3),
        medPost.schemeResults.filter { it.present }.map { it.scheme }.toSet(),
      )
      // SystemUI & Settings still share the same new platform key, distinct from MediaApp!
      assertEquals(uiPost.allUniqueSigners.first().fingerprints.sha256, setPost.allUniqueSigners.first().fingerprints.sha256)
      assertNotEquals(uiPost.allUniqueSigners.first().fingerprints.sha256, medPost.allUniqueSigners.first().fingerprints.sha256)
    } finally {
      tmpDir.deleteRecursively()
    }
  }

  private fun buildBinaryManifestWithMeta(
    minSdk: Int,
    packageName: String,
    sharedUserId: String? = null,
  ): ByteArray {
    fun utf16PoolEntry(s: String): ByteArray {
      val chars = s.toCharArray()
      val buf = java.nio.ByteBuffer.allocate(2 + chars.size * 2 + 2).order(java.nio.ByteOrder.LITTLE_ENDIAN)
      buf.putShort(chars.size.toShort())
      for (c in chars) buf.putShort(c.code.toShort())
      buf.putShort(0)
      return buf.array()
    }

    val stringList = mutableListOf(
      "minSdkVersion",                  // 0
      "http://schemas.android.com/apk/res/android", // 1
      "manifest",                       // 2
      "uses-sdk",                       // 3
      "package",                        // 4
      packageName,                      // 5
    )
    if (sharedUserId != null) {
      stringList += "sharedUserId"      // 6
      stringList += sharedUserId        // 7
    }
    val encodedStrings = stringList.map { utf16PoolEntry(it) }
    val offsets = IntArray(stringList.size)
    var curOff = 0
    for (i in encodedStrings.indices) {
      offsets[i] = curOff
      curOff += encodedStrings[i].size
    }
    val rawStringsLen = curOff
    val paddedStringsLen = (rawStringsLen + 3) and 3.inv()
    val spHeaderSize = 28
    val stringsStart = spHeaderSize + stringList.size * 4
    val spSize = stringsStart + paddedStringsLen
    val spBuf = java.nio.ByteBuffer.allocate(spSize).order(java.nio.ByteOrder.LITTLE_ENDIAN)
    spBuf.putShort(0x0001).putShort(spHeaderSize.toShort()).putInt(spSize)
    spBuf.putInt(stringList.size).putInt(0).putInt(0).putInt(stringsStart).putInt(0)
    for (o in offsets) spBuf.putInt(o)
    for (b in encodedStrings) spBuf.put(b)
    while (spBuf.position() < spSize) spBuf.put(0)

    val resMapBuf = java.nio.ByteBuffer.allocate(12).order(java.nio.ByteOrder.LITTLE_ENDIAN)
    resMapBuf.putShort(0x0180.toShort()).putShort(8).putInt(12).putInt(0x0101020c)

    val manifestAttrCount = if (sharedUserId != null) 2 else 1
    val manifestSize = 36 + manifestAttrCount * 20
    val manifestStart = java.nio.ByteBuffer.allocate(manifestSize).order(java.nio.ByteOrder.LITTLE_ENDIAN)
    manifestStart.putShort(0x0102).putShort(16).putInt(manifestSize).putInt(1).putInt(-1)
    manifestStart.putInt(-1).putInt(2).putShort(20).putShort(20)
    manifestStart.putShort(manifestAttrCount.toShort()).putShort(0).putShort(0).putShort(0)
    // package attribute (no ns, TYPE_STRING=0x03)
    manifestStart.putInt(-1).putInt(4).putInt(5).putShort(8).put(0).put(0x03).putInt(5)
    if (sharedUserId != null) {
      manifestStart.putInt(1).putInt(6).putInt(7).putShort(8).put(0).put(0x03).putInt(7)
    }

    val usesSdkSize = 36 + 20
    val usesSdkStart = java.nio.ByteBuffer.allocate(usesSdkSize).order(java.nio.ByteOrder.LITTLE_ENDIAN)
    usesSdkStart.putShort(0x0102).putShort(16).putInt(usesSdkSize).putInt(1).putInt(-1)
    usesSdkStart.putInt(-1).putInt(3).putShort(20).putShort(20)
    usesSdkStart.putShort(1).putShort(0).putShort(0).putShort(0)
    usesSdkStart.putInt(1).putInt(0).putInt(-1).putShort(8).put(0).put(0x10).putInt(minSdk)

    fun endElem(nameIdx: Int): ByteArray {
      val b = java.nio.ByteBuffer.allocate(24).order(java.nio.ByteOrder.LITTLE_ENDIAN)
      b.putShort(0x0103).putShort(16).putInt(24).putInt(1).putInt(-1)
      b.putInt(-1).putInt(nameIdx)
      return b.array()
    }

    val chunks = listOf(
      spBuf.array(),
      resMapBuf.array(),
      manifestStart.array(),
      usesSdkStart.array(),
      endElem(3),
      endElem(2),
    )
    val totalSize = 8 + chunks.sumOf { it.size }
    val out = java.nio.ByteBuffer.allocate(totalSize).order(java.nio.ByteOrder.LITTLE_ENDIAN)
    out.putShort(0x0003).putShort(8).putInt(totalSize)
    for (c in chunks) out.put(c)
    return out.array()
  }

  private fun createRichApk(file: File, minSdk: Int, pkg: String, sharedUid: String? = null) {
    file.parentFile?.mkdirs()
    ZipOutputStream(FileOutputStream(file)).use { zos ->
      zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
      zos.write(buildBinaryManifestWithMeta(minSdk, pkg, sharedUid))
      zos.closeEntry()
      zos.putNextEntry(ZipEntry("classes.dex"))
      zos.write("dex\n035\u0000$pkg".toByteArray(Charsets.UTF_8))
      zos.closeEntry()
    }
  }

  private fun createLockedApex(file: File) {
    file.parentFile?.mkdirs()
    ZipOutputStream(FileOutputStream(file)).use { zos ->
      zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
      zos.write(buildBinaryManifestWithMeta(33, "com.android.locked.apex"))
      zos.closeEntry()
      zos.putNextEntry(ZipEntry("apex_manifest.json"))
      zos.write("""{"name":"com.android.locked.apex","version":1}""".toByteArray(Charsets.UTF_8))
      zos.closeEntry()
      zos.putNextEntry(ZipEntry("apex_pubkey"))
      zos.write(byteArrayOf(0x01, 0x02, 0x03, 0x04))
      zos.closeEntry()
      zos.putNextEntry(ZipEntry("apex_payload.img"))
      zos.write(byteArrayOf(0x05, 0x06, 0x07, 0x08))
      zos.closeEntry()
    }
  }

  @Test
  fun `osSignPro smartly targets critical AOSP, skips GMS and locked APEX, cleans OAT and fsv_meta, updates fsverity, verifies coherence and archives ask`() {
    val tmpDir = Files.createTempDirectory("ossign_pro_test_").toFile()
    try {
      val platKey = AskKeyManager.unlockAsk(
        AskKeyManager.createAsk(CreateAskOptions(alias = "aosp-plat", algorithm = KeyAlgorithm.RSA_2048, commonName = "AOSP Plat")),
        null,
      )
      val gmsKey = AskKeyManager.unlockAsk(
        AskKeyManager.createAsk(CreateAskOptions(alias = "gms-orig", algorithm = KeyAlgorithm.RSA_2048, commonName = "Google GMS")),
        null,
      )
      val apexKey = AskKeyManager.unlockAsk(
        AskKeyManager.createAsk(CreateAskOptions(alias = "apex-orig", algorithm = KeyAlgorithm.RSA_4096, commonName = "ApexSigner")),
        null,
      )

      val partDir = File(tmpDir, "system")
      val sysUiApk = File(partDir, "priv-app/SystemUI/SystemUI.apk")
      val sysSrc = File(tmpDir, "src_sysui.apk").also { createRichApk(it, 33, "com.android.systemui", "android.uid.systemui") }
      assertTrue(ApkSignerEngine.resign(sysSrc, sysUiApk, platKey, SigningOptions(enableV1 = true, enableV2 = true, enableV3 = true, minSdkVersion = 33)).success)

      val gmsApk = File(partDir, "product/priv-app/GmsCore/GmsCore.apk")
      val gmsSrc = File(tmpDir, "src_gms.apk").also { createRichApk(it, 33, "com.google.android.gms", null) }
      assertTrue(ApkSignerEngine.resign(gmsSrc, gmsApk, gmsKey, SigningOptions(enableV1 = false, enableV2 = true, enableV3 = true, minSdkVersion = 33)).success)
      val gmsOrigBytes = gmsApk.readBytes()

      val lockedApex = File(partDir, "apex/com.android.locked.apex")
      val apexSrc = File(tmpDir, "src_apex.apex").also { createLockedApex(it) }
      assertTrue(ApkSignerEngine.resign(apexSrc, lockedApex, apexKey, SigningOptions(enableV1 = false, enableV2 = true, enableV3 = true, minSdkVersion = 33)).success)
      val apexOrigBytes = lockedApex.readBytes()

      // Sidecars: OAT + fsv_meta for SystemUI AND for GmsCore (GmsCore sidecars must stay untouched!)
      val sysOdex = File(partDir, "priv-app/SystemUI/oat/arm64/SystemUI.odex").apply { parentFile.mkdirs(); writeBytes(byteArrayOf(1, 2, 3)) }
      val sysVdex = File(partDir, "priv-app/SystemUI/oat/arm64/SystemUI.vdex").apply { parentFile.mkdirs(); writeBytes(byteArrayOf(4, 5, 6)) }
      val sysFsv = File(partDir, "priv-app/SystemUI/SystemUI.apk.fsv_meta").apply { writeBytes(byteArrayOf(7, 8, 9)) }
      val gmsVdex = File(partDir, "product/priv-app/GmsCore/oat/arm64/GmsCore.vdex").apply { parentFile.mkdirs(); writeBytes(byteArrayOf(10, 11, 12)) }

      // Permission XML + fs-verity DER cert
      val platHex = CryptoSupport.encodeCertHexDer(platKey.certificate, uppercase = true)
      val macXml = File(partDir, "etc/permissions/mac_permissions.xml").apply { parentFile.mkdirs() }
      macXml.writeText("""<policy><signer signature="$platHex"><seinfo value="platform"/></signer></policy>""")
      val fsverityDer = File(partDir, "etc/security/fsverity/platform.der").apply { parentFile.mkdirs() }
      fsverityDer.writeBytes(platKey.certificate.encoded)

      // Symlink must be ignored & left intact
      val sym = File(partDir, "priv-app/SystemUI/SystemUI_link.apk").toPath()
      Files.createSymbolicLink(sym, sysUiApk.toPath())

      val logs = mutableListOf<OsProLogEntry>()
      val inspection = OsSignProEngine.analyzeDirectoryPro(
        rootDir = partDir,
        onLog = { logs += it },
      )

      assertTrue(logs.isNotEmpty())
      assertEquals(1, inspection.symlinksIgnoredCount)
      assertEquals(3, inspection.groups.size)
      val critGrp = inspection.groups.first { it.disposition == OsDisposition.CRITICAL_AOSP }
      val gmsGrp = inspection.groups.first { it.disposition == OsDisposition.SKIP_GMS_3P }
      val apexGrp = inspection.groups.first { it.disposition == OsDisposition.SKIP_LOCKED_APEX }
      assertEquals(1, critGrp.artifacts.size)
      assertEquals(1, gmsGrp.artifacts.size)
      assertEquals(1, apexGrp.artifacts.size)
      assertEquals("android.uid.systemui", critGrp.artifacts.first().sharedUserId)
      assertTrue(inspection.sidecarItems.any { it.kind == OsSidecarKind.OAT_ARTIFACT && it.ownerArtifactRelPath == "priv-app/SystemUI/SystemUI.apk" })
      assertTrue(inspection.sidecarItems.any { it.kind == OsSidecarKind.FSVERITY_META && it.ownerArtifactRelPath == "priv-app/SystemUI/SystemUI.apk" })

      val askOut = File(tmpDir, "ask_internal")
      val askArchive = File(tmpDir, "sdcard_archive/APPSIGN/KEY")
      val resignReport = OsSignProEngine.executeResignPro(
        inspection = inspection,
        selectedGroupIds = setOf(critGrp.groupId),
        plan = OsResignPlan(
          strategy = OsResignKeyStrategy.CREATE_WITH_IDENTITIES,
          identityPerGroup = mapOf(critGrp.groupId to IdentityInput(alias = "pro_plat", commonName = "Custom Pro OS")),
          createBackups = true,
        ),
        askOutputDir = askOut,
        publicAskArchiveDir = askArchive,
        onLog = { logs += it },
      )

      assertEquals(1, resignReport.totalSucceeded)
      assertEquals(0, resignReport.totalFailed)
      assertEquals(2, resignReport.totalReferencesUpdated) // mac_permissions.xml + platform.der
      assertEquals(1, resignReport.updatedFsVerityPaths.size)
      assertEquals(3, resignReport.removedSidecarPaths.size) // odex + vdex + fsv_meta
      assertNotNull(resignReport.coherenceReport)
      assertTrue(resignReport.coherenceReport!!.passed)

      // GMS APK, GMS vdex, and locked APEX remain byte-identical!
      assertTrue(gmsOrigBytes.contentEquals(gmsApk.readBytes()))
      assertTrue(apexOrigBytes.contentEquals(lockedApex.readBytes()))
      assertTrue(gmsVdex.exists())
      assertTrue(Files.isSymbolicLink(sym))

      // Impacted SystemUI sidecars were deleted (backed up as .bak)
      assertFalse(sysOdex.exists())
      assertFalse(sysVdex.exists())
      assertFalse(sysFsv.exists())

      // Public /sdcard/APPSIGN/KEY archive contains full .ask container
      assertTrue(askArchive.listFiles()?.any { it.extension == "ask" } == true)

      // fs-verity DER was updated to new SystemUI certificate!
      val newSysSha = ApkVerifierEngine.verify(sysUiApk).allUniqueSigners.first().fingerprints.sha256
      val updatedDerCert = CryptoSupport.parseX509Certificate(fsverityDer.readBytes())
      assertEquals(newSysSha, CryptoSupport.certificateFingerprints(updatedDerCert).sha256)

      // Restore brings back EVERYTHING including deleted .odex/.vdex/.fsv_meta and original DER/XML/APK!
      val manifest = resignReport.backupManifest!!
      val (restoredCount, restoreErrs) = OsSignResignEngine.restoreFromBackups(manifest)
      assertTrue(restoreErrs.isEmpty())
      assertTrue(restoredCount >= 6)
      assertTrue(sysOdex.exists())
      assertTrue(sysVdex.exists())
      assertTrue(sysFsv.exists())
      assertEquals(CryptoSupport.certificateFingerprints(platKey.certificate).sha256, CryptoSupport.certificateFingerprints(CryptoSupport.parseX509Certificate(fsverityDer.readBytes())).sha256)
    } finally {
      tmpDir.deleteRecursively()
    }
  }

  @Test
  fun `lossless zip alignment preserves STORED 16KB so and uncompressed resources arsc across ApkSignerEngine`() {
    val tmpDir = Files.createTempDirectory("zip_lossless_test_").toFile()
    try {
      val key = AskKeyManager.unlockAsk(
        AskKeyManager.createAsk(CreateAskOptions(alias = "align-test", algorithm = KeyAlgorithm.RSA_2048, commonName = "Align")),
        null,
      )
      val inputApk = File(tmpDir, "unaligned_native.apk")
      val resBytes = byteArrayOf(0x02, 0x00, 0x0C, 0x00, 1, 2, 3, 4)
      val soBytes = ByteArray(1024) { (it % 127).toByte() }
      ZipOutputStream(FileOutputStream(inputApk)).use { zos ->
        zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
        zos.write(buildBinaryManifestWithMeta(34, "com.example.aligned"))
        zos.closeEntry()

        val resEntry = ZipEntry("resources.arsc").apply {
          method = ZipEntry.STORED
          size = resBytes.size.toLong()
          compressedSize = resBytes.size.toLong()
          crc = CRC32().apply { update(resBytes) }.value
        }
        zos.putNextEntry(resEntry)
        zos.write(resBytes)
        zos.closeEntry()

        val soEntry = ZipEntry("lib/arm64-v8a/libnative.so").apply {
          method = ZipEntry.STORED
          size = soBytes.size.toLong()
          compressedSize = soBytes.size.toLong()
          crc = CRC32().apply { update(soBytes) }.value
        }
        zos.putNextEntry(soEntry)
        zos.write(soBytes)
        zos.closeEntry()

        zos.putNextEntry(ZipEntry("classes.dex"))
        zos.write("dex\n035\u0000aligned".toByteArray(Charsets.UTF_8))
        zos.closeEntry()
      }

      val alignedOnly = File(tmpDir, "aligned_16k.apk")
      PureJvmZipAligner.align(inputApk, alignedOnly, minSoAlignment = 16384)
      val alignedProf = PureJvmZipAligner.inspectZipProfile(alignedOnly)
      assertTrue(alignedProf.validZip)
      assertTrue(alignedProf.allStoredAligned)
      assertTrue(alignedProf.resourcesArscStored && alignedProf.resourcesArscAligned)
      assertTrue(alignedProf.soAllAligned4k)
      assertTrue(alignedProf.soAllAligned16k)

      val signedOut = File(tmpDir, "signed_16k.apk")
      val res = ApkSignerEngine.resignWithSigners(
        inputApk = alignedOnly,
        outputApk = signedOut,
        signers = listOf(key),
        options = SigningOptions(enableV1 = true, enableV2 = true, enableV3 = true, minSdkVersion = 34),
      )
      assertTrue("Signing failed: ${res.errorMessage}", res.success)

      val (parityOk, parityErr) = PureJvmZipAligner.verifyZipParity(alignedOnly, signedOut)
      assertTrue("ZIP parity failed: $parityErr", parityOk)

      val signedProf = PureJvmZipAligner.inspectZipProfile(signedOut)
      assertTrue(signedProf.resourcesArscStored && signedProf.resourcesArscAligned)
      assertTrue(signedProf.soAllAligned4k)
      assertTrue(signedProf.soAllAligned16k)
    } finally {
      tmpDir.deleteRecursively()
    }
  }

  @Test
  fun `osSignPro unified GSI and multi-partition dynamic trust graph detects custom systemui and launcher without hardcoded heuristics`() {
    val tmpDir = Files.createTempDirectory("ossign_pro_gsi_graph_").toFile()
    try {
      val platKey = AskKeyManager.unlockAsk(
        AskKeyManager.createAsk(CreateAskOptions(alias = "rom-plat", algorithm = KeyAlgorithm.RSA_2048, commonName = "Axion Platform")),
        null,
      )
      val customUiKey = AskKeyManager.unlockAsk(
        AskKeyManager.createAsk(CreateAskOptions(alias = "rom-sysui", algorithm = KeyAlgorithm.RSA_2048, commonName = "Axion UI")),
        null,
      )
      val leafAppKey = AskKeyManager.unlockAsk(
        AskKeyManager.createAsk(CreateAskOptions(alias = "third-party", algorithm = KeyAlgorithm.RSA_2048, commonName = "Third Party Leaf")),
        null,
      )

      val gsiRoot = File(tmpDir, "AxionOS-GSI")
      val sysDir = File(gsiRoot, "system").apply { mkdirs() }
      val sysExtDir = File(gsiRoot, "system_ext").apply { mkdirs() }
      val productDir = File(gsiRoot, "product").apply { mkdirs() }

      // 1. framework-res.apk inside system -> core anchor "android" + android.uid.system
      val fwRes = File(sysDir, "framework/framework-res.apk")
      val fwSrc = File(tmpDir, "src_fw.apk").also { createRichApk(it, 34, "android", "android.uid.system") }
      assertTrue(ApkSignerEngine.resign(fwSrc, fwRes, platKey, SigningOptions(enableV1 = true, enableV2 = true, enableV3 = true, minSdkVersion = 34)).success)

      // 2. Custom ROM SystemUI in system_ext (non-AOSP package name!) sharing customUiKey + referenced in system_ext mac_permissions.xml
      val sysUi = File(sysExtDir, "priv-app/AxionSystemUI/AxionSystemUI.apk")
      val uiSrc = File(tmpDir, "src_axion_ui.apk").also { createRichApk(it, 34, "org.axion.customui", "android.uid.systemui") }
      assertTrue(ApkSignerEngine.resign(uiSrc, sysUi, customUiKey, SigningOptions(enableV1 = false, enableV2 = true, enableV3 = true, minSdkVersion = 34)).success)

      // 3. Custom Launcher in product sharing the EXACT SAME customUiKey as AxionSystemUI
      val launcher = File(productDir, "priv-app/AxionLauncher/AxionLauncher.apk")
      val launcherSrc = File(tmpDir, "src_launcher.apk").also { createRichApk(it, 34, "org.axion.launcher", null) }
      assertTrue(ApkSignerEngine.resign(launcherSrc, launcher, customUiKey, SigningOptions(enableV1 = false, enableV2 = true, enableV3 = true, minSdkVersion = 34)).success)

      // 4. Isolated leaf app in product with its own key & no XML/framework edge -> dynamically skipped
      val leafApp = File(productDir, "app/PrebuiltBrowser/PrebuiltBrowser.apk")
      val leafSrc = File(tmpDir, "src_leaf.apk").also { createRichApk(it, 34, "org.external.browser", null) }
      assertTrue(ApkSignerEngine.resign(leafSrc, leafApp, leafAppKey, SigningOptions(enableV1 = false, enableV2 = true, enableV3 = true, minSdkVersion = 34)).success)
      val leafOrigBytes = leafApp.readBytes()

      // 5. otacerts.zip inside system/etc/security containing platform cert + mac_permissions in system_ext
      val otaZip = File(sysDir, "etc/security/otacerts.zip").apply { parentFile.mkdirs() }
      ZipOutputStream(FileOutputStream(otaZip)).use { zos ->
        zos.putNextEntry(ZipEntry("releasekey.x509.pem"))
        zos.write(CryptoSupport.toPem("CERTIFICATE", platKey.certificate.encoded).toByteArray(Charsets.UTF_8))
        zos.closeEntry()
      }
      val uiHex = CryptoSupport.encodeCertHexDer(customUiKey.certificate, uppercase = true)
      val sysExtMac = File(sysExtDir, "etc/selinux/system_ext_mac_permissions.xml").apply { parentFile.mkdirs() }
      sysExtMac.writeText("""<policy><signer signature="$uiHex"><seinfo value="systemui"/></signer></policy>""")

      // Auto-discovery from selecting ONLY ".../system" finds system + system_ext + product!
      val inspection = OsSignProEngine.analyzeDirectoryPro(rootDir = sysDir)
      assertEquals(3, inspection.partitionRoots.size)
      assertEquals(3, inspection.groups.size)

      val platGroup = inspection.groups.first { it.artifacts.any { a -> a.packageName == "android" } }
      val uiGroup = inspection.groups.first { it.artifacts.any { a -> a.packageName == "org.axion.customui" } }
      val leafGroup = inspection.groups.first { it.artifacts.any { a -> a.packageName == "org.external.browser" } }

      assertEquals(OsDisposition.CRITICAL_AOSP, platGroup.disposition)
      assertEquals(OsDisposition.CRITICAL_AOSP, uiGroup.disposition)
      // Same key across AxionSystemUI (system_ext) & AxionLauncher (product) kept together in uiGroup!
      assertEquals(2, uiGroup.artifacts.size)
      assertTrue(uiGroup.partitions.containsAll(listOf("system_ext", "product")))
      assertEquals(OsDisposition.SKIP_GMS_3P, leafGroup.disposition)

      // Execute PRO resign via Multi-Partition mode explicitly as well
      val multiInspection = OsSignProEngine.analyzeRootsPro(
        partitionSpecs = listOf(
          PartitionRootSpec("system", sysDir, sysDir.absolutePath),
          PartitionRootSpec("system_ext", sysExtDir, sysExtDir.absolutePath),
          PartitionRootSpec("product", productDir, productDir.absolutePath),
        ),
        sourceMode = OsProSourceMode.MULTI_PARTITION,
        displayRootLabel = "system + system_ext + product",
      )
      val selectedCriticalIds =
        multiInspection.groups.filter { it.disposition == OsDisposition.CRITICAL_AOSP }.map { it.groupId }.toSet()

      val resignReport = OsSignProEngine.executeResignPro(
        inspection = multiInspection,
        selectedGroupIds = selectedCriticalIds,
        plan = OsResignPlan(strategy = OsResignKeyStrategy.CLONE_DETECTED_KEYS, createBackups = true),
        askOutputDir = File(tmpDir, "ask_out"),
      )

      assertEquals(3, resignReport.totalSucceeded)
      assertEquals(0, resignReport.totalFailed)
      assertTrue(resignReport.coherenceReport?.passed == true)

      // AxionSystemUI and AxionLauncher MUST share the exact same replacement SHA-256!
      val newUiSha = ApkVerifierEngine.verify(sysUi, minSdkOverride = 34).allUniqueSigners.first().fingerprints.sha256
      val newLauncherSha = ApkVerifierEngine.verify(launcher, minSdkOverride = 34).allUniqueSigners.first().fingerprints.sha256
      assertEquals(newUiSha, newLauncherSha)

      // otacerts.zip MUST be updated to the new platform certificate!
      val newPlatSha = ApkVerifierEngine.verify(fwRes, minSdkOverride = 34).allUniqueSigners.first().fingerprints.sha256
      val otaCertSha = ZipFile(otaZip).use { zip ->
        val e = zip.entries().nextElement()
        val cert = CryptoSupport.parseX509Certificate(zip.getInputStream(e).readBytes())
        CryptoSupport.certificateFingerprints(cert).sha256
      }
      assertEquals(newPlatSha, otaCertSha)

      // Isolated leaf app remained byte-for-byte untouched!
      assertTrue(leafOrigBytes.contentEquals(leafApp.readBytes()))
    } finally {
      tmpDir.deleteRecursively()
    }
  }

  @Test
  fun `osSignPro handles minimal 4-byte manifest APK through identity resign, restore, clone resign, and delete bak`() {
    val tmpDir = Files.createTempDirectory("ossign_pro_minimal_").toFile()
    try {
      val platKey =
        AskKeyManager.unlockAsk(
          AskKeyManager.createAsk(
            CreateAskOptions(alias = "pro-min-plat", algorithm = KeyAlgorithm.RSA_2048, commonName = "MinPlatform"),
          ),
          null,
        )
      val unsigned = File(tmpDir, "tmp.apk").also { createMinimalApk(it) }
      val sysApk = File(tmpDir, "rom/priv-app/SysUI/SysUI.apk")
      assertTrue(
        ApkSignerEngine.resign(
            unsigned,
            sysApk,
            platKey,
            SigningOptions(enableV1 = true, enableV2 = true, enableV3 = true),
          )
          .success
      )
      unsigned.delete()
      val origBytes = sysApk.readBytes()

      val odexFile = File(tmpDir, "rom/priv-app/SysUI/oat/arm64/SysUI.odex").apply {
        parentFile?.mkdirs()
        writeBytes(byteArrayOf(1, 2, 3))
      }
      val fsvFile = File(tmpDir, "rom/priv-app/SysUI/SysUI.apk.fsv_meta").apply { writeBytes(byteArrayOf(4, 5, 6)) }

      val hexUpper = CryptoSupport.encodeCertHexDer(platKey.certificate, uppercase = true)
      val macXml = File(tmpDir, "rom/etc/permissions/mac_permissions.xml").apply { parentFile?.mkdirs() }
      macXml.writeText("""<policy><signer signature="$hexUpper"><seinfo value="plat"/></signer></policy>""")

      val sym = File(tmpDir, "rom/priv-app/SysUI/link.apk").toPath()
      Files.createSymbolicLink(sym, sysApk.toPath())

      val romDir = File(tmpDir, "rom")
      val inspection = OsSignProEngine.analyzeDirectoryPro(rootDir = romDir)
      assertEquals(1, inspection.groups.size)
      assertEquals(OsDisposition.CRITICAL_AOSP, inspection.groups.first().disposition)
      val criticalIds = inspection.groups.map { it.groupId }.toSet()

      val askOutDir = File(tmpDir, "ask_out")
      val firstResign =
        OsSignProEngine.executeResignPro(
          inspection = inspection,
          selectedGroupIds = criticalIds,
          plan =
            OsResignPlan(
              strategy = OsResignKeyStrategy.CREATE_WITH_IDENTITIES,
              identityPerGroup =
                inspection.groups.associate { g ->
                  g.groupId to IdentityInput(alias = "os_${g.groupId}", commonName = "Custom ${g.label}")
                },
              createBackups = true,
            ),
          askOutputDir = askOutDir,
        )
      assertEquals(1, firstResign.totalSucceeded)
      assertEquals(0, firstResign.totalFailed)
      assertTrue(firstResign.coherenceReport?.passed == true)
      assertFalse(odexFile.exists())
      assertFalse(fsvFile.exists())
      assertTrue(Files.isSymbolicLink(sym))

      val manifest1 = firstResign.backupManifest!!
      val (restored, restoreErrs) = OsSignResignEngine.restoreFromBackups(manifest1)
      assertTrue(restoreErrs.isEmpty())
      assertTrue(restored >= 4)
      assertTrue(origBytes.contentEquals(sysApk.readBytes()))
      assertTrue(odexFile.exists())
      assertTrue(fsvFile.exists())

      val secondClone =
        OsSignProEngine.executeResignPro(
          inspection = inspection,
          selectedGroupIds = criticalIds,
          plan = OsResignPlan(strategy = OsResignKeyStrategy.CLONE_DETECTED_KEYS, createBackups = true),
          askOutputDir = askOutDir,
        )
      assertEquals(1, secondClone.totalSucceeded)
      assertEquals(0, secondClone.totalFailed)
      assertTrue(secondClone.coherenceReport?.passed == true)
      assertFalse(odexFile.exists())
      assertFalse(fsvFile.exists())

      val manifest2 = secondClone.backupManifest!!
      val (deleted, deleteErrs) = OsSignResignEngine.deleteBackups(manifest2)
      assertTrue(deleteErrs.isEmpty())
      assertEquals(manifest2.entries.size, deleted)
      assertFalse(File("${sysApk.absolutePath}${OsSignResignEngine.BACKUP_SUFFIX}").exists())
      assertTrue(Files.isSymbolicLink(sym))
    } finally {
      tmpDir.deleteRecursively()
    }
  }
}
