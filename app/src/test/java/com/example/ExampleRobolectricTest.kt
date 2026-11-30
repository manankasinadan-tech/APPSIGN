package com.example

import android.content.Context
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextReplacement
import androidx.test.core.app.ApplicationProvider
import com.hephaistos.appsign.android.data.local.AppsignDatabase
import com.hephaistos.appsign.android.data.local.OperationHistoryEntity
import com.hephaistos.appsign.android.data.repository.HistoryRepository
import com.hephaistos.appsign.core.apk.ApkSignerEngine
import com.hephaistos.appsign.core.ask.AskKeyManager
import com.hephaistos.appsign.core.crypto.CryptoSupport
import com.hephaistos.appsign.core.model.CreateAskOptions
import com.hephaistos.appsign.core.model.KeyAlgorithm
import com.hephaistos.appsign.core.model.SigningOptions
import com.hephaistos.appsign.core.ossign.OsSignResignEngine
import java.io.File
import java.io.FileOutputStream
import java.nio.file.Files
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [36], qualifiers = "w411dp-h915dp")
class ExampleRobolectricTest {

  @get:Rule val composeTestRule = createAndroidComposeRule<MainActivity>()

  private fun createMinimalUnsignedApk(file: File) {
    file.parentFile?.mkdirs()
    ZipOutputStream(FileOutputStream(file)).use { zos ->
      zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
      zos.write(byteArrayOf(0x03, 0x00, 0x08, 0x00))
      zos.closeEntry()
      zos.putNextEntry(ZipEntry("classes.dex"))
      zos.write("dex\n035\u0000robolectric".toByteArray(Charsets.UTF_8))
      zos.closeEntry()
    }
  }

  @Test
  fun `app_name matches APPSIGN`() {
    val context = ApplicationProvider.getApplicationContext<Context>()
    assertEquals("APPSIGN", context.getString(R.string.app_name))
  }

  @Test
  fun `home verify resign pro key manager and settings user journeys work`() {
    composeTestRule.waitForIdle()

    // Home renders APPSIGN and all 3 hero cards (Verify, Resign, OS Sign)
    composeTestRule.onNodeWithTag("home_verify_card").assertIsDisplayed()
    composeTestRule.onNodeWithTag("home_resign_card").assertIsDisplayed()
    composeTestRule.onNodeWithTag("home_os_sign_card").performScrollTo().assertIsDisplayed()

    // Navigate to Settings and switch language to English
    composeTestRule.onNodeWithTag("nav_settings").performClick()
    composeTestRule.waitForIdle()
    composeTestRule.onNodeWithTag("settings_lang_en").performScrollTo().performClick()
    composeTestRule.waitUntil(timeoutMillis = 15_000) {
      composeTestRule.onAllNodesWithText("Application Language").fetchSemanticsNodes().isNotEmpty()
    }
    composeTestRule.onNodeWithText("Application Language").performScrollTo().assertIsDisplayed()

    // Switch theme to Dark
    composeTestRule.onNodeWithTag("settings_theme_dark").performScrollTo().performClick()
    composeTestRule.waitForIdle()

    // Navigate to Key Manager and create an ASK-OPEN key
    composeTestRule.onNodeWithTag("nav_keys").performClick()
    composeTestRule.waitForIdle()
    composeTestRule.onNodeWithTag("key_create_button").performClick()
    composeTestRule.waitForIdle()
    composeTestRule.onNodeWithTag("create_ask_alias_input").performTextReplacement("ci-test-key")
    composeTestRule.onNodeWithTag("create_ask_submit_button").performClick()
    composeTestRule.waitUntil(timeoutMillis = 30_000) {
      composeTestRule.onAllNodesWithText("ci-test-key").fetchSemanticsNodes().isNotEmpty()
    }
    composeTestRule.onNodeWithText("ci-test-key").performScrollTo().assertIsDisplayed()

    // Navigate to Verify and Resign tabs cleanly + toggle RESIGNPRO mode
    composeTestRule.onNodeWithTag("nav_verify").performClick()
    composeTestRule.waitForIdle()
    composeTestRule.onNodeWithTag("verify_saf_picker_button").assertIsDisplayed()

    composeTestRule.onNodeWithTag("nav_resign").performClick()
    composeTestRule.waitForIdle()
    composeTestRule.onNodeWithTag("resign_saf_apk_button").assertIsDisplayed()
    composeTestRule.onNodeWithTag("resign_mode_pro").performClick()
    composeTestRule.waitForIdle()
    composeTestRule.onNodeWithTag("resignpro_analyze_button").performScrollTo().assertIsDisplayed()
    composeTestRule.onNodeWithTag("resignpro_cn_input_0").performScrollTo().assertIsDisplayed()
    composeTestRule.onNodeWithTag("resignpro_run_button").performScrollTo().assertIsDisplayed()
  }

  @Test
  fun `osSign verify dashboard resigner popup restore and delete bak work`() {
    val tmpDir = Files.createTempDirectory("robo_ossign_").toFile()
    try {
      val ask =
        AskKeyManager.createAsk(
          CreateAskOptions(
            alias = "robo-plat",
            algorithm = KeyAlgorithm.RSA_2048,
            commonName = "RoboPlatform",
            organization = "TestOS",
          )
        )
      val unlocked = AskKeyManager.unlockAsk(ask, null)
      val unsigned = File(tmpDir, "tmp.apk").also { createMinimalUnsignedApk(it) }
      val sysApk = File(tmpDir, "priv-app/SysDemo/SysDemo.apk")
      assertTrue(
        ApkSignerEngine.resign(
            unsigned,
            sysApk,
            unlocked,
            SigningOptions(enableV1 = true, enableV2 = true, enableV3 = true),
          )
          .success
      )
      unsigned.delete()
      val origBytes = sysApk.readBytes()

      val hexUpper = CryptoSupport.encodeCertHexDer(unlocked.certificate, uppercase = true)
      val macXml = File(tmpDir, "etc/permissions/mac_permissions.xml").apply { parentFile?.mkdirs() }
      macXml.writeText("""<policy><signer signature="$hexUpper"><seinfo value="plat"/></signer></policy>""")

      val sym = File(tmpDir, "priv-app/SysDemo/link.apk").toPath()
      Files.createSymbolicLink(sym, sysApk.toPath())

      composeTestRule.waitForIdle()
      composeTestRule.onNodeWithTag("home_os_sign_card").performScrollTo().performClick()
      composeTestRule.waitForIdle()

      composeTestRule.onNodeWithTag("ossign_path_input").performScrollTo().performTextReplacement(tmpDir.absolutePath)
      composeTestRule.onNodeWithTag("ossign_verify_button").performScrollTo().performClick()
      composeTestRule.waitUntil(timeoutMillis = 30_000) {
        composeTestRule.onAllNodesWithText("1 Key Groups").fetchSemanticsNodes().isNotEmpty()
      }
      composeTestRule.onNodeWithText("V1: 1").performScrollTo().assertIsDisplayed()
      composeTestRule.onNodeWithText("V2: 1").performScrollTo().assertIsDisplayed()
      composeTestRule.onNodeWithText("V3: 1").performScrollTo().assertIsDisplayed()
      composeTestRule.onNodeWithText("priv-app (1)").performScrollTo().assertIsDisplayed()

      // Open RESIGNER 3-strategy popup and run strategy 1 (CREATE_WITH_IDENTITIES)
      composeTestRule.onNodeWithTag("ossign_resign_button").performScrollTo().performClick()
      composeTestRule.waitForIdle()
      composeTestRule.onNodeWithTag("os_strategy_identities").performScrollTo().assertIsDisplayed()
      composeTestRule.onNodeWithTag("os_strategy_existing").performScrollTo().assertIsDisplayed()
      composeTestRule.onNodeWithTag("os_strategy_clone").performScrollTo().assertIsDisplayed()
      composeTestRule.onNodeWithTag("os_strategy_confirm_button").performClick()

      composeTestRule.waitUntil(timeoutMillis = 30_000) {
        composeTestRule.onAllNodesWithTag("ossign_restore_bak_button").fetchSemanticsNodes().isNotEmpty()
      }
      assertTrue(File("${sysApk.absolutePath}${OsSignResignEngine.BACKUP_SUFFIX}").exists())
      assertTrue(Files.isSymbolicLink(sym))

      // Click Restore (.bak)
      composeTestRule.onNodeWithTag("ossign_restore_bak_button").performScrollTo().performClick()
      composeTestRule.waitUntil(timeoutMillis = 30_000) {
        composeTestRule.onAllNodesWithTag("ossign_restore_bak_button").fetchSemanticsNodes().isEmpty()
      }
      assertTrue(origBytes.contentEquals(sysApk.readBytes()))

      // Run Clone strategy and then click Delete .bak
      composeTestRule.onNodeWithTag("ossign_resign_button").performScrollTo().performClick()
      composeTestRule.waitForIdle()
      composeTestRule.onNodeWithTag("os_strategy_clone").performScrollTo().performClick()
      composeTestRule.waitForIdle()
      composeTestRule.onNodeWithTag("os_strategy_confirm_button").performClick()

      composeTestRule.waitUntil(timeoutMillis = 30_000) {
        composeTestRule.onAllNodesWithTag("ossign_delete_bak_button").fetchSemanticsNodes().isNotEmpty()
      }
      composeTestRule.onNodeWithTag("ossign_delete_bak_button").performScrollTo().performClick()
      composeTestRule.waitUntil(timeoutMillis = 30_000) {
        composeTestRule.onAllNodesWithTag("ossign_delete_bak_button").fetchSemanticsNodes().isEmpty()
      }
      assertFalse(File("${sysApk.absolutePath}${OsSignResignEngine.BACKUP_SUFFIX}").exists())
      assertTrue(Files.isSymbolicLink(sym))
    } finally {
      tmpDir.deleteRecursively()
    }
  }

  @Test
  fun `oversized history row over 2MB is safely truncated and never crashes startup or observeAll`() = runBlocking {
    val context = ApplicationProvider.getApplicationContext<Context>()
    val db = AppsignDatabase.getInstance(context)
    val dao = db.historyDao()
    val repo = HistoryRepository(dao)

    // Simulate a legacy >2.5MB OS_VERIFY row inserted directly into SQLite
    val hugeBlob = "X".repeat(2_600_000)
    dao.insert(
      OperationHistoryEntity(
        operationType = "OS_VERIFY",
        fileNames = "ROM",
        keyAlias = "12 groups",
        status = "SUCCESS",
        detailsSummary = "Signed=250",
        reportJson = hugeBlob,
      )
    )

    // observeAll + historyFlow must safely return without SQLiteBlobTooBigException
    val rows = repo.historyFlow.first()
    assertTrue(rows.any { it.operationType == "OS_VERIFY" && it.reportJson.isEmpty() })

    // Subsequent logOperation with >32KB reportJson also drops the oversized blob cleanly
    repo.logOperation(
      operationType = "OS_VERIFY",
      fileNames = "ROM2",
      keyAlias = "8 groups",
      status = "SUCCESS",
      detailsSummary = "Signed=120",
      reportJson = hugeBlob,
    )
    val updated = repo.historyFlow.first()
    assertTrue(updated.any { it.fileNames == "ROM2" && it.reportJson.isEmpty() })
  }

  @Test
  fun `osSignPro live log smart AOSP filter coherence audit restore and delete bak work`() {
    val tmpDir = Files.createTempDirectory("robo_ossign_pro_").toFile()
    try {
      val platKey =
        AskKeyManager.unlockAsk(
          AskKeyManager.createAsk(
            CreateAskOptions(alias = "pro-plat", algorithm = KeyAlgorithm.RSA_2048, commonName = "ProPlatform"),
          ),
          null,
        )
      val unsigned = File(tmpDir, "tmp.apk").also { createMinimalUnsignedApk(it) }
      val sysApk = File(tmpDir, "priv-app/SysUI/SysUI.apk")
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

      val odexFile = File(tmpDir, "priv-app/SysUI/oat/arm64/SysUI.odex").apply { parentFile?.mkdirs(); writeBytes(byteArrayOf(1, 2, 3)) }
      val fsvFile = File(tmpDir, "priv-app/SysUI/SysUI.apk.fsv_meta").apply { writeBytes(byteArrayOf(4, 5, 6)) }

      val hexUpper = CryptoSupport.encodeCertHexDer(platKey.certificate, uppercase = true)
      val macXml = File(tmpDir, "etc/permissions/mac_permissions.xml").apply { parentFile?.mkdirs() }
      macXml.writeText("""<policy><signer signature="$hexUpper"><seinfo value="plat"/></signer></policy>""")

      val sym = File(tmpDir, "priv-app/SysUI/link.apk").toPath()
      Files.createSymbolicLink(sym, sysApk.toPath())

      composeTestRule.waitForIdle()
      composeTestRule.onNodeWithTag("home_os_sign_pro_card").performScrollTo().performClick()
      composeTestRule.waitForIdle()

      composeTestRule.onNodeWithTag("ossign_pro_live_log_card").performScrollTo().assertIsDisplayed()
      composeTestRule.onNodeWithTag("ossign_pro_mode_multi").performScrollTo().performClick()
      composeTestRule.waitForIdle()
      composeTestRule.onNodeWithTag("ossign_pro_add_partition_button").performScrollTo().assertIsDisplayed()
      composeTestRule.onNodeWithTag("ossign_pro_mode_gsi").performScrollTo().performClick()
      composeTestRule.waitForIdle()
      composeTestRule.onNodeWithTag("ossign_pro_path_input").performScrollTo().performTextReplacement(tmpDir.absolutePath)
      composeTestRule.waitForIdle()
      composeTestRule.onNodeWithTag("ossign_pro_verify_button").performScrollTo().performClick()

      composeTestRule.waitUntil(timeoutMillis = 30_000) {
        composeTestRule.onAllNodesWithTag("ossign_pro_dashboard").fetchSemanticsNodes().isNotEmpty()
      }

      // Open 3-strategy modal and execute RESIGN
      composeTestRule.onNodeWithTag("ossign_pro_resign_button").performScrollTo().performClick()
      composeTestRule.waitForIdle()
      composeTestRule.onNodeWithTag("os_strategy_confirm_button").performClick()

      composeTestRule.waitUntil(timeoutMillis = 30_000) {
        composeTestRule.onAllNodesWithTag("ossign_pro_coherence_card").fetchSemanticsNodes().isNotEmpty()
      }
      assertFalse(odexFile.exists())
      assertFalse(fsvFile.exists())
      assertTrue(Files.isSymbolicLink(sym))

      // Restore (.bak) brings back APK + odex + fsv_meta
      composeTestRule.onNodeWithTag("ossign_pro_restore_bak_button").performScrollTo().performClick()
      composeTestRule.waitUntil(timeoutMillis = 30_000) {
        composeTestRule.onAllNodesWithTag("ossign_pro_restore_bak_button").fetchSemanticsNodes().isEmpty()
      }
      assertTrue(origBytes.contentEquals(sysApk.readBytes()))
      assertTrue(odexFile.exists())
      assertTrue(fsvFile.exists())

      // Re-run with Clone strategy then Delete .bak
      composeTestRule.onNodeWithTag("ossign_pro_resign_button").performScrollTo().performClick()
      composeTestRule.waitForIdle()
      composeTestRule.onNodeWithTag("os_strategy_clone").performScrollTo().performClick()
      composeTestRule.waitForIdle()
      composeTestRule.onNodeWithTag("os_strategy_confirm_button").performClick()

      composeTestRule.waitUntil(timeoutMillis = 30_000) {
        composeTestRule.onAllNodesWithTag("ossign_pro_delete_bak_button").fetchSemanticsNodes().isNotEmpty()
      }
      composeTestRule.onNodeWithTag("ossign_pro_delete_bak_button").performScrollTo().performClick()
      composeTestRule.waitUntil(timeoutMillis = 30_000) {
        composeTestRule.onAllNodesWithTag("ossign_pro_delete_bak_button").fetchSemanticsNodes().isEmpty()
      }
      assertFalse(File("${sysApk.absolutePath}${OsSignResignEngine.BACKUP_SUFFIX}").exists())
      assertTrue(Files.isSymbolicLink(sym))
    } finally {
      tmpDir.deleteRecursively()
    }
  }
}
