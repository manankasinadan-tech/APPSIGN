package com.hephaistos.appsign.android.ui.screens

import android.widget.Toast
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.AdminPanelSettings
import androidx.compose.material.icons.rounded.AutoAwesome
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.CleaningServices
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DeleteForever
import androidx.compose.material.icons.rounded.EditNote
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Layers
import androidx.compose.material.icons.rounded.Restore
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.hephaistos.appsign.android.data.local.ManagedKeyEntity
import com.hephaistos.appsign.android.ui.components.ExpandableAuditCard
import com.hephaistos.appsign.android.ui.components.FingerprintRow
import com.hephaistos.appsign.android.ui.components.RootFolderExplorerDialog
import com.hephaistos.appsign.android.ui.components.SectionCard
import com.hephaistos.appsign.android.ui.components.StatusPillBadge
import com.hephaistos.appsign.android.ui.i18n.LocalAppsignStrings
import com.hephaistos.appsign.android.ui.viewmodel.OsSignProUiState
import com.hephaistos.appsign.core.model.IdentityInput
import com.hephaistos.appsign.core.model.OsCoherenceReport
import com.hephaistos.appsign.core.model.OsDisposition
import com.hephaistos.appsign.core.model.OsProLogEntry
import com.hephaistos.appsign.core.model.OsProLogLevel
import com.hephaistos.appsign.core.model.OsProSourceMode
import com.hephaistos.appsign.core.model.OsResignKeyStrategy
import com.hephaistos.appsign.core.model.OsSidecarKind
import com.hephaistos.appsign.core.model.OsSignInspectionReport
import com.hephaistos.appsign.core.model.OsSignResignReport
import java.io.File

private enum class ProLogFilter {
  ALL,
  ERRORS,
  SKIPS,
  OK,
}

private enum class ProGroupFilter {
  ALL,
  CRITICAL_AOSP,
  SKIPPED,
  WITH_REFS,
}

private fun isProtectedOsPath(path: String): Boolean {
  val trimmed = path.trim()
  return trimmed.startsWith("/data/") ||
    trimmed == "/data" ||
    trimmed.startsWith("/system") ||
    trimmed.startsWith("/vendor") ||
    trimmed.startsWith("/product") ||
    trimmed.startsWith("/apex") ||
    trimmed.startsWith("/odm") ||
    trimmed.startsWith("/system_ext")
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun OsSignProScreen(
  state: OsSignProUiState,
  managedKeys: List<ManagedKeyEntity>,
  defaultBrowseDir: String,
  rootEnabled: Boolean,
  onSetSourceMode: (OsProSourceMode) -> Unit,
  onSetDirectory: (String, Boolean) -> Unit,
  onAddPartition: (String, Boolean) -> Unit,
  onRemovePartition: (String) -> Unit,
  onToggleGroupSelection: (String) -> Unit,
  onSelectAllCritical: () -> Unit,
  onClearLogs: () -> Unit,
  onVerify: () -> Unit,
  onOpenStrategyDialog: () -> Unit,
  onDismissStrategyDialog: () -> Unit,
  onExecuteResign: (
    strategy: OsResignKeyStrategy,
    identitiesPerGroup: Map<String, IdentityInput>,
    selectedKeysPerGroup: Map<String, ManagedKeyEntity>,
    passphrasesPerGroup: Map<String, CharArray>,
    newKeyPassphrase: CharArray?,
    createBackups: Boolean,
  ) -> Unit,
  onRestoreBackups: () -> Unit,
  onDeleteBackups: () -> Unit,
  onOpenSettings: () -> Unit,
) {
  val strings = LocalAppsignStrings.current
  var showRootExplorer by remember { mutableStateOf(false) }
  var pendingMultiPartitionPath by remember { mutableStateOf("") }

  val hasTargetConfigured =
    when (state.sourceMode) {
      OsProSourceMode.GSI_UNIFIED -> state.targetDirPath.isNotBlank()
      OsProSourceMode.MULTI_PARTITION -> state.partitionPaths.isNotEmpty()
    }

  Column(
    modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 20.dp, vertical = 16.dp),
    horizontalAlignment = Alignment.CenterHorizontally,
  ) {
    Column(modifier = Modifier.fillMaxWidth().widthIn(max = 840.dp)) {
      Row(verticalAlignment = Alignment.CenterVertically) {
        Icon(
          imageVector = Icons.Rounded.AutoAwesome,
          contentDescription = null,
          tint = MaterialTheme.colorScheme.primary,
          modifier = Modifier.size(26.dp),
        )
        Spacer(Modifier.width(8.dp))
        Text(strings.osSignProScreenTitle, style = MaterialTheme.typography.headlineMedium)
      }
      Spacer(Modifier.height(12.dp))

      // Target selector + GSI / Multi-Partition switch + Root/Standard badge + VERIFY & RESIGNER
      SectionCard {
        Row(verticalAlignment = Alignment.CenterVertically) {
          Text(
            text = strings.osSelectFolderHint,
            style = MaterialTheme.typography.titleSmall,
            modifier = Modifier.weight(1f),
          )
          StatusPillBadge(
            text = if (state.viaRoot || rootEnabled) "Root (su)" else "Standard",
            containerColor =
              if (state.viaRoot || rootEnabled) MaterialTheme.colorScheme.tertiaryContainer
              else MaterialTheme.colorScheme.surfaceVariant,
            contentColor =
              if (state.viaRoot || rootEnabled) MaterialTheme.colorScheme.onTertiaryContainer
              else MaterialTheme.colorScheme.onSurfaceVariant,
          )
        }
        Spacer(Modifier.height(8.dp))

        FlowRow(
          horizontalArrangement = Arrangement.spacedBy(8.dp),
          verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
          FilterChip(
            selected = state.sourceMode == OsProSourceMode.GSI_UNIFIED,
            onClick = { onSetSourceMode(OsProSourceMode.GSI_UNIFIED) },
            leadingIcon = { Icon(Icons.Rounded.Layers, contentDescription = null, modifier = Modifier.size(16.dp)) },
            label = { Text(strings.osProModeGsiLabel) },
            modifier = Modifier.testTag("ossign_pro_mode_gsi"),
          )
          FilterChip(
            selected = state.sourceMode == OsProSourceMode.MULTI_PARTITION,
            onClick = { onSetSourceMode(OsProSourceMode.MULTI_PARTITION) },
            leadingIcon = { Icon(Icons.Rounded.FolderOpen, contentDescription = null, modifier = Modifier.size(16.dp)) },
            label = { Text(strings.osProModeMultiLabel) },
            modifier = Modifier.testTag("ossign_pro_mode_multi"),
          )
        }
        Spacer(Modifier.height(4.dp))
        Text(
          text =
            if (state.sourceMode == OsProSourceMode.GSI_UNIFIED) strings.osProModeGsiHint
            else strings.osProModeMultiHint,
          style = MaterialTheme.typography.labelSmall,
          color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.height(10.dp))

        if (state.sourceMode == OsProSourceMode.GSI_UNIFIED) {
          OutlinedTextField(
            value = state.targetDirPath,
            onValueChange = { typed ->
              val autoRoot = state.viaRoot || (rootEnabled && isProtectedOsPath(typed))
              onSetDirectory(typed, autoRoot)
            },
            placeholder = { Text("/data/local/UnpackerSystem/GSI/system") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth().testTag("ossign_pro_path_input"),
          )
          Spacer(Modifier.height(10.dp))
          OutlinedButton(
            onClick = { showRootExplorer = true },
            modifier = Modifier.fillMaxWidth().minimumInteractiveComponentSize().testTag("ossign_pro_browse_folder_button"),
          ) {
            Icon(
              if (rootEnabled) Icons.Rounded.AdminPanelSettings else Icons.Rounded.FolderOpen,
              contentDescription = null,
              modifier = Modifier.size(18.dp),
            )
            Spacer(Modifier.width(8.dp))
            Text(strings.osRootExplorerTitle)
          }
        } else {
          Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
          ) {
            OutlinedTextField(
              value = pendingMultiPartitionPath,
              onValueChange = { pendingMultiPartitionPath = it },
              placeholder = { Text("/data/local/UnpackerSystem/system_ext") },
              singleLine = true,
              modifier = Modifier.weight(1f).testTag("ossign_pro_partition_input"),
            )
            OutlinedButton(
              onClick = {
                val clean = pendingMultiPartitionPath.trim()
                if (clean.isNotBlank()) {
                  val autoRoot = state.viaRoot || (rootEnabled && isProtectedOsPath(clean))
                  onAddPartition(clean, autoRoot)
                  pendingMultiPartitionPath = ""
                }
              },
              enabled = pendingMultiPartitionPath.isNotBlank(),
              modifier = Modifier.height(54.dp).minimumInteractiveComponentSize().testTag("ossign_pro_add_partition_typed_button"),
            ) {
              Icon(Icons.Rounded.Add, contentDescription = strings.osProAddPartitionBtn)
            }
          }
          Spacer(Modifier.height(8.dp))
          OutlinedButton(
            onClick = { showRootExplorer = true },
            modifier = Modifier.fillMaxWidth().minimumInteractiveComponentSize().testTag("ossign_pro_add_partition_button"),
          ) {
            Icon(
              if (rootEnabled) Icons.Rounded.AdminPanelSettings else Icons.Rounded.FolderOpen,
              contentDescription = null,
              modifier = Modifier.size(18.dp),
            )
            Spacer(Modifier.width(8.dp))
            Text(strings.osProAddPartitionBtn)
          }
          Spacer(Modifier.height(8.dp))
          if (state.partitionPaths.isEmpty()) {
            Text(
              text = strings.osProNoPartitionsHint,
              style = MaterialTheme.typography.labelSmall,
              color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
          } else {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
              state.partitionPaths.forEach { partPath ->
                val partName = File(partPath).name.ifBlank { partPath }
                Surface(
                  color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f),
                  shape = MaterialTheme.shapes.small,
                  border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                  modifier = Modifier.fillMaxWidth(),
                ) {
                  Row(
                    modifier = Modifier.fillMaxWidth().padding(start = 10.dp, end = 4.dp, top = 4.dp, bottom = 4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                  ) {
                    StatusPillBadge(
                      text = partName,
                      containerColor = MaterialTheme.colorScheme.primaryContainer,
                      contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(
                      text = partPath,
                      style = MaterialTheme.typography.labelSmall,
                      maxLines = 1,
                      overflow = TextOverflow.Ellipsis,
                      modifier = Modifier.weight(1f),
                    )
                    IconButton(
                      onClick = { onRemovePartition(partPath) },
                      enabled = !state.isRunning,
                      modifier = Modifier.minimumInteractiveComponentSize(),
                    ) {
                      Icon(
                        imageVector = Icons.Rounded.Close,
                        contentDescription = strings.osProRemovePartitionDesc,
                        modifier = Modifier.size(18.dp),
                      )
                    }
                  }
                }
              }
            }
          }
        }

        Spacer(Modifier.height(12.dp))

        Row(
          modifier = Modifier.fillMaxWidth(),
          horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
          OutlinedButton(
            onClick = onVerify,
            enabled = hasTargetConfigured && !state.isRunning,
            modifier = Modifier.weight(1f).height(50.dp).testTag("ossign_pro_verify_button"),
          ) {
            Icon(Icons.Rounded.VerifiedUser, contentDescription = null, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(6.dp))
            Text(strings.osVerifyBtn, fontWeight = FontWeight.Bold)
          }
          Button(
            onClick = onOpenStrategyDialog,
            enabled = hasTargetConfigured && !state.isRunning,
            modifier = Modifier.weight(1f).height(50.dp).testTag("ossign_pro_resign_button"),
          ) {
            Icon(Icons.Rounded.EditNote, contentDescription = null, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(6.dp))
            Text(strings.osResignBtn, fontWeight = FontWeight.Bold)
          }
        }
      }

      if (state.isRunning) {
        Spacer(Modifier.height(12.dp))
        SectionCard {
          val progressText = buildString {
            if (state.progressTotal > 0) append("${state.progressCurrent}/${state.progressTotal}")
            else if (state.progressCurrent > 0) append("${state.progressCurrent}")
            if (state.progressLabel.isNotBlank()) {
              if (isNotEmpty()) append(" • ")
              append(state.progressLabel)
            }
          }.ifBlank { "..." }
          Text(
            text = progressText,
            style = MaterialTheme.typography.bodyMedium,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
          )
          Spacer(Modifier.height(8.dp))
          if (state.progressTotal > 0) {
            LinearProgressIndicator(
              progress = { (state.progressCurrent.toFloat() / state.progressTotal.toFloat()).coerceIn(0f, 1f) },
              modifier = Modifier.fillMaxWidth(),
            )
          } else {
            LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
          }
        }
      }

      Spacer(Modifier.height(12.dp))
      OsProLiveLogCard(
        logs = state.logs,
        onClearLogs = onClearLogs,
      )

      if (!state.statusMessage.isNullOrBlank()) {
        Spacer(Modifier.height(12.dp))
        Surface(
          color = MaterialTheme.colorScheme.secondaryContainer,
          shape = MaterialTheme.shapes.medium,
          modifier = Modifier.fillMaxWidth(),
        ) {
          Text(
            text = state.statusMessage,
            color = MaterialTheme.colorScheme.onSecondaryContainer,
            style = MaterialTheme.typography.bodyMedium,
            modifier = Modifier.padding(14.dp),
          )
        }
      }

      if (!state.errorMessage.isNullOrBlank()) {
        Spacer(Modifier.height(12.dp))
        Surface(
          color = MaterialTheme.colorScheme.errorContainer,
          shape = MaterialTheme.shapes.medium,
          modifier = Modifier.fillMaxWidth(),
        ) {
          Text(
            text = state.errorMessage,
            color = MaterialTheme.colorScheme.onErrorContainer,
            style = MaterialTheme.typography.bodyMedium,
            modifier = Modifier.padding(14.dp),
          )
        }
      }

      // Post-resign Backup Recovery Bar
      state.activeBackupManifest?.let { manifest ->
        Spacer(Modifier.height(12.dp))
        SectionCard {
          Text(
            text = "${manifest.entries.size} .appsign.bak (${manifest.rootDirectory})",
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
          )
          Spacer(Modifier.height(10.dp))
          Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
          ) {
            OutlinedButton(
              onClick = onRestoreBackups,
              enabled = !state.isRunning,
              modifier = Modifier.weight(1f).height(48.dp).testTag("ossign_pro_restore_bak_button"),
            ) {
              Icon(Icons.Rounded.Restore, contentDescription = null, modifier = Modifier.size(18.dp))
              Spacer(Modifier.width(6.dp))
              Text(strings.osRestoreBakBtn, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
            Button(
              onClick = onDeleteBackups,
              enabled = !state.isRunning,
              colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
              modifier = Modifier.weight(1f).height(48.dp).testTag("ossign_pro_delete_bak_button"),
            ) {
              Icon(Icons.Rounded.DeleteForever, contentDescription = null, modifier = Modifier.size(18.dp))
              Spacer(Modifier.width(6.dp))
              Text(strings.osDeleteBakBtn, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
          }
        }
      }

      // Post-resign Coherence & Summary + Key Archive
      state.resignReport?.let { resign ->
        Spacer(Modifier.height(14.dp))
        OsProResignSummaryCard(
          report = resign,
          archivedKeyPaths = state.archivedKeyPaths,
        )
        resign.coherenceReport?.let { coherence ->
          Spacer(Modifier.height(12.dp))
          OsProCoherenceAuditCard(coherence)
        }
      }

      // Smart AOSP Classification Dashboard
      state.inspectionReport?.let { report ->
        Spacer(Modifier.height(14.dp))
        OsProInspectionDashboard(
          report = report,
          selectedGroupIds = state.selectedGroupIds,
          onToggleGroupSelection = onToggleGroupSelection,
          onSelectAllCritical = onSelectAllCritical,
        )
      }

      Spacer(Modifier.height(24.dp))
    }
  }

  if (showRootExplorer) {
    val startExplore =
      if (state.sourceMode == OsProSourceMode.MULTI_PARTITION) {
        state.partitionPaths.lastOrNull() ?: state.targetDirPath.ifBlank { defaultBrowseDir }
      } else {
        state.targetDirPath.ifBlank { defaultBrowseDir }
      }
    RootFolderExplorerDialog(
      initialDir = startExplore,
      rootEnabled = rootEnabled,
      onOpenSettings = onOpenSettings,
      onSelectFolder = { selectedPath, usedRoot ->
        if (state.sourceMode == OsProSourceMode.MULTI_PARTITION) {
          onAddPartition(selectedPath, usedRoot)
        } else {
          onSetDirectory(selectedPath, usedRoot)
        }
        showRootExplorer = false
      },
      onDismiss = { showRootExplorer = false },
    )
  }

  if (state.showStrategyDialog) {
    OsSignStrategyDialog(
      inspection = state.inspectionReport,
      managedKeys = managedKeys,
      initialCreateBackups = state.createBackups,
      selectedGroupIds = state.selectedGroupIds.takeIf { it.isNotEmpty() },
      onConfirm = onExecuteResign,
      onDismiss = onDismissStrategyDialog,
    )
  }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun OsProLiveLogCard(
  logs: List<OsProLogEntry>,
  onClearLogs: () -> Unit,
) {
  val strings = LocalAppsignStrings.current
  val clipboard = LocalClipboardManager.current
  val context = LocalContext.current
  var filter by remember { mutableStateOf(ProLogFilter.ALL) }
  val listState = rememberLazyListState()

  val filteredLogs =
    remember(logs, filter) {
      when (filter) {
        ProLogFilter.ALL -> logs
        ProLogFilter.ERRORS -> logs.filter { it.level == OsProLogLevel.ERROR || it.level == OsProLogLevel.WARN }
        ProLogFilter.SKIPS -> logs.filter { it.level == OsProLogLevel.SKIP }
        ProLogFilter.OK -> logs.filter { it.level == OsProLogLevel.OK }
      }
    }

  LaunchedEffect(filteredLogs.size) {
    if (filteredLogs.isNotEmpty()) {
      listState.animateScrollToItem(filteredLogs.lastIndex)
    }
  }

  SectionCard(modifier = Modifier.testTag("ossign_pro_live_log_card")) {
    Row(verticalAlignment = Alignment.CenterVertically) {
      Icon(
        imageVector = Icons.Rounded.Terminal,
        contentDescription = null,
        tint = MaterialTheme.colorScheme.primary,
        modifier = Modifier.size(20.dp),
      )
      Spacer(Modifier.width(8.dp))
      Text(
        text = "${strings.osProLiveLogTitle} (${logs.size})",
        style = MaterialTheme.typography.titleSmall,
        modifier = Modifier.weight(1f),
      )
      IconButton(
        onClick = {
          val text = logs.joinToString("\n") { "[${it.timestamp}] [${it.level.name}] ${it.message}" }
          clipboard.setText(AnnotatedString(text))
          Toast.makeText(context, strings.copiedToClipboard, Toast.LENGTH_SHORT).show()
        },
        enabled = logs.isNotEmpty(),
        modifier = Modifier.minimumInteractiveComponentSize().testTag("ossign_pro_log_copy_button"),
      ) {
        Icon(Icons.Rounded.ContentCopy, contentDescription = strings.osProLogCopy, modifier = Modifier.size(18.dp))
      }
      TextButton(
        onClick = onClearLogs,
        enabled = logs.isNotEmpty(),
        modifier = Modifier.minimumInteractiveComponentSize(),
      ) {
        Text(strings.osProLogClear)
      }
    }

    FlowRow(
      horizontalArrangement = Arrangement.spacedBy(6.dp),
      verticalArrangement = Arrangement.spacedBy(4.dp),
      modifier = Modifier.padding(vertical = 4.dp),
    ) {
      FilterChip(
        selected = filter == ProLogFilter.ALL,
        onClick = { filter = ProLogFilter.ALL },
        label = { Text(strings.osProLogAll) },
      )
      FilterChip(
        selected = filter == ProLogFilter.OK,
        onClick = { filter = ProLogFilter.OK },
        label = { Text(strings.osProLogOk) },
      )
      FilterChip(
        selected = filter == ProLogFilter.SKIPS,
        onClick = { filter = ProLogFilter.SKIPS },
        label = { Text(strings.osProLogSkips) },
      )
      FilterChip(
        selected = filter == ProLogFilter.ERRORS,
        onClick = { filter = ProLogFilter.ERRORS },
        label = { Text(strings.osProLogErrors) },
      )
    }

    Spacer(Modifier.height(6.dp))
    Surface(
      color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
      shape = MaterialTheme.shapes.small,
      border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
      modifier = Modifier.fillMaxWidth().heightIn(min = 120.dp, max = 230.dp),
    ) {
      if (filteredLogs.isEmpty()) {
        Box(modifier = Modifier.fillMaxWidth().padding(16.dp), contentAlignment = Alignment.Center) {
          Text(
            text = strings.osProLogEmpty,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
          )
        }
      } else {
        LazyColumn(
          state = listState,
          modifier = Modifier.fillMaxWidth().padding(10.dp),
          verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
          items(filteredLogs, key = { it.id }) { entry ->
            val levelColor =
              when (entry.level) {
                OsProLogLevel.OK -> MaterialTheme.colorScheme.secondary
                OsProLogLevel.WARN -> MaterialTheme.colorScheme.tertiary
                OsProLogLevel.ERROR -> MaterialTheme.colorScheme.error
                OsProLogLevel.SKIP -> MaterialTheme.colorScheme.outline
                OsProLogLevel.ANALYZE -> MaterialTheme.colorScheme.primary
                OsProLogLevel.INFO -> MaterialTheme.colorScheme.onSurfaceVariant
              }
            Text(
              text = "[${entry.timestamp}] [${entry.level.name}] ${entry.message}",
              style = MaterialTheme.typography.labelSmall,
              color = levelColor,
            )
          }
        }
      }
    }
  }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun OsProInspectionDashboard(
  report: OsSignInspectionReport,
  selectedGroupIds: Set<String>,
  onToggleGroupSelection: (String) -> Unit,
  onSelectAllCritical: () -> Unit,
) {
  val strings = LocalAppsignStrings.current
  val context = LocalContext.current
  var selectedFilter by remember(report.scannedAtIso) { mutableStateOf(ProGroupFilter.ALL) }

  val criticalCount = remember(report) {
    report.groups.filter { it.disposition == OsDisposition.CRITICAL_AOSP }.sumOf { it.artifacts.size }
  }
  val skipGmsCount = remember(report) {
    report.groups.filter { it.disposition == OsDisposition.SKIP_GMS_3P }.sumOf { it.artifacts.size }
  }
  val skipApexCount = remember(report) {
    report.groups.filter { it.disposition == OsDisposition.SKIP_LOCKED_APEX }.sumOf { it.artifacts.size }
  }
  val oatCount = remember(report) { report.sidecarItems.count { it.kind == OsSidecarKind.OAT_ARTIFACT } }
  val fsvCount = remember(report) { report.sidecarItems.count { it.kind == OsSidecarKind.FSVERITY_META } }

  val filteredGroups =
    remember(report.groups, selectedFilter) {
      when (selectedFilter) {
        ProGroupFilter.ALL -> report.groups
        ProGroupFilter.CRITICAL_AOSP -> report.groups.filter { it.disposition == OsDisposition.CRITICAL_AOSP }
        ProGroupFilter.SKIPPED ->
          report.groups.filter {
            it.disposition == OsDisposition.SKIP_GMS_3P || it.disposition == OsDisposition.SKIP_LOCKED_APEX
          }
        ProGroupFilter.WITH_REFS -> report.groups.filter { it.permissionReferences.isNotEmpty() }
      }
    }

  SectionCard(modifier = Modifier.testTag("ossign_pro_dashboard")) {
    Row(verticalAlignment = Alignment.CenterVertically) {
      Column(modifier = Modifier.weight(1f)) {
        Text(strings.osTrustChainTitle, style = MaterialTheme.typography.titleMedium)
        Text(
          text = strings.osScanStatsFormat(report.durationMs, report.totalFilesVisited),
          style = MaterialTheme.typography.labelSmall,
          color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
      }
      OutlinedButton(
        onClick = onSelectAllCritical,
        modifier = Modifier.minimumInteractiveComponentSize(),
      ) {
        Text(strings.osProSelectCriticalBtn, style = MaterialTheme.typography.labelSmall)
      }
    }

    Spacer(Modifier.height(10.dp))
    FlowRow(
      horizontalArrangement = Arrangement.spacedBy(8.dp),
      verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
      StatusPillBadge(
        text = "${strings.osProCriticalAospLabel}: $criticalCount",
        containerColor = MaterialTheme.colorScheme.secondaryContainer,
        contentColor = MaterialTheme.colorScheme.onSecondaryContainer,
      )
      StatusPillBadge(
        text = "${strings.osProSkipGmsLabel}: $skipGmsCount",
        containerColor = MaterialTheme.colorScheme.surfaceVariant,
        contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
      )
      StatusPillBadge(
        text = "${strings.osProSkipApexLabel}: $skipApexCount",
        containerColor = MaterialTheme.colorScheme.tertiaryContainer,
        contentColor = MaterialTheme.colorScheme.onTertiaryContainer,
      )
      StatusPillBadge(
        text = "${strings.osProOatSidecarsLabel}: $oatCount",
        containerColor = MaterialTheme.colorScheme.primaryContainer,
        contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
      )
      StatusPillBadge(
        text = "${strings.osProFsvMetaLabel}: $fsvCount",
        containerColor = MaterialTheme.colorScheme.primaryContainer,
        contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
      )
      StatusPillBadge(
        text = "${report.symlinksIgnoredCount} Symlinks Ignored",
        containerColor = MaterialTheme.colorScheme.surfaceVariant,
        contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
      )
    }

    if (report.partitionRoots.size > 1) {
      Spacer(Modifier.height(10.dp))
      Text(
        text = "${strings.osProPartitionsFoundLabel}: ${report.partitionRoots.joinToString(", ") { File(it).name.ifBlank { it } }}",
        style = MaterialTheme.typography.labelSmall,
        color = MaterialTheme.colorScheme.primary,
      )
    }

    if (report.coherenceHints.isNotEmpty()) {
      Spacer(Modifier.height(10.dp))
      HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
      Spacer(Modifier.height(8.dp))
      report.coherenceHints.forEach { hint ->
        Text("• $hint", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
      }
    }
    if (report.warnings.isNotEmpty()) {
      Spacer(Modifier.height(8.dp))
      report.warnings.forEach { w ->
        Row(verticalAlignment = Alignment.CenterVertically) {
          Icon(Icons.Rounded.Warning, contentDescription = null, tint = MaterialTheme.colorScheme.tertiary, modifier = Modifier.size(16.dp))
          Spacer(Modifier.width(6.dp))
          Text(w, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.tertiary)
        }
      }
    }
  }

  Spacer(Modifier.height(14.dp))
  Text(
    text = "${strings.osGroupsDashboardTitle} (${selectedGroupIds.size}/${report.groups.size} sélectionnés)",
    style = MaterialTheme.typography.titleMedium,
  )
  Spacer(Modifier.height(8.dp))

  FlowRow(
    horizontalArrangement = Arrangement.spacedBy(8.dp),
    verticalArrangement = Arrangement.spacedBy(6.dp),
    modifier = Modifier.padding(bottom = 10.dp),
  ) {
    FilterChip(
      selected = selectedFilter == ProGroupFilter.ALL,
      onClick = { selectedFilter = ProGroupFilter.ALL },
      label = { Text(strings.osFilterAll) },
    )
    FilterChip(
      selected = selectedFilter == ProGroupFilter.CRITICAL_AOSP,
      onClick = { selectedFilter = ProGroupFilter.CRITICAL_AOSP },
      label = { Text(strings.osProCriticalAospLabel) },
    )
    FilterChip(
      selected = selectedFilter == ProGroupFilter.SKIPPED,
      onClick = { selectedFilter = ProGroupFilter.SKIPPED },
      label = { Text(strings.osProLogSkips) },
    )
    FilterChip(
      selected = selectedFilter == ProGroupFilter.WITH_REFS,
      onClick = { selectedFilter = ProGroupFilter.WITH_REFS },
      label = { Text(strings.osFilterWithRefs) },
    )
  }

  filteredGroups.forEach { grp ->
    val included = grp.groupId in selectedGroupIds
    val badgeColors =
      when (grp.disposition) {
        OsDisposition.CRITICAL_AOSP ->
          MaterialTheme.colorScheme.secondaryContainer to MaterialTheme.colorScheme.onSecondaryContainer
        OsDisposition.SKIP_GMS_3P ->
          MaterialTheme.colorScheme.surfaceVariant to MaterialTheme.colorScheme.onSurfaceVariant
        OsDisposition.SKIP_LOCKED_APEX ->
          MaterialTheme.colorScheme.tertiaryContainer to MaterialTheme.colorScheme.onTertiaryContainer
        OsDisposition.PRESERVED_UNSIGNED ->
          MaterialTheme.colorScheme.surfaceVariant to MaterialTheme.colorScheme.onSurfaceVariant
      }
    ExpandableAuditCard(
      title = grp.label,
      subtitle = "${grp.keySpec.keyAlgorithm} ${grp.keySpec.keySizeBits}b • ${grp.artifacts.size} art • ${grp.permissionReferences.size} réfs • ${grp.dispositionReason}",
      initiallyExpanded = false,
      trailingBadge = {
        StatusPillBadge(
          text = grp.disposition.name,
          containerColor = badgeColors.first,
          contentColor = badgeColors.second,
        )
      },
    ) {
      Row(
        modifier = Modifier.fillMaxWidth().padding(bottom = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
      ) {
        Text(
          text = strings.osProGroupIncludeToggle,
          style = MaterialTheme.typography.titleSmall,
          modifier = Modifier.weight(1f),
        )
        Switch(
          checked = included,
          onCheckedChange = { onToggleGroupSelection(grp.groupId) },
          modifier = Modifier.testTag("ossign_pro_group_toggle_${grp.groupId}"),
        )
      }
      if (grp.partitions.isNotEmpty()) {
        Text(
          text = "Partitions: ${grp.partitions.joinToString(" · ")}",
          style = MaterialTheme.typography.labelSmall,
          color = MaterialTheme.colorScheme.secondary,
        )
      }
      if (grp.trustEdges.isNotEmpty()) {
        Text(
          text = "${strings.osProTrustLinksLabel}: ${grp.trustEdges.joinToString(" • ")}",
          style = MaterialTheme.typography.labelSmall,
          color = MaterialTheme.colorScheme.primary,
        )
      }
      if (grp.sharedUserIds.isNotEmpty()) {
        Text(
          text = "sharedUserId: ${grp.sharedUserIds.joinToString()}",
          style = MaterialTheme.typography.labelSmall,
          color = MaterialTheme.colorScheme.primary,
        )
      }
      if (grp.samplePackages.isNotEmpty()) {
        Text(
          text = "Packages: ${grp.samplePackages.joinToString()}",
          style = MaterialTheme.typography.labelSmall,
          color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
      }
      Text("Subject: ${grp.certificate.subjectDn}", style = MaterialTheme.typography.bodySmall)
      FingerprintRow(
        label = "SHA-256",
        value = grp.sha256,
        onCopied = { Toast.makeText(context, strings.copiedToClipboard, Toast.LENGTH_SHORT).show() },
      )
      HorizontalDivider(modifier = Modifier.padding(vertical = 6.dp))
      grp.artifacts.take(100).forEach { art ->
        Row(modifier = Modifier.fillMaxWidth().padding(vertical = 2.dp), verticalAlignment = Alignment.CenterVertically) {
          Icon(
            imageVector = if (art.verified) Icons.Rounded.CheckCircle else Icons.Rounded.ErrorOutline,
            contentDescription = null,
            tint = if (art.verified) MaterialTheme.colorScheme.secondary else MaterialTheme.colorScheme.tertiary,
            modifier = Modifier.size(14.dp),
          )
          Spacer(Modifier.width(6.dp))
          Text(
            text = "${art.relativePath} [${art.schemes.joinToString("·") { it.name }}]",
            style = MaterialTheme.typography.labelSmall,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
          )
        }
      }
      if (grp.artifacts.size > 100) {
        Text(
          text = "... +${grp.artifacts.size - 100} autres binaires",
          style = MaterialTheme.typography.labelSmall,
          color = MaterialTheme.colorScheme.primary,
        )
      }
    }
    Spacer(Modifier.height(8.dp))
  }

  if (report.sidecarItems.isNotEmpty()) {
    ExpandableAuditCard(
      title = "Sidecars OAT / VDEX / ART & .fsv_meta (${report.sidecarItems.size})",
      subtitle = "$oatCount OAT/ART • $fsvCount .fsv_meta",
    ) {
      report.sidecarItems.take(120).forEach { s ->
        Text(
          text = "• [${s.kind.name}] ${s.relativePath} → ${s.ownerArtifactRelPath}",
          style = MaterialTheme.typography.labelSmall,
        )
      }
      if (report.sidecarItems.size > 120) {
        Text(
          text = "... +${report.sidecarItems.size - 120} sidecars",
          style = MaterialTheme.typography.labelSmall,
          color = MaterialTheme.colorScheme.primary,
        )
      }
    }
  }
}

@Composable
private fun OsProResignSummaryCard(
  report: OsSignResignReport,
  archivedKeyPaths: List<String>,
) {
  val strings = LocalAppsignStrings.current
  SectionCard {
    Row(verticalAlignment = Alignment.CenterVertically) {
      Icon(
        imageVector = if (report.totalFailed == 0) Icons.Rounded.CheckCircle else Icons.Rounded.Warning,
        contentDescription = null,
        tint = if (report.totalFailed == 0) MaterialTheme.colorScheme.secondary else MaterialTheme.colorScheme.error,
      )
      Spacer(Modifier.width(8.dp))
      Text(
        text = "OS SIGN PRO (${report.strategy.name}): ${report.totalSucceeded}/${report.totalResigned}",
        style = MaterialTheme.typography.titleMedium,
        fontWeight = FontWeight.Bold,
      )
    }
    Spacer(Modifier.height(6.dp))
    Text(
      text = "Refs: ${report.totalReferencesUpdated} • fs-verity: ${report.updatedFsVerityPaths.size} • Sidecars cleaned: ${report.removedSidecarPaths.size} • Preserved/Skipped: ${report.totalPreserved} • Symlinks: ${report.symlinksIgnoredCount} • ${report.durationMs} ms",
      style = MaterialTheme.typography.bodySmall,
      color = MaterialTheme.colorScheme.onSurfaceVariant,
    )
    if (report.removedSidecarPaths.isNotEmpty()) {
      Spacer(Modifier.height(6.dp))
      Row(verticalAlignment = Alignment.CenterVertically) {
        Icon(Icons.Rounded.CleaningServices, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(16.dp))
        Spacer(Modifier.width(6.dp))
        Text(
          text = "${report.removedSidecarPaths.size} sidecar(s) (.odex/.vdex/.art/.fsv_meta) nettoyés avec sauvegarde .bak",
          style = MaterialTheme.typography.labelSmall,
          color = MaterialTheme.colorScheme.primary,
        )
      }
    }
    if (archivedKeyPaths.isNotEmpty() || report.generatedAskKeys.isNotEmpty()) {
      Spacer(Modifier.height(8.dp))
      Row(verticalAlignment = Alignment.CenterVertically) {
        Icon(Icons.Rounded.Key, contentDescription = null, tint = MaterialTheme.colorScheme.secondary, modifier = Modifier.size(16.dp))
        Spacer(Modifier.width(6.dp))
        Text(strings.osProAskArchiveTitle, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.secondary)
      }
      archivedKeyPaths.forEach { path ->
        Text("• $path", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
      }
    }
  }
}

@Composable
private fun OsProCoherenceAuditCard(coherence: OsCoherenceReport) {
  val strings = LocalAppsignStrings.current
  SectionCard(modifier = Modifier.testTag("ossign_pro_coherence_card")) {
    Row(verticalAlignment = Alignment.CenterVertically) {
      Icon(
        imageVector = Icons.Rounded.Security,
        contentDescription = null,
        tint = if (coherence.passed) MaterialTheme.colorScheme.secondary else MaterialTheme.colorScheme.error,
      )
      Spacer(Modifier.width(8.dp))
      Text(
        text = strings.osProCoherenceTitle,
        style = MaterialTheme.typography.titleMedium,
        fontWeight = FontWeight.Bold,
      )
    }
    Spacer(Modifier.height(6.dp))
    Text(
      text = coherence.summary,
      style = MaterialTheme.typography.bodySmall,
      color = if (coherence.passed) MaterialTheme.colorScheme.secondary else MaterialTheme.colorScheme.error,
    )
    Spacer(Modifier.height(8.dp))
    coherence.checks.forEach { chk ->
      Row(
        modifier = Modifier.fillMaxWidth().padding(vertical = 3.dp),
        verticalAlignment = Alignment.CenterVertically,
      ) {
        Icon(
          imageVector = if (chk.passed) Icons.Rounded.CheckCircle else Icons.Rounded.ErrorOutline,
          contentDescription = null,
          tint = if (chk.passed) MaterialTheme.colorScheme.secondary else MaterialTheme.colorScheme.error,
          modifier = Modifier.size(16.dp),
        )
        Spacer(Modifier.width(8.dp))
        Column {
          Text(chk.name, style = MaterialTheme.typography.labelMedium)
          Text(chk.details, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
      }
    }
  }
}
