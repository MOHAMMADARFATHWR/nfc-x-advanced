package com.example.nfcx.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Menu
import androidx.compose.material3.DrawerValue
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalDrawerSheet
import androidx.compose.material3.ModalNavigationDrawer
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationDrawerItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.rememberDrawerState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import com.example.R
import com.example.nfcx.nfc.ApduEngine
import com.example.nfcx.ui.components.StatusPill
import com.example.nfcx.ui.components.drawTechnicalGrid
import com.example.nfcx.ui.navigation.NfcXDestination
import com.example.nfcx.ui.navigation.NfcXRoute
import com.example.nfcx.ui.screens.DashboardScreen
import com.example.nfcx.ui.screens.HardwareLabScreen
import com.example.nfcx.ui.screens.HistoryScreen
import com.example.nfcx.ui.screens.MemoryStudioScreen
import com.example.nfcx.ui.screens.ProtocolLabScreen
import com.example.nfcx.ui.screens.RecoveryAssistantScreen
import com.example.nfcx.ui.screens.ScannerScreen
import com.example.nfcx.ui.screens.SecurityAnalyzerScreen
import com.example.nfcx.ui.screens.SettingsScreen
import com.example.nfcx.ui.screens.TagExplorerScreen
import com.example.nfcx.ui.viewmodel.NfcXViewModel
import com.example.ui.theme.AmberWarning
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun NfcXAppShell(
    viewModel: NfcXViewModel,
    apduEngine: ApduEngine,
    onOpenNfcSettings: () -> Unit,
    onRequestUsbPermissions: () -> Unit,
    onRequestImportJson: () -> Unit
) {
    val uiState by viewModel.uiState.collectAsStateWithLifecycle()
    val navController = rememberNavController()
    val backStackEntry by navController.currentBackStackEntryAsState()
    val drawerState = rememberDrawerState(initialValue = DrawerValue.Closed)
    val scope = rememberCoroutineScope()
    val snackbarHostState = remember { SnackbarHostState() }
    val context = LocalContext.current

    val currentDestination = remember(backStackEntry) {
        val routeName = backStackEntry?.destination?.route.orEmpty()
        NfcXDestination.entries.firstOrNull { routeName.contains(it.route::class.simpleName.orEmpty()) }
            ?: NfcXDestination.DASHBOARD
    }

    LaunchedEffect(uiState.statusBannerMessage) {
        uiState.statusBannerMessage?.let { msg ->
            snackbarHostState.showSnackbar(msg)
            viewModel.clearStatusBanner()
        }
    }

    fun navigateTo(dest: NfcXDestination) {
        navController.navigate(dest.route) {
            popUpTo(navController.graph.findStartDestination().id) {
                saveState = true
            }
            launchSingleTop = true
            restoreState = true
        }
    }

    BoxWithConstraints(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
            .drawTechnicalGrid(
                gridColor = MaterialTheme.colorScheme.outlineVariant,
                accentGlow = MaterialTheme.colorScheme.primary
            )
    ) {
        val isWideLayout = maxWidth >= 720.dp

        val mainContent: @Composable () -> Unit = {
            Scaffold(
                containerColor = androidx.compose.ui.graphics.Color.Transparent,
                contentWindowInsets = WindowInsets.safeDrawing,
                snackbarHost = { SnackbarHost(snackbarHostState) },
                topBar = {
                    TopAppBar(
                        colors = TopAppBarDefaults.topAppBarColors(
                            containerColor = MaterialTheme.colorScheme.surface.copy(alpha = 0.92f)
                        ),
                        navigationIcon = {
                            if (!isWideLayout) {
                                IconButton(
                                    onClick = { scope.launch { drawerState.open() } },
                                    modifier = Modifier.testTag("nav_drawer_open_btn")
                                ) {
                                    Icon(
                                        imageVector = Icons.Default.Menu,
                                        contentDescription = stringResource(R.string.cd_open_drawer),
                                        tint = MaterialTheme.colorScheme.primary
                                    )
                                }
                            }
                        },
                        title = {
                            Column {
                                Text(
                                    text = currentDestination.label,
                                    style = MaterialTheme.typography.titleLarge,
                                    color = MaterialTheme.colorScheme.onSurface
                                )
                                Text(
                                    text = "NFC-X ADVANCED • AUTHORIZED DIAGNOSTICS ONLY",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.primary
                                )
                            }
                        },
                        actions = {
                            StatusPill(
                                label = if (uiState.settings.readOnlySafeMode) "RO SAFE" else "WRITE ON",
                                color = if (uiState.settings.readOnlySafeMode) MaterialTheme.colorScheme.tertiary else AmberWarning,
                                modifier = Modifier.padding(end = 12.dp)
                            )
                        }
                    )
                },
                bottomBar = {
                    if (!isWideLayout) {
                        NavigationBar(
                            containerColor = MaterialTheme.colorScheme.surface.copy(alpha = 0.96f)
                        ) {
                            NfcXDestination.bottomBarDestinations.forEach { dest ->
                                val selected = currentDestination == dest
                                NavigationBarItem(
                                    selected = selected,
                                    onClick = { navigateTo(dest) },
                                    icon = {
                                        Icon(
                                            imageVector = if (selected) dest.selectedIcon else dest.unselectedIcon,
                                            contentDescription = dest.label
                                        )
                                    },
                                    label = { Text(dest.shortLabel, maxLines = 1) },
                                    modifier = Modifier.testTag("bottom_nav_${dest.routeId}")
                                )
                            }
                        }
                    }
                }
            ) { innerPadding ->
                Row(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(innerPadding)
                ) {
                    if (isWideLayout) {
                        NavigationRail(
                            containerColor = MaterialTheme.colorScheme.surface.copy(alpha = 0.94f),
                            modifier = Modifier
                                .fillMaxHeight()
                                .verticalScroll(rememberScrollState())
                        ) {
                            NfcXDestination.entries.forEach { dest ->
                                val selected = currentDestination == dest
                                NavigationRailItem(
                                    selected = selected,
                                    onClick = { navigateTo(dest) },
                                    icon = {
                                        Icon(
                                            imageVector = if (selected) dest.selectedIcon else dest.unselectedIcon,
                                            contentDescription = dest.label
                                        )
                                    },
                                    label = { Text(dest.shortLabel) },
                                    modifier = Modifier.testTag("rail_nav_${dest.routeId}")
                                )
                            }
                        }
                    }

                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxHeight()
                    ) {
                        NavHost(
                            navController = navController,
                            startDestination = NfcXRoute.Dashboard,
                            modifier = Modifier.fillMaxSize()
                        ) {
                            composable<NfcXRoute.Dashboard> {
                                DashboardScreen(
                                    uiState = uiState,
                                    onNavigate = ::navigateTo,
                                    onOpenNfcSettings = onOpenNfcSettings,
                                    onLoadQuickSimulation = { viewModel.loadSimulatedProfile("sim_ntag215_pwd") }
                                )
                            }
                            composable<NfcXRoute.Scanner> {
                                ScannerScreen(
                                    uiState = uiState,
                                    onToggleReadOnly = viewModel::toggleReadOnlySafeMode,
                                    onLoadSimulation = viewModel::loadSimulatedProfile,
                                    onNavigate = ::navigateTo,
                                    onOpenNfcSettings = onOpenNfcSettings
                                )
                            }
                            composable<NfcXRoute.TagExplorer> {
                                TagExplorerScreen(
                                    uiState = uiState,
                                    onSelectWriteMode = viewModel::selectWriteMode,
                                    onArmWriteAction = viewModel::armWriteOperation,
                                    onCancelPendingWrite = viewModel::cancelPendingWriteOperation,
                                    onToggleReadOnly = viewModel::toggleReadOnlySafeMode,
                                    onNavigate = ::navigateTo
                                )
                            }
                            composable<NfcXRoute.MemoryStudio> {
                                MemoryStudioScreen(
                                    uiState = uiState,
                                    onExport = { fmt -> viewModel.exportActiveReport(context, fmt) },
                                    onClearComparison = viewModel::clearComparison,
                                    onNavigate = ::navigateTo
                                )
                            }
                            composable<NfcXRoute.SecurityAnalyzer> {
                                SecurityAnalyzerScreen(
                                    uiState = uiState,
                                    onNavigate = ::navigateTo
                                )
                            }
                            composable<NfcXRoute.RecoveryAssistant> {
                                RecoveryAssistantScreen(
                                    uiState = uiState,
                                    onExportReport = { fmt -> viewModel.exportActiveReport(context, fmt) },
                                    onNavigate = ::navigateTo
                                )
                            }
                            composable<NfcXRoute.HardwareLab> {
                                HardwareLabScreen(
                                    uiState = uiState,
                                    onRefreshHardware = viewModel::refreshExternalHardware,
                                    onRequestUsbPermissions = onRequestUsbPermissions,
                                    onProbeReader = viewModel::probeExternalReader
                                )
                            }
                            composable<NfcXRoute.ProtocolLab> {
                                ProtocolLabScreen(
                                    uiState = uiState,
                                    apduEngine = apduEngine,
                                    onExecuteApdu = viewModel::executeSafeApdu,
                                    onClearApduLog = viewModel::clearApduLog
                                )
                            }
                            composable<NfcXRoute.History> {
                                HistoryScreen(
                                    uiState = uiState,
                                    onLoadItem = viewModel::loadReportFromHistory,
                                    onCompareItem = viewModel::setComparisonReportFromHistory,
                                    onDeleteItem = viewModel::deleteHistoryItem,
                                    onClearAll = viewModel::clearAllHistory,
                                    onRequestImportJson = onRequestImportJson,
                                    onNavigate = ::navigateTo
                                )
                            }
                            composable<NfcXRoute.Settings> {
                                SettingsScreen(
                                    uiState = uiState,
                                    onToggleReadOnly = viewModel::toggleReadOnlySafeMode,
                                    onToggleEncryptHistory = viewModel::toggleEncryptLocalHistory,
                                    onToggleMaskUid = viewModel::toggleMaskUidInExports,
                                    onToggleAutoSave = viewModel::toggleAutoSaveScans,
                                    onSelectRetentionDays = viewModel::setRetentionDays,
                                    onToggleDevSim = viewModel::toggleDeveloperSimulation,
                                    onRunRetentionCleanup = viewModel::purgeExpiredHistoryNow,
                                    onToggleLocalTelemetry = viewModel::toggleLocalTelemetry,
                                    onExportLocalTelemetry = { viewModel.exportLocalTelemetry(context) },
                                    onClearLocalTelemetry = viewModel::clearLocalTelemetryAndCrashes
                                )
                            }
                        }
                    }
                }
            }
        }

        if (isWideLayout) {
            mainContent()
        } else {
            ModalNavigationDrawer(
                drawerState = drawerState,
                drawerContent = {
                    ModalDrawerSheet(
                        drawerContainerColor = MaterialTheme.colorScheme.surface,
                        modifier = Modifier.width(290.dp)
                    ) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .verticalScroll(rememberScrollState())
                                .padding(16.dp)
                        ) {
                            Text(
                                text = "NFC-X ADVANCED",
                                style = MaterialTheme.typography.titleLarge,
                                color = MaterialTheme.colorScheme.primary
                            )
                            Text(
                                text = "Authorized Offline NFC Diagnostics",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Spacer(Modifier.height(12.dp))
                            HorizontalDivider(color = MaterialTheme.colorScheme.outline)
                            Spacer(Modifier.height(8.dp))
                            NfcXDestination.entries.forEach { dest ->
                                val selected = currentDestination == dest
                                NavigationDrawerItem(
                                    label = { Text(dest.label) },
                                    selected = selected,
                                    onClick = {
                                        scope.launch { drawerState.close() }
                                        navigateTo(dest)
                                    },
                                    icon = {
                                        Icon(
                                            imageVector = if (selected) dest.selectedIcon else dest.unselectedIcon,
                                            contentDescription = dest.label
                                        )
                                    },
                                    modifier = Modifier
                                        .padding(vertical = 2.dp)
                                        .testTag("drawer_nav_${dest.routeId}")
                                )
                            }
                        }
                    }
                },
                content = mainContent
            )
        }
    }
}
