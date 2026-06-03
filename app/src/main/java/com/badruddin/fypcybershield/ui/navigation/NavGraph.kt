package com.badruddin.fypcybershield.ui.navigation

import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.Language
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.NavHostController
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import com.badruddin.fypcybershield.ui.screen.dashboard.DashboardScreen
import com.badruddin.fypcybershield.ui.screen.history.ScanHistoryScreen
import com.badruddin.fypcybershield.ui.screen.settings.SettingsScreen
import com.badruddin.fypcybershield.ui.screen.urlscanner.UrlScannerScreen
import com.badruddin.fypcybershield.ui.screen.whitelist.WhitelistScreen
import com.badruddin.fypcybershield.ui.theme.CyberBackground
import com.badruddin.fypcybershield.ui.theme.CyberCyan
import com.badruddin.fypcybershield.ui.theme.CyberSurface
import com.badruddin.fypcybershield.ui.theme.CyberTextMuted

// ─────────────────────────────────────────────────────────────────────────────
// Screen routes — sealed for type-safety
// ─────────────────────────────────────────────────────────────────────────────

sealed class Screen(val route: String) {
    data object Dashboard  : Screen("dashboard")
    data object History    : Screen("history")
    data object Whitelist  : Screen("whitelist")
    data object UrlScanner : Screen("url_scanner")
    data object Settings   : Screen("settings")
}

// ─────────────────────────────────────────────────────────────────────────────
// Bottom navigation items descriptor
// ─────────────────────────────────────────────────────────────────────────────

private data class BottomNavItem(
    val screen: Screen,
    val label: String,
    val icon: ImageVector
)

private val bottomNavItems = listOf(
    BottomNavItem(Screen.Dashboard,  "Shield",   Icons.Rounded.Shield),
    BottomNavItem(Screen.History,    "History",  Icons.Rounded.History),
    BottomNavItem(Screen.Whitelist,  "Whitelist",Icons.Rounded.VerifiedUser),
    BottomNavItem(Screen.UrlScanner, "URL Scan", Icons.Rounded.Language),
    BottomNavItem(Screen.Settings,   "Settings", Icons.Rounded.Settings)
)

// ─────────────────────────────────────────────────────────────────────────────
// NavGraph — root composable wired with Scaffold + bottom nav
// ─────────────────────────────────────────────────────────────────���───────────

@Composable
fun NavGraph(navController: NavHostController) {
    val navBackStackEntry by navController.currentBackStackEntryAsState()
    val currentRoute      = navBackStackEntry?.destination?.route

    Scaffold(
        containerColor = CyberBackground,
        bottomBar = {
            CyberBottomNav(
                currentRoute = currentRoute,
                onItemClick  = { item ->
                    navController.navigate(item.screen.route) {
                        // Pop up to the start destination so the back-stack
                        // doesn't grow unboundedly on repeated tab taps
                        popUpTo(navController.graph.findStartDestination().id) {
                            saveState = true
                        }
                        launchSingleTop = true
                        restoreState    = true
                    }
                }
            )
        }
    ) { innerPadding ->
        NavHost(
            navController    = navController,
            startDestination = Screen.Dashboard.route,
            modifier         = Modifier.padding(innerPadding)
        ) {
            composable(Screen.Dashboard.route) {
                DashboardScreen(
                    onNavigateToHistory  = {
                        navController.navigate(Screen.History.route) {
                            popUpTo(navController.graph.findStartDestination().id) { saveState = true }
                            launchSingleTop = true
                            restoreState    = true
                        }
                    },
                    onNavigateToSettings = {
                        navController.navigate(Screen.Settings.route) {
                            popUpTo(navController.graph.findStartDestination().id) { saveState = true }
                            launchSingleTop = true
                            restoreState    = true
                        }
                    }
                )
            }

            composable(Screen.History.route) {
                ScanHistoryScreen()
            }

            composable(Screen.Whitelist.route) {
                WhitelistScreen()
            }

            composable(Screen.UrlScanner.route) {
                UrlScannerScreen()
            }

            composable(Screen.Settings.route) {
                SettingsScreen()
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Bottom navigation bar
// ─────────────────────────────────────────────────────────────────────────────

@Composable
private fun CyberBottomNav(
    currentRoute: String?,
    onItemClick: (BottomNavItem) -> Unit
) {
    NavigationBar(
        containerColor = CyberSurface,
        tonalElevation = 0.dp
    ) {
        bottomNavItems.forEach { item ->
            val selected = currentRoute == item.screen.route

            NavigationBarItem(
                selected = selected,
                onClick  = { onItemClick(item) },
                icon = {
                    Icon(
                        imageVector        = item.icon,
                        contentDescription = item.label,
                        modifier           = Modifier.size(20.dp)
                    )
                },
                label = {
                    Text(
                        text       = item.label,
                        fontSize   = 9.sp,
                        fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal
                    )
                },
                colors = NavigationBarItemDefaults.colors(
                    selectedIconColor   = CyberCyan,
                    selectedTextColor   = CyberCyan,
                    indicatorColor      = CyberCyan.copy(alpha = 0.15f),
                    unselectedIconColor = CyberTextMuted,
                    unselectedTextColor = CyberTextMuted
                )
            )
        }
    }
}
