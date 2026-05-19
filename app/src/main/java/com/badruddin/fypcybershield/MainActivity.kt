package com.badruddin.fypcybershield

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.navigation.compose.rememberNavController
import com.badruddin.fypcybershield.ui.navigation.NavGraph
import com.badruddin.fypcybershield.ui.theme.FYPCyberShieldTheme
import dagger.hilt.android.AndroidEntryPoint

/**
 * Single-Activity entry point.
 * @AndroidEntryPoint enables Hilt injection for the activity and all
 * Composables that call hiltViewModel() within it.
 */
@AndroidEntryPoint
class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            FYPCyberShieldTheme {
                val navController = rememberNavController()
                NavGraph(navController = navController)
            }
        }
    }
}
