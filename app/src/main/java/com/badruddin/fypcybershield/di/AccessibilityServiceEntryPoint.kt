package com.badruddin.fypcybershield.di

import com.badruddin.fypcybershield.data.remote.api.CyberShieldApiService
import dagger.hilt.EntryPoint
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent

/**
 * Hilt entry point for [com.badruddin.fypcybershield.service.CyberShieldAccessibilityService].
 *
 * AccessibilityService is created by the Android system, not via an Activity or
 * Fragment context, so we cannot use @AndroidEntryPoint directly.
 * Instead, the service calls:
 *   EntryPointAccessors.fromApplication(applicationContext, AccessibilityServiceEntryPoint::class.java)
 *
 * This is the recommended Hilt pattern for non-Activity/Service components that
 * are initialised by the Android OS before the Hilt component graph is ready.
 */
@EntryPoint
@InstallIn(SingletonComponent::class)
interface AccessibilityServiceEntryPoint {
    fun cyberShieldApiService(): CyberShieldApiService
}
