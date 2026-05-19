package com.badruddin.fypcybershield

import android.app.Application
import dagger.hilt.android.HiltAndroidApp

/**
 * Application class required by Hilt.
 * Must be declared in AndroidManifest.xml via android:name=".CyberShieldApp"
 */
@HiltAndroidApp
class CyberShieldApp : Application()
