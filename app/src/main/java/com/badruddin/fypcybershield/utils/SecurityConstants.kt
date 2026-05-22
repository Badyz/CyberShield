package com.badruddin.fypcybershield.utils

object SecurityConstants {
    val DANGEROUS_PERMISSIONS = setOf(
        "android.permission.SEND_SMS",
        "android.permission.CAMERA",
        "android.permission.RECORD_AUDIO",
        "android.permission.READ_CONTACTS",
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.READ_SMS"
    )
}