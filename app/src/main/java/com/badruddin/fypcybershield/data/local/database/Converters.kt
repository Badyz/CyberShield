package com.badruddin.fypcybershield.data.local.database

import androidx.room.TypeConverter

class Converters {
    @TypeConverter
    fun fromPermissionsList(permissions: List<String>): String {
        // Turns ["CAMERA", "SEND_SMS"] into "CAMERA,SEND_SMS"
        return permissions.joinToString(separator = ",")
    }

    @TypeConverter
    fun toPermissionsList(data: String): List<String> {
        // Turns the string back into a List when loading the UI
        if (data.isBlank()) return emptyList()
        return data.split(",")
    }
}