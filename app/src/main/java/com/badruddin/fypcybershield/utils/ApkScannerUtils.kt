package com.badruddin.fypcybershield.utils

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileInputStream
import java.io.InputStream
import java.security.MessageDigest

/**
 * Utility class to interact with installed packages and compute file hashes.
 */
object ApkScannerUtils {

    /**
     * Retrieve all installed user (non-system) applications.
     * Requires the `QUERY_ALL_PACKAGES` permission in the Manifest for Android 11+ (API 30+).
     *
     * @param context Application context.
     * @return List of ApplicationInfo for user-installed apps.
     */
    fun getUserInstalledApps(context: Context): List<ApplicationInfo> {
        val pm = context.packageManager

        // Fetch installed packages using the modern API for Tiramisu+
        val installedApps = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getInstalledApplications(
                PackageManager.ApplicationInfoFlags.of(PackageManager.GET_META_DATA.toLong())
            )
        } else {
            pm.getInstalledApplications(PackageManager.GET_META_DATA)
        }

        // Filter out system applications to only scan user-installed third-party apps
        return installedApps.filter { appInfo ->
            val isSystemApp = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            val isUpdatedSystemApp = (appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
            
            !isSystemApp && !isUpdatedSystemApp
        }
    }

    /**
     * Highly optimized SHA-256 hash calculator for large files (like APKs).
     * Reads the file in 8KB chunks to prevent OutOfMemory (OOM) errors.
     * Runs strictly on the IO dispatcher.
     *
     * @param apkPath The absolute path to the APK file (e.g., from `ApplicationInfo.sourceDir`).
     * @return A 64-character lowercase hexadecimal SHA-256 string, or null if file not found/error.
     */
    suspend fun calculateSha256(apkPath: String): String? = withContext(Dispatchers.IO) {
        val file = File(apkPath)
        
        // Ensure file exists and can be read before proceeding
        if (!file.exists() || !file.canRead()) {
            return@withContext null
        }

        try {
            val digest = MessageDigest.getInstance("SHA-256")
            
            // Allocate an 8KB buffer (8192 bytes)
            // This is an optimal size to limit memory overhead while maintaining high I/O throughput.
            val buffer = ByteArray(8192)

            FileInputStream(file).use { fis ->
                var bytesRead: Int
                while (fis.read(buffer).also { bytesRead = it } != -1) {
                    digest.update(buffer, 0, bytesRead)
                }
            }

            // Convert the raw byte array output into a lowercased hex string
            val hashBytes = digest.digest()
            val hexString = StringBuilder(2 * hashBytes.size)
            
            for (byte in hashBytes) {
                // Apply a bitwise AND with 0xff to prevent negative numbers due to sign extension
                val hex = Integer.toHexString(0xff and byte.toInt())
                if (hex.length == 1) {
                    hexString.append('0') // Pad single digit hex values
                }
                hexString.append(hex)
            }
            
            return@withContext hexString.toString()
            
        } catch (e: Exception) {
            e.printStackTrace()
            return@withContext null
        }
    }

    /**
     * SHA-256 hash from an [InputStream] — used when the APK is accessed via a
     * content URI (e.g. from DownloadManager) rather than a plain file path.
     *
     * The caller is responsible for closing the stream; this function will NOT
     * close it. Typical usage:
     *   context.contentResolver.openInputStream(uri)?.use { calculateSha256FromStream(it) }
     *
     * @param inputStream Open, readable InputStream positioned at the start of the file.
     * @return 64-character lowercase hex SHA-256 string, or null on error.
     */
    suspend fun calculateSha256FromStream(inputStream: InputStream): String? =
        withContext(Dispatchers.IO) {
            try {
                val digest = MessageDigest.getInstance("SHA-256")
                val buffer = ByteArray(8192)
                var bytesRead: Int
                while (inputStream.read(buffer).also { bytesRead = it } != -1) {
                    digest.update(buffer, 0, bytesRead)
                }
                val hashBytes = digest.digest()
                val sb = StringBuilder(hashBytes.size * 2)
                for (b in hashBytes) {
                    val hex = Integer.toHexString(0xff and b.toInt())
                    if (hex.length == 1) sb.append('0')
                    sb.append(hex)
                }
                sb.toString()
            } catch (_: Exception) {
                null
            }
        }

    /**
     * Convenience wrapper: compute SHA-256 from a content [Uri] using [ContentResolver].
     * Internally calls [calculateSha256FromStream].
     *
     * @param context   Application context (to access ContentResolver).
     * @param uri       Content URI pointing to the APK file.
     * @return 64-character lowercase hex SHA-256 string, or null if the URI cannot be opened.
     */
    suspend fun calculateSha256FromUri(context: Context, uri: Uri): String? =
        withContext(Dispatchers.IO) {
            try {
                context.contentResolver.openInputStream(uri)?.use { stream ->
                    calculateSha256FromStream(stream)
                }
            } catch (_: Exception) {
                null
            }
        }

    /**
     * Extract the list of permissions declared in an APK file's AndroidManifest.xml.
     * Works on both installed apps and raw APK files on disk.
     *
     * @param context   Application context.
     * @param apkPath   Absolute path to the APK file (from [ApplicationInfo.sourceDir] or Downloads).
     * @return Sorted list of permission strings (e.g. "android.permission.CAMERA"), empty if unreadable.
     */
    fun getApkPermissions(context: Context, apkPath: String): List<String> {
        return try {
            val pm = context.packageManager
            val info = pm.getPackageArchiveInfo(apkPath, PackageManager.GET_PERMISSIONS)
            info?.requestedPermissions?.toList()?.sorted() ?: emptyList()
        } catch (_: Exception) {
            emptyList()
        }
    }

    /**
     * Extract the list of permissions for an already-installed package by name.
     *
     * @param context     Application context.
     * @param packageName Android package name (e.g. "com.whatsapp").
     * @return Sorted list of declared permission strings, empty if not found.
     */
    fun getInstalledAppPermissions(context: Context, packageName: String): List<String> {
        return try {
            val pm = context.packageManager
            val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(
                    packageName,
                    PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong())
                )
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(packageName, PackageManager.GET_PERMISSIONS)
            }
            info.requestedPermissions?.toList()?.sorted() ?: emptyList()
        } catch (_: Exception) {
            emptyList()
        }
    }

    /**
     * Retrieves the primary digital signature (certificate) of an installed app
     * and computes its SHA-256 hash. Used to detect repackaged or tampered apps.
     *
     * @param context Application context.
     * @param packageName The Android package name (e.g., "com.whatsapp").
     * @return The 64-character lowercase SHA-256 hash of the app's signing certificate,
     *         or null if the package cannot be found or an error occurs.
     */
    fun getAppSignatureSha256(context: Context, packageName: String): String? {
        try {
            val pm = context.packageManager
            
            // Retrieve package signatures using the appropriate API level
            val signatures = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                // API 28+ (Pie) modern approach
                val packageInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    pm.getPackageInfo(
                        packageName,
                        PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong())
                    )
                } else {
                    @Suppress("DEPRECATION")
                    pm.getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES)
                }
                
                val signingInfo = packageInfo.signingInfo ?: return null
                
                if (signingInfo.hasMultipleSigners()) {
                    signingInfo.apkContentsSigners
                } else {
                    signingInfo.signingCertificateHistory
                }
            } else {
                // Legacy approach for API 26-27
                @Suppress("DEPRECATION")
                val packageInfo = pm.getPackageInfo(packageName, PackageManager.GET_SIGNATURES)
                @Suppress("DEPRECATION")
                packageInfo.signatures
            }

            // Ensure the package has at least one signature attached
            if (signatures.isNullOrEmpty()) {
                return null
            }

            // The primary signature is typically the first one in the array
            val primarySignature = signatures[0].toByteArray()
            
            // Hash the signature bytes using SHA-256 to produce a comparable string
            val digest = MessageDigest.getInstance("SHA-256")
            val hashBytes = digest.digest(primarySignature)
            
            // Convert to lowercase hex
            return hashBytes.joinToString("") { "%02x".format(it) }
            
        } catch (e: PackageManager.NameNotFoundException) {
            return null // App is not installed
        } catch (e: Exception) {
            e.printStackTrace()
            return null
        }
    }

    /**
     * Verifies if an installed application's digital signature matches a known, legitimate
     * developer signature. If the signatures do not match, the app has likely been tampered
     * with or repackaged by a malicious actor.
     *
     * @param context Application context.
     * @param packageName The Android package name to verify.
     * @param expectedSha256Hash The known legitimate SHA-256 certificate hash (lowercase or uppercase).
     * @return True if the signatures match perfectly (legitimate), false if they mismatch or the app is not found.
     */
    fun verifyAppSignature(
        context: Context, 
        packageName: String, 
        expectedSha256Hash: String
    ): Boolean {
        val actualHash = getAppSignatureSha256(context, packageName) ?: return false
        
        // Use equals(ignoreCase = true) to prevent issues with casing differences in hash strings
        return actualHash.equals(expectedSha256Hash, ignoreCase = true)
    }
}
