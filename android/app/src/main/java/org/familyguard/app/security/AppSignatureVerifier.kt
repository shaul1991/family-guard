package org.familyguard.app.security

import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import org.familyguard.app.model.InstalledAppFingerprint
import java.security.MessageDigest

/**
 * Extracts official signing certificate SHA-256 fingerprints and install source
 * from installed Android packages using PackageManager.
 */
class AppSignatureVerifier(
    private val packageManager: PackageManager
) {
    fun inspect(packageName: String): InstalledAppFingerprint? {
        return try {
            val pkgInfo = getPackageInfoWithSigners(packageName)
            val appInfo = pkgInfo.applicationInfo
            val isSystem = appInfo != null && (
                (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0 ||
                    (appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
                )
            val label = appInfo?.loadLabel(packageManager)?.toString() ?: packageName
            val certs = extractSha256Fingerprints(pkgInfo)
            val installer = extractInstallerPackage(packageName)

            InstalledAppFingerprint(
                packageName = packageName,
                appLabel = label,
                isSystemApp = isSystem,
                certSha256List = certs,
                installerPackage = installer
            )
        } catch (_: PackageManager.NameNotFoundException) {
            null
        }
    }

    private fun getPackageInfoWithSigners(packageName: String): PackageInfo {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            packageManager.getPackageInfo(
                packageName,
                PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong())
            )
        } else {
            @Suppress("DEPRECATION")
            packageManager.getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES)
        }
    }

    private fun extractSha256Fingerprints(pkgInfo: PackageInfo): List<String> {
        val signingInfo = pkgInfo.signingInfo ?: return emptyList()
        val signatures = if (signingInfo.hasMultipleSigners()) {
            signingInfo.apkContentsSigners
        } else {
            signingInfo.signingCertificateHistory
        } ?: return emptyList()

        val md = MessageDigest.getInstance("SHA-256")
        return signatures.map { sig ->
            val digest = md.digest(sig.toByteArray())
            digest.joinToString(":") { byte -> "%02X".format(byte) }
        }.distinct()
    }

    private fun extractInstallerPackage(packageName: String): String? {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                packageManager.getInstallSourceInfo(packageName).installingPackageName
            } else {
                @Suppress("DEPRECATION")
                packageManager.getInstallerPackageName(packageName)
            }
        } catch (_: Exception) {
            null
        }
    }

    fun isOfficialStoreInstaller(installerPackage: String?): Boolean {
        return installerPackage in setOf(
            "com.android.vending", // Google Play Store
            "com.sec.android.app.samsungapps" // Galaxy Store
        )
    }
}
