package org.familyguard.app.model

import kotlinx.serialization.Serializable

@Serializable
data class TrustRegistry(
    val schemaVersion: String,
    val revision: String,
    val generatedAt: String,
    val apps: List<RegistryAppEntry>,
    val sensitiveRules: List<SensitiveRule> = emptyList()
)

@Serializable
data class RegistryAppEntry(
    val packageName: String,
    val displayName: String,
    val tier: AppTier,
    val category: String,
    val certSha256: List<String> = emptyList(),
    val sourceDomain: String? = null,
    val riskTags: List<String> = emptyList(),
    val reason: String? = null,
    val verifiedAt: String? = null
)

@Serializable
enum class AppTier {
    trusted,
    caution,
    blocked
}

@Serializable
data class SensitiveRule(
    val id: String,
    val vendor: String,
    val packageNames: List<String>,
    val matchKeywords: List<String>,
    val action: String
)

@Serializable
data class FamilyAllowedApp(
    val packageName: String,
    val certSha256: String,
    val addedAtEpochMs: Long
)

@Serializable
data class LocalPolicy(
    val deviceLabel: String = "부모님 갤럭시",
    val familyAllowlist: List<FamilyAllowedApp> = emptyList(),
    val emergencyPinSha256: String? = null
)

data class InstalledAppFingerprint(
    val packageName: String,
    val appLabel: String,
    val isSystemApp: Boolean,
    val certSha256List: List<String>,
    val installerPackage: String?
)

sealed class PolicyDecision {
    data object Allow : PolicyDecision()
    data class RequireApproval(
        val reason: String,
        val severity: Severity,
        val fingerprint: InstalledAppFingerprint? = null,
        val ruleId: String? = null
    ) : PolicyDecision()

    data class BlockImmediately(
        val reason: String,
        val severity: Severity,
        val fingerprint: InstalledAppFingerprint? = null,
        val ruleId: String? = null
    ) : PolicyDecision()
}

enum class Severity {
    NORMAL,
    HIGH,
    CRITICAL
}
