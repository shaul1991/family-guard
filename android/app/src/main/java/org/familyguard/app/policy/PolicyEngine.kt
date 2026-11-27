package org.familyguard.app.policy

import android.content.Context
import android.content.pm.ApplicationInfo
import kotlinx.serialization.json.Json
import org.familyguard.app.model.AppTier
import org.familyguard.app.model.FamilyAllowedApp
import org.familyguard.app.model.InstalledAppFingerprint
import org.familyguard.app.model.LocalPolicy
import org.familyguard.app.model.PolicyDecision
import org.familyguard.app.model.RegistryAppEntry
import org.familyguard.app.model.SensitiveRule
import org.familyguard.app.model.Severity
import org.familyguard.app.model.TrustRegistry
import org.familyguard.app.security.AppSignatureVerifier
import org.familyguard.app.storage.LocalPolicyStore
import java.util.concurrent.ConcurrentHashMap

class PolicyEngine(
    private val context: Context,
    private val verifier: AppSignatureVerifier,
    private val store: LocalPolicyStore
) {
    private val json = Json { ignoreUnknownKeys = true }
    private val tempApprovals = ConcurrentHashMap<String, Long>()

    @Volatile
    var registry: TrustRegistry? = null
        private set

    @Volatile
    var localPolicy: LocalPolicy = store.loadPolicy()
        private set

    private val ownPackageName: String = context.packageName

    fun loadRegistryJson(rawJson: String) {
        registry = json.decodeFromString<TrustRegistry>(rawJson)
    }

    fun grantTemporaryApproval(targetKey: String, durationMs: Long = 5 * 60 * 1000L) {
        tempApprovals[targetKey] = System.currentTimeMillis() + durationMs
    }

    fun isTemporarilyApproved(targetKey: String): Boolean {
        val exp = tempApprovals[targetKey] ?: return false
        if (System.currentTimeMillis() > exp) {
            tempApprovals.remove(targetKey)
            return false
        }
        return true
    }

    fun addFamilyAllowedApp(fingerprint: InstalledAppFingerprint) {
        val primaryCert = fingerprint.certSha256List.firstOrNull() ?: return
        val updated = localPolicy.familyAllowlist
            .filterNot { it.packageName == fingerprint.packageName } +
            FamilyAllowedApp(
                packageName = fingerprint.packageName,
                certSha256 = primaryCert,
                addedAtEpochMs = System.currentTimeMillis()
            )
        localPolicy = localPolicy.copy(familyAllowlist = updated)
        store.savePolicy(localPolicy)
    }

    /**
     * Onboarding helper: snapshots all currently installed non-system, non-blocked apps
     * into the family allowlist with their current signing SHA-256 pinned.
     */
    fun snapshotInstalledNormalApps(): Int {
        val pm = context.packageManager
        val installed = pm.getInstalledApplications(0)
        var added = 0
        val newEntries = localPolicy.familyAllowlist.toMutableList()
        val blockedPkgs = registry?.apps
            ?.filter { it.tier == AppTier.blocked }
            ?.map { it.packageName }
            ?.toSet()
            ?: emptySet()

        for (appInfo in installed) {
            val pkg = appInfo.packageName
            if (pkg == ownPackageName || pkg in blockedPkgs) continue
            val isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0 ||
                (appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
            if (isSystem) continue

            val fp = verifier.inspect(pkg) ?: continue
            val cert = fp.certSha256List.firstOrNull() ?: continue
            if (newEntries.none { it.packageName == pkg }) {
                newEntries.add(
                    FamilyAllowedApp(
                        packageName = pkg,
                        certSha256 = cert,
                        addedAtEpochMs = System.currentTimeMillis()
                    )
                )
                added++
            }
        }
        localPolicy = localPolicy.copy(familyAllowlist = newEntries)
        store.savePolicy(localPolicy)
        return added
    }

    fun evaluateApp(packageName: String): PolicyDecision {
        if (packageName == ownPackageName) return PolicyDecision.Allow
        if (isTemporarilyApproved("pkg:$packageName")) return PolicyDecision.Allow

        val fp = verifier.inspect(packageName) ?: return PolicyDecision.Allow
        if (fp.isSystemApp) return PolicyDecision.Allow

        val entry: RegistryAppEntry? = registry?.apps?.firstOrNull { it.packageName == packageName }

        if (entry != null) {
            return when (entry.tier) {
                AppTier.blocked -> PolicyDecision.BlockImmediately(
                    reason = "보이스피싱 고위험 차단 앱입니다 (${entry.displayName}): ${entry.reason ?: "원격제어/위험 앱"}",
                    severity = Severity.CRITICAL,
                    fingerprint = fp
                )

                AppTier.caution -> PolicyDecision.RequireApproval(
                    reason = "주의 대상 앱입니다 (${entry.displayName}): 보호자 확인이 필요합니다.",
                    severity = Severity.HIGH,
                    fingerprint = fp
                )

                AppTier.trusted -> {
                    val certMatched = entry.certSha256.isNotEmpty() &&
                        fp.certSha256List.any { it in entry.certSha256 }
                    if (certMatched) {
                        PolicyDecision.Allow
                    } else {
                        PolicyDecision.BlockImmediately(
                            reason = "공식 앱과 서명(SHA-256)이 일치하지 않습니다. 위조 피싱 앱이 의심됩니다.",
                            severity = Severity.CRITICAL,
                            fingerprint = fp
                        )
                    }
                }
            }
        }

        val familyEntry = localPolicy.familyAllowlist.firstOrNull { it.packageName == packageName }
        if (familyEntry != null) {
            return if (fp.certSha256List.contains(familyEntry.certSha256)) {
                PolicyDecision.Allow
            } else {
                PolicyDecision.BlockImmediately(
                    reason = "가족 허용 앱과 서명이 달라졌습니다. 변조가 의심됩니다.",
                    severity = Severity.CRITICAL,
                    fingerprint = fp
                )
            }
        }

        val sideloadNote = if (!verifier.isOfficialStoreInstaller(fp.installerPackage)) {
            " (출처 불명 APK 직접 설치)"
        } else {
            ""
        }
        return PolicyDecision.RequireApproval(
            reason = "신뢰 목록에 없는 미등록 앱입니다$sideloadNote: ${fp.appLabel}",
            severity = if (sideloadNote.isNotEmpty()) Severity.CRITICAL else Severity.HIGH,
            fingerprint = fp
        )
    }

    fun evaluateSensitiveScreen(packageName: String, visibleTexts: List<String>): PolicyDecision {
        if (packageName == "com.android.settings" &&
            visibleTexts.any { it.contains("가족 지킴이") || it.contains(ownPackageName) } &&
            visibleTexts.any {
                it.contains("강제 중지") || it.contains("삭제") ||
                    it.contains("사용 안 함") || it.contains("접근성")
            }
        ) {
            if (!isTemporarilyApproved("rule:self_tamper")) {
                return PolicyDecision.BlockImmediately(
                    reason = "보호 앱을 끄거나 삭제하려는 시도가 감지되었습니다.",
                    severity = Severity.CRITICAL,
                    ruleId = "self_tamper"
                )
            }
        }

        val rules: List<SensitiveRule> = registry?.sensitiveRules ?: emptyList()
        for (rule in rules) {
            if (packageName !in rule.packageNames) continue
            val matched = rule.matchKeywords.any { kw ->
                visibleTexts.any { txt -> txt.contains(kw, ignoreCase = true) }
            }
            if (matched && !isTemporarilyApproved("rule:${rule.id}")) {
                return if (rule.action == "block_immediately") {
                    PolicyDecision.BlockImmediately(
                        reason = "위험 설정 변경 시도 감지 (${rule.id})",
                        severity = Severity.CRITICAL,
                        ruleId = rule.id
                    )
                } else {
                    PolicyDecision.RequireApproval(
                        reason = "고위험 보안 설정 화면 진입 감지 (${rule.id})",
                        severity = Severity.HIGH,
                        ruleId = rule.id
                    )
                }
            }
        }
        return PolicyDecision.Allow
    }
}
