package org.familyguard.app.service

import android.accessibilityservice.AccessibilityService
import android.content.Intent
import android.os.Handler
import android.os.Looper
import android.util.Log
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import org.familyguard.app.FamilyGuardApp
import org.familyguard.app.model.PolicyDecision
import org.familyguard.app.model.Severity
import org.familyguard.app.notify.ApprovalRequest
import org.familyguard.app.ui.BlockOverlayActivity
import java.util.UUID

/**
 * Monitors foreground app launches and sensitive security settings screens
 * (Samsung Auto Blocker, Accessibility, Device Admin, PackageInstaller, self-tamper).
 */
class GuardAccessibilityService : AccessibilityService() {

    private val mainHandler = Handler(Looper.getMainLooper())
    private var lastHandledPackage: String? = null
    private var lastHandledAtMs: Long = 0L
    private var lastBlockAtMs: Long = 0L

    override fun onServiceConnected() {
        super.onServiceConnected()
        Log.i("FamilyGuard", "GuardAccessibilityService connected and active")
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        if (event == null) return
        val pkg = event.packageName?.toString() ?: return
        if (pkg == packageName) return

        val now = System.currentTimeMillis()
        // Cooldown prevents consecutive accessibility events from pushing BlockOverlayActivity behind Home
        if (now - lastBlockAtMs < 1500L) return

        val app = application as FamilyGuardApp
        val engine = app.policyEngine

        // 1. Sensitive settings & installer screens
        val texts = collectVisibleTexts(rootInActiveWindow)
        val screenDecision = engine.evaluateSensitiveScreen(pkg, texts)
        if (screenDecision !is PolicyDecision.Allow) {
            Log.w("FamilyGuard", "BLOCKED sensitive screen pkg=$pkg decision=$screenDecision")
            enforceBlock(pkg, screenDecision)
            return
        }

        // 2. Newly launched / foreground app evaluation
        if (event.eventType == AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED) {
            if (pkg == lastHandledPackage && now - lastHandledAtMs < 1500L) return
            lastHandledPackage = pkg
            lastHandledAtMs = now

            val appDecision = engine.evaluateApp(pkg)
            if (appDecision !is PolicyDecision.Allow) {
                Log.w("FamilyGuard", "BLOCKED app launch pkg=$pkg decision=$appDecision")
                enforceBlock(pkg, appDecision)
            }
        }
    }

    override fun onInterrupt() {
        Log.w("FamilyGuard", "GuardAccessibilityService interrupted")
    }

    private fun enforceBlock(targetPackage: String, decision: PolicyDecision) {
        lastBlockAtMs = System.currentTimeMillis()
        val (reason, severity, targetKey) = when (decision) {
            is PolicyDecision.BlockImmediately -> Triple(
                decision.reason,
                decision.severity,
                decision.ruleId?.let { "rule:$it" } ?: "pkg:$targetPackage"
            )
            is PolicyDecision.RequireApproval -> Triple(
                decision.reason,
                decision.severity,
                decision.ruleId?.let { "rule:$it" } ?: "pkg:$targetPackage"
            )
            PolicyDecision.Allow -> return
        }

        val app = application as FamilyGuardApp
        app.sendGuardianApprovalRequest(
            ApprovalRequest(
                requestId = UUID.randomUUID().toString(),
                deviceLabel = app.policyEngine.localPolicy.deviceLabel,
                title = targetPackage,
                detail = reason,
                targetKey = targetKey,
                severity = severity
            )
        )

        // 1) Escape sensitive/blocked screen to Home first
        performGlobalAction(GLOBAL_ACTION_HOME)

        // 2) Launch BlockOverlayActivity after Home transition settles (~300ms)
        mainHandler.postDelayed({
            val intent = Intent(this, BlockOverlayActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
                putExtra(BlockOverlayActivity.EXTRA_TARGET_PACKAGE, targetPackage)
                putExtra(BlockOverlayActivity.EXTRA_TARGET_KEY, targetKey)
                putExtra(BlockOverlayActivity.EXTRA_REASON, reason)
            }
            startActivity(intent)
        }, 300L)
    }

    private fun collectVisibleTexts(root: AccessibilityNodeInfo?, limit: Int = 60): List<String> {
        if (root == null) return emptyList()
        val out = ArrayList<String>(limit)
        val queue = ArrayDeque<AccessibilityNodeInfo>()
        queue.add(root)
        while (queue.isNotEmpty() && out.size < limit) {
            val node = queue.removeFirst()
            node.text?.toString()?.takeIf { it.isNotBlank() }?.let { out.add(it) }
            node.contentDescription?.toString()?.takeIf { it.isNotBlank() }?.let { out.add(it) }
            for (i in 0 until node.childCount) {
                node.getChild(i)?.let { queue.add(it) }
            }
        }
        return out
    }
}
