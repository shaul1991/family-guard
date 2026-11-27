package org.familyguard.app.receiver

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import org.familyguard.app.FamilyGuardApp
import org.familyguard.app.model.PolicyDecision
import org.familyguard.app.ui.BlockOverlayActivity

/**
 * Inspects newly installed or updated apps within milliseconds of installation
 * by checking their signing certificate SHA-256 against the TrustRegistry.
 */
class PackageInstallReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action ?: return
        if (action != Intent.ACTION_PACKAGE_ADDED && action != Intent.ACTION_PACKAGE_REPLACED) return

        val pkg = intent.data?.schemeSpecificPart ?: return
        val app = context.applicationContext as FamilyGuardApp
        val decision = app.policyEngine.evaluateApp(pkg)

        if (decision !is PolicyDecision.Allow) {
            val reason = when (decision) {
                is PolicyDecision.BlockImmediately -> decision.reason
                is PolicyDecision.RequireApproval -> decision.reason
                PolicyDecision.Allow -> return
            }
            val blockIntent = Intent(context, BlockOverlayActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
                putExtra(BlockOverlayActivity.EXTRA_TARGET_PACKAGE, pkg)
                putExtra(BlockOverlayActivity.EXTRA_REASON, reason)
            }
            context.startActivity(blockIntent)
        }
    }
}
