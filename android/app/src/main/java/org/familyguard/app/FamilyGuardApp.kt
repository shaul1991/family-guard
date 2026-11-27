package org.familyguard.app

import android.app.Application
import android.util.Log
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import org.familyguard.app.notify.ApprovalRequest
import org.familyguard.app.notify.GuardianAction
import org.familyguard.app.notify.TelegramApprovalClient
import org.familyguard.app.policy.PolicyEngine
import org.familyguard.app.security.AppSignatureVerifier
import org.familyguard.app.storage.LocalPolicyStore

class FamilyGuardApp : Application() {
    lateinit var signatureVerifier: AppSignatureVerifier
        private set
    lateinit var policyStore: LocalPolicyStore
        private set
    lateinit var policyEngine: PolicyEngine
        private set

    private val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var pollingJob: Job? = null

    override fun onCreate() {
        super.onCreate()
        signatureVerifier = AppSignatureVerifier(packageManager)
        policyStore = LocalPolicyStore(this)
        policyEngine = PolicyEngine(this, signatureVerifier, policyStore)
        runCatching {
            val raw = assets.open("registry.json").bufferedReader().use { it.readText() }
            policyEngine.loadRegistryJson(raw)
            val reg = policyEngine.registry
            Log.i(
                "FamilyGuard",
                "Loaded registry rev=${reg?.revision}, apps=${reg?.apps?.size}, rules=${reg?.sensitiveRules?.size}"
            )
        }.onFailure { err ->
            Log.e("FamilyGuard", "Failed to load bundled registry.json", err)
        }
        restartTelegramPollingIfConfigured()
    }

    fun sendGuardianApprovalRequest(request: ApprovalRequest) {
        val token = policyStore.getTelegramToken()
        val chatId = policyStore.getTelegramChatId()
        if (token.isBlank() || chatId.isBlank()) {
            Log.i("FamilyGuard", "Telegram not configured; skipping remote alert for ${request.targetKey}")
            return
        }
        val client = TelegramApprovalClient(token, chatId)
        appScope.launch {
            client.sendRequest(request).onSuccess {
                Log.i("FamilyGuard", "Telegram approval request sent: ${request.targetKey}")
            }.onFailure { err ->
                Log.e("FamilyGuard", "Telegram send failed: ${err.message}")
            }
        }
    }

    fun restartTelegramPollingIfConfigured() {
        pollingJob?.cancel()
        val token = policyStore.getTelegramToken()
        val chatId = policyStore.getTelegramChatId()
        if (token.isBlank() || chatId.isBlank()) return

        val client = TelegramApprovalClient(token, chatId)
        pollingJob = appScope.launch {
            Log.i("FamilyGuard", "Started Telegram approval callback polling")
            while (isActive) {
                val callbacks = client.pollOnce()
                for (cb in callbacks) {
                    when (cb.action) {
                        GuardianAction.ALLOW_TEMP_5M -> {
                            policyEngine.grantTemporaryApproval(cb.targetKey, 5 * 60 * 1000L)
                            client.answerCallback(cb.callbackQueryId, "5분간 허용되었습니다.")
                            Log.i("FamilyGuard", "Guardian granted 5m approval: ${cb.targetKey}")
                        }
                        GuardianAction.ALLOW_PERMANENT -> {
                            if (cb.targetKey.startsWith("pkg:")) {
                                val pkg = cb.targetKey.removePrefix("pkg:")
                                signatureVerifier.inspect(pkg)?.let { policyEngine.addFamilyAllowedApp(it) }
                                client.answerCallback(cb.callbackQueryId, "가족 허용 목록에 영구 추가되었습니다.")
                                Log.i("FamilyGuard", "Guardian permanently allowed: $pkg")
                            }
                        }
                        GuardianAction.BLOCK -> {
                            client.answerCallback(cb.callbackQueryId, "차단 상태를 유지합니다.")
                            Log.i("FamilyGuard", "Guardian confirmed block: ${cb.targetKey}")
                        }
                    }
                }
                delay(1500L)
            }
        }
    }
}
