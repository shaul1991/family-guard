package org.familyguard.app.notify

import org.familyguard.app.model.Severity

data class ApprovalRequest(
    val requestId: String,
    val deviceLabel: String,
    val title: String,
    val detail: String,
    val targetKey: String,
    val severity: Severity
)

enum class GuardianAction {
    ALLOW_TEMP_5M,
    ALLOW_PERMANENT,
    BLOCK
}

interface ApprovalChannel {
    suspend fun sendRequest(request: ApprovalRequest): Result<Unit>
}
