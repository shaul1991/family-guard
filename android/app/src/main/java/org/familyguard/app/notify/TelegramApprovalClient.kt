package org.familyguard.app.notify

import android.util.Log
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.util.concurrent.TimeUnit

data class GuardianCallback(
    val callbackQueryId: String,
    val action: GuardianAction,
    val targetKey: String
)

/**
 * Zero-server MVP guardian notification client using Telegram Bot API
 * (sendMessage + getUpdates long polling for inline keyboard responses).
 */
class TelegramApprovalClient(
    private val botToken: String,
    private val chatId: String,
    private val httpClient: OkHttpClient = OkHttpClient.Builder()
        .readTimeout(35, TimeUnit.SECONDS)
        .connectTimeout(10, TimeUnit.SECONDS)
        .build()
) : ApprovalChannel {

    private val json = Json { ignoreUnknownKeys = true }

    @Volatile
    private var lastUpdateId: Long = 0L

    override suspend fun sendRequest(request: ApprovalRequest): Result<Unit> =
        withContext(Dispatchers.IO) {
            runCatching {
                val badge = when (request.severity) {
                    org.familyguard.app.model.Severity.CRITICAL -> "🚨 [긴급 경보]"
                    org.familyguard.app.model.Severity.HIGH -> "⚠️ [확인 요청]"
                    org.familyguard.app.model.Severity.NORMAL -> "ℹ️ [알림]"
                }
                val text = buildString {
                    appendLine("$badge ${request.deviceLabel}")
                    appendLine("• 제목: ${request.title}")
                    appendLine("• 상세: ${request.detail}")
                }

                val payload = buildJsonObject {
                    put("chat_id", chatId)
                    put("text", text)
                    put(
                        "reply_markup",
                        buildJsonObject {
                            put(
                                "inline_keyboard",
                                buildJsonArray {
                                    add(
                                        buildJsonArray {
                                            add(
                                                buildJsonObject {
                                                    put("text", "✅ 5분 허용")
                                                    put("callback_data", "allow5m:${request.targetKey}")
                                                }
                                            )
                                            add(
                                                buildJsonObject {
                                                    put("text", "🛑 차단 유지")
                                                    put("callback_data", "block:${request.targetKey}")
                                                }
                                            )
                                        }
                                    )
                                    if (request.targetKey.startsWith("pkg:")) {
                                        add(
                                            buildJsonArray {
                                                add(
                                                    buildJsonObject {
                                                        put("text", "📌 가족 목록에 영구 허용")
                                                        put("callback_data", "allowperm:${request.targetKey}")
                                                    }
                                                )
                                            }
                                        )
                                    }
                                }
                            )
                        }
                    )
                }.toString()

                val req = Request.Builder()
                    .url("https://api.telegram.org/bot$botToken/sendMessage")
                    .post(payload.toRequestBody("application/json; charset=utf-8".toMediaType()))
                    .build()

                httpClient.newCall(req).execute().use { resp ->
                    if (!resp.isSuccessful) {
                        error("Telegram API failed with HTTP ${resp.code}")
                    }
                }
            }
        }

    suspend fun pollOnce(timeoutSeconds: Int = 20): List<GuardianCallback> =
        withContext(Dispatchers.IO) {
            val callbacks = mutableListOf<GuardianCallback>()
            val offsetParam = if (lastUpdateId > 0) "&offset=${lastUpdateId + 1}" else ""
            val req = Request.Builder()
                .url("https://api.telegram.org/bot$botToken/getUpdates?timeout=$timeoutSeconds&allowed_updates=%5B%22callback_query%22%5D$offsetParam")
                .get()
                .build()

            runCatching {
                httpClient.newCall(req).execute().use { resp ->
                    if (!resp.isSuccessful) return@use
                    val body = resp.body?.string().orEmpty()
                    val root = json.parseToJsonElement(body).jsonObject
                    val results = root["result"]?.jsonArray ?: return@use
                    for (item in results) {
                        val obj = item.jsonObject
                        val uid = obj["update_id"]?.jsonPrimitive?.longOrNull ?: continue
                        if (uid > lastUpdateId) lastUpdateId = uid

                        val cq = obj["callback_query"]?.jsonObject ?: continue
                        val fromChat = cq["message"]?.jsonObject
                            ?.get("chat")?.jsonObject
                            ?.get("id")?.jsonPrimitive?.content
                        if (fromChat != chatId) continue

                        val cqId = cq["id"]?.jsonPrimitive?.content ?: continue
                        val data = cq["data"]?.jsonPrimitive?.content ?: continue
                        val parsed = parseCallbackData(cqId, data)
                        if (parsed != null) {
                            callbacks.add(parsed)
                        }
                    }
                }
            }.onFailure { err ->
                Log.w("FamilyGuard", "Telegram pollOnce failed: ${err.message}")
            }
            callbacks
        }

    suspend fun answerCallback(callbackQueryId: String, text: String) =
        withContext(Dispatchers.IO) {
            runCatching {
                val payload = buildJsonObject {
                    put("callback_query_id", callbackQueryId)
                    put("text", text)
                }.toString()
                val req = Request.Builder()
                    .url("https://api.telegram.org/bot$botToken/answerCallbackQuery")
                    .post(payload.toRequestBody("application/json; charset=utf-8".toMediaType()))
                    .build()
                httpClient.newCall(req).execute().close()
            }
        }

    private fun parseCallbackData(cqId: String, data: String): GuardianCallback? {
        return when {
            data.startsWith("allow5m:") ->
                GuardianCallback(cqId, GuardianAction.ALLOW_TEMP_5M, data.removePrefix("allow5m:"))
            data.startsWith("allowperm:") ->
                GuardianCallback(cqId, GuardianAction.ALLOW_PERMANENT, data.removePrefix("allowperm:"))
            data.startsWith("block:") ->
                GuardianCallback(cqId, GuardianAction.BLOCK, data.removePrefix("block:"))
            else -> null
        }
    }
}
