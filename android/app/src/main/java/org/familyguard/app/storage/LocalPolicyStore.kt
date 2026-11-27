package org.familyguard.app.storage

import android.content.Context
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.familyguard.app.model.LocalPolicy
import java.security.MessageDigest

class LocalPolicyStore(context: Context) {
    private val prefs = context.getSharedPreferences("family_guard_policy", Context.MODE_PRIVATE)
    private val json = Json { ignoreUnknownKeys = true }

    fun loadPolicy(): LocalPolicy {
        val raw = prefs.getString(KEY_POLICY_JSON, null) ?: return LocalPolicy()
        return runCatching { json.decodeFromString<LocalPolicy>(raw) }.getOrDefault(LocalPolicy())
    }

    fun savePolicy(policy: LocalPolicy) {
        prefs.edit().putString(KEY_POLICY_JSON, json.encodeToString(policy)).apply()
    }

    fun saveTelegramConfig(botToken: String, chatId: String) {
        prefs.edit()
            .putString(KEY_TG_TOKEN, botToken.trim())
            .putString(KEY_TG_CHAT_ID, chatId.trim())
            .apply()
    }

    fun getTelegramToken(): String = prefs.getString(KEY_TG_TOKEN, "").orEmpty()
    fun getTelegramChatId(): String = prefs.getString(KEY_TG_CHAT_ID, "").orEmpty()

    fun setEmergencyPin(pin: String) {
        val trimmed = pin.trim()
        val policy = loadPolicy().copy(
            emergencyPinSha256 = if (trimmed.isEmpty()) null else sha256(trimmed)
        )
        savePolicy(policy)
    }

    fun verifyEmergencyPin(pin: String): Boolean {
        val stored = loadPolicy().emergencyPinSha256 ?: return false
        return stored == sha256(pin.trim())
    }

    private fun sha256(input: String): String {
        val bytes = MessageDigest.getInstance("SHA-256").digest(input.toByteArray())
        return bytes.joinToString("") { "%02x".format(it) }
    }

    companion object {
        private const val KEY_POLICY_JSON = "policy_json"
        private const val KEY_TG_TOKEN = "tg_bot_token"
        private const val KEY_TG_CHAT_ID = "tg_chat_id"
    }
}
