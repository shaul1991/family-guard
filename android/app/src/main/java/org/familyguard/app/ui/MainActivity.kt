package org.familyguard.app.ui

import android.content.Intent
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.familyguard.app.FamilyGuardApp

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val app = application as FamilyGuardApp

        setContent {
            var tgToken by remember { mutableStateOf(app.policyStore.getTelegramToken()) }
            var tgChatId by remember { mutableStateOf(app.policyStore.getTelegramChatId()) }
            var emergencyPin by remember { mutableStateOf("") }
            var statusMessage by remember { mutableStateOf("") }

            MaterialTheme {
                Surface(modifier = Modifier.fillMaxSize()) {
                    Column(
                        modifier = Modifier
                            .fillMaxSize()
                            .verticalScroll(rememberScrollState())
                            .padding(24.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        Text(
                            text = "가족 지킴이 (Family Guard MVP)",
                            fontSize = 22.sp,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            text = "미등록 앱, 위조 APK, 원격제어 앱 및 보안 설정 해제를 자동으로 차단하고 자녀에게 확인을 요청합니다.",
                            fontSize = 15.sp
                        )
                        Button(
                            onClick = { startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)) },
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text("1. 접근성 보호 서비스 켜기")
                        }
                        Button(
                            onClick = { startActivity(Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION)) },
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text("2. 다른 앱 위에 표시 권한 허용")
                        }
                        Button(
                            onClick = { startActivity(Intent(Settings.ACTION_SECURITY_SETTINGS)) },
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text("3. 삼성 보안 위험 자동 차단 확인")
                        }
                        OutlinedButton(
                            onClick = {
                                val count = app.policyEngine.snapshotInstalledNormalApps()
                                statusMessage = "기존 설치된 정상 앱 ${count}개를 가족 허용 목록에 등록했습니다."
                            },
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text("4. 현재 설치된 정상 앱 일괄 허용 (온보딩)")
                        }

                        Spacer(modifier = Modifier.height(8.dp))
                        Text("자녀 텔레그램 알림 & 비상 PIN 설정", fontWeight = FontWeight.SemiBold)
                        OutlinedTextField(
                            value = tgToken,
                            onValueChange = { tgToken = it },
                            label = { Text("Telegram Bot Token") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        OutlinedTextField(
                            value = tgChatId,
                            onValueChange = { tgChatId = it },
                            label = { Text("Telegram Chat ID") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        OutlinedTextField(
                            value = emergencyPin,
                            onValueChange = { emergencyPin = it },
                            label = { Text("오프라인 비상 PIN (4~6자리)") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        Button(
                            onClick = {
                                app.policyStore.saveTelegramConfig(tgToken, tgChatId)
                                if (emergencyPin.isNotBlank()) {
                                    app.policyStore.setEmergencyPin(emergencyPin)
                                }
                                app.restartTelegramPollingIfConfigured()
                                statusMessage = "보호자 알림 및 비상 PIN 설정을 저장했습니다."
                            },
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text("설정 저장")
                        }

                        if (statusMessage.isNotBlank()) {
                            Text(text = statusMessage, color = MaterialTheme.colorScheme.primary)
                        }
                    }
                }
            }
        }
    }
}
