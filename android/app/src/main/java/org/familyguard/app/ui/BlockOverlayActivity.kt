package org.familyguard.app.ui

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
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
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.familyguard.app.FamilyGuardApp

class BlockOverlayActivity : ComponentActivity() {
    companion object {
        const val EXTRA_TARGET_PACKAGE = "extra_target_package"
        const val EXTRA_TARGET_KEY = "extra_target_key"
        const val EXTRA_REASON = "extra_reason"
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val app = application as FamilyGuardApp
        val pkg = intent.getStringExtra(EXTRA_TARGET_PACKAGE) ?: "알 수 없는 앱"
        val targetKey = intent.getStringExtra(EXTRA_TARGET_KEY) ?: "pkg:$pkg"
        val reason = intent.getStringExtra(EXTRA_REASON) ?: "확인이 필요한 작업입니다."

        setContent {
            var pinInput by remember { mutableStateOf("") }
            var pinError by remember { mutableStateOf<String?>(null) }

            MaterialTheme {
                Surface(modifier = Modifier.fillMaxSize()) {
                    Column(
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(28.dp),
                        verticalArrangement = Arrangement.Center,
                        horizontalAlignment = Alignment.CenterHorizontally
                    ) {
                        Text(
                            text = "잠시만요! 확인이 필요합니다",
                            fontSize = 24.sp,
                            fontWeight = FontWeight.Bold
                        )
                        Spacer(modifier = Modifier.height(16.dp))
                        Text(text = reason, fontSize = 18.sp)
                        Spacer(modifier = Modifier.height(12.dp))
                        Text(text = "대상: $pkg", fontSize = 14.sp)
                        Spacer(modifier = Modifier.height(20.dp))
                        Text(
                            text = "자녀에게 확인 요청을 보냈습니다.\n모르는 사람이 전화로 설치를 안내했다면 즉시 전화를 끊으세요.",
                            fontSize = 16.sp
                        )
                        Spacer(modifier = Modifier.height(24.dp))
                        Button(onClick = { finish() }, modifier = Modifier.fillMaxWidth()) {
                            Text("안전하게 닫기", fontSize = 18.sp)
                        }
                        Spacer(modifier = Modifier.height(24.dp))
                        OutlinedTextField(
                            value = pinInput,
                            onValueChange = { pinInput = it; pinError = null },
                            label = { Text("자녀와 통화 후 비상 PIN 입력 (5분 허용)") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        if (pinError != null) {
                            Spacer(modifier = Modifier.height(6.dp))
                            Text(text = pinError!!, color = MaterialTheme.colorScheme.error)
                        }
                        Spacer(modifier = Modifier.height(8.dp))
                        OutlinedButton(
                            onClick = {
                                if (app.policyStore.verifyEmergencyPin(pinInput)) {
                                    app.policyEngine.grantTemporaryApproval(targetKey, 5 * 60 * 1000L)
                                    finish()
                                } else {
                                    pinError = "비상 PIN이 일치하지 않습니다."
                                }
                            },
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text("비상 PIN으로 5분 허용")
                        }
                    }
                }
            }
        }
    }
}
