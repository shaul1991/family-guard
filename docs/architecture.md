# Family Guard — 시니어 보이스피싱 예방 안드로이드 보호 앱 설계

> **목표**: 부모님(특히 삼성 갤럭시 사용자)의 폰에 미등록 앱·위조 APK·원격제어 앱이 설치되거나 고위험 권한이 허용되기 전에 **자동 차단하고 자녀(보호자)의 확인을 받도록** 하는 오픈소스 기반 보호 시스템.

---

## 1. 핵심 설계 원칙

1. **Default-Deny (화이트리스트 우선)**
   - 기존 백신(블랙리스트)은 신종 피싱 앱이 신고되기 전까지 못 막는다.
   - Family Guard는 **검증된 앱(`trusted` + 서명 SHA-256 일치)**과 **OS 시스템 앱(`FLAG_SYSTEM`)**만 통과시키고, 목록에 없는 모든 새 앱은 기본 차단 후 보호자 승인을 받는다.
2. **암호학적 신원 검증 (`Signing Certificate SHA-256`)**
   - 앱 이름·아이콘·패키지명을 똑같이 베낀 가짜 은행/검찰 APK는 개발사 개인키가 없어 서명 해시가 불일치한다.
   - `PackageManager.GET_SIGNING_CERTIFICATES`로 설치된 앱의 서명 인증서 SHA-256을 추출해 대조한다.
3. **원격제어 앱 즉시 차단 (`blocked`)**
   - `TeamViewer`, `AnyDesk`, `알서포트(RemoteCall/Mobizen)`, `RustDesk`, `AirDroid` 등은 시니어가 단독으로 설치할 정상 사유가 거의 없으므로 기본 `blocked` + 긴급 경보 처리한다. (자녀가 직접 원격 지원할 때만 일시 허용)
4. **오픈소스 데이터와 가족 개인 설정의 완전 분리**
   - **공용(`registry.json`)**: 커뮤니티가 GitHub PR + `/.well-known/assetlinks.json` CI 검증 + 디지털 서명으로 관리하는 앱 신뢰 목록.
   - **개인(`local_policy`)**: 가족 커스텀 허용 앱, 비상 PIN, 텔레그램 봇 토큰/채팅 ID는 부모님 기기 내부(`EncryptedSharedPreferences` / Android Keystore)에만 보관. 중앙 서버 없음.

---

## 2. 3계층 아키텍처

```mermaid
flowchart LR
    subgraph OpenSource["1. 오픈소스 신뢰 리스트 (GitHub)"]
        R["registry.json + 디지털 서명"]
    end

    subgraph ParentPhone["2. 부모님 갤럭시 앱 (Kotlin Native)"]
        D["Detector<br/>(AccessibilityService · PackageReceiver)"]
        P["PolicyEngine<br/>(Registry + FamilyAllowlist + TTL)"]
        B["Blocker UI<br/>(Overlay · 비상 PIN · 홈 이탈)"]
        N["ApprovalChannel<br/>(Telegram Bot API)"]
        D --> P
        P -->|차단/승인요청| B
        P -->|승인요청| N
        N -->|허용/차단| P
    end

    subgraph Child["3. 자녀 (Telegram)"]
        TG["알림 수신 및<br/>[5분 허용] / [차단] / [영구 허용]"]
    end

    R -. "주기적 동기화" .-> P
    N <--> TG
```

---

## 3. 갤럭시 특화 2중 방어선

### 1층: 삼성 One UI 기본 기능
- `설정 > 보안 및 개인정보 보호 > 보안 위험 자동 차단 (Auto Blocker)` **켜기**
- OS 레벨에서 스토어 외 `.apk` 직접 설치를 1차 원천 차단.

### 2층: Family Guard 앱 감시 대상
| 감시 트리거 | 감지 방식 | 동작 |
| :--- | :--- | :--- |
| **보안 위험 자동 차단 해제 시도** | `AccessibilityService` (`com.android.settings`) | 즉시 오버레이 차단 + 홈 이탈 + 자녀 긴급 경보 |
| **고위험 권한 부여** (접근성, 기기 관리자, 알림 접근, 출처 불명 앱) | `AccessibilityService` | 즉시 오버레이 차단 + 자녀 승인 대기 |
| **우리 앱 삭제·강제종료·권한 해제 시도** | `AccessibilityService` (레벨1) / `Device Owner` (레벨2) | 즉시 홈 이탈 + 자가 방어 긴급 경보 |
| **새 앱 설치 직후** | `ACTION_PACKAGE_ADDED` + `AppSignatureVerifier` | 서명 SHA-256 & 설치 출처 검사 → 미등록/위조/원격제어 시 차단 |
| **차단/미승인 앱 실행 시도** | `AccessibilityService` (`TYPE_WINDOW_STATE_CHANGED`) | 즉시 차단 오버레이 표시 + 자녀 승인 요청 |

---

## 4. 자가 방어 (Tamper Protection) 2단계 로드맵

- **레벨 1 (MVP, 초기화 불필요)**: `AccessibilityService`가 설정 화면의 우리 앱 정보/접근성 스위치 진입을 감지해 즉시 홈으로 이탈 + 자녀 경보.
- **레벨 2 (강화 옵션, Device Owner)**: 초기화 없이 기존 계정 임시 로그아웃 → PC ADB 1회(`adb shell dpm set-device-owner ...`) 등록 → 재로그인. OS 레벨에서 앱 삭제 불가(`setUninstallBlocked`), 안전 모드 차단(`DISALLOW_SAFE_BOOT`), 사이드로딩 원천 차단(`DISALLOW_INSTALL_UNKNOWN_SOURCES`).

---

## 5. 오프라인 안전장치 (Fallback)
- 자녀 부재 또는 네트워크 단절 시 부모님 폰이 영구 잠금되지 않도록, 차단 화면에 **비상 PIN 입력** 버튼을 제공(자녀와 통화 후 확인).
- 가족 온보딩 시 부모님 폰에 이미 설치된 정상 앱을 한 번에 스냅샷 등록(`familyAllowlist`)해 초기 피로도를 제거한다.
