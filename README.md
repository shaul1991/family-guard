# Family Guard (WIP)

> **⚠️ Work in Progress (초기 프로토타입)**  
> 이 저장소는 삼성 갤럭시 시니어(부모님) 사용자를 위한 보이스피싱 예방 오픈소스 프로젝트의 초기 MVP입니다.

## 핵심 아이디어

1. **Default-Deny (화이트리스트 우선)**: 기존 백신(블랙리스트)과 달리, 공식 신뢰 목록에 없는 새 앱은 기본 차단하고 보호자(자녀) 확인을 받습니다.
2. **서명 인증서 해시(`Signing Certificate SHA-256`) 검증**: 이름·아이콘·패키지명을 똑같이 베낀 가짜 은행·기관 APK를 서명 불일치로 탐지합니다.
3. **원격제어 앱 즉시 차단**: `TeamViewer`, `AnyDesk`, `알서포트`, `RustDesk`, `AirDroid` 등 보이스피싱에 악용되는 원격제어 앱은 기본 차단 + 긴급 경보 처리합니다.
4. **오픈소스 데이터와 가족 설정 분리**: 앱 신뢰 목록(`registry.json`)은 커뮤니티가 `/.well-known/assetlinks.json` 교차 검증으로 관리하고, 가족별 허용 앱·비상 PIN·텔레그램 봇 설정은 기기 로컬에만 보관합니다.

## 디렉터리 구조

- [`docs/architecture.md`](docs/architecture.md): 3계층 아키텍처, 갤럭시 2중 방어선, 자가 방어(레벨 1/2) 설계
- [`registry/`](registry/): 오픈소스 앱 신뢰 목록 스키마(`registry.schema.json`), `assetlinks.json` 추출 PoC(`scripts/fetch_assetlinks.py`), ADB 서명 대조 스크립트(`scripts/extract_adb_certs.py`), 초기 `registry.json`
- [`android/`](android/): Kotlin + Jetpack Compose 안드로이드 MVP 앱
  - `security/AppSignatureVerifier.kt`: `GET_SIGNING_CERTIFICATES` SHA-256 & 설치 출처 검증
  - `policy/PolicyEngine.kt`: Default-Deny 판정 (`FLAG_SYSTEM`, `trusted`/`caution`/`blocked`, 가족 허용 목록, 일시 허용 TTL)
  - `service/GuardAccessibilityService.kt`: 삼성 보안 위험 자동 차단·접근성·기기 관리자·자가 방어 감시
  - `receiver/PackageInstallReceiver.kt`: 앱 설치 직후 서명 검증
  - `notify/TelegramApprovalClient.kt`: 서버 없는 텔레그램 보호자 승인 요청 & Long Polling 콜백

## 스크립트 실행 예시

```bash
# 공식 도메인 assetlinks.json에서 서명 SHA-256 자동 수집
python3 registry/scripts/fetch_assetlinks.py

# 연결된 안드로이드 기기의 설치 앱 서명을 registry.json과 대조 (읽기 전용)
python3 registry/scripts/extract_adb_certs.py <ADB_DEVICE_SERIAL>
```
