# 암호화 기초 정리 (AES · RSA · SHA · HMAC · 비밀번호)

> 외부 API 연계나 인증 구조를 맞출 때 같이 쓰이는 암호화 방식들. **역할만 나눠 잡으면 덜 헷갈린다.**
> 이 프로젝트는 각 역할을 Spring Boot 4 / Java 21 코드로 하나씩 구현한 예제다. (추가 라이브러리 없이 JDK 기본 + spring-security-crypto 만 사용)

---

## 1. 한눈에 보기

| 구분 | 한 줄 요약 | 키 | 되돌릴 수 있나 | 대표 용도 | Java API | 예제 코드 |
|---|---|---|---|---|---|---|
| **AES** | 같은 열쇠로 잠그고 연다 | 대칭키 1개 | O (복호화) | DB 민감정보 저장, 대용량 데이터 암호화 | `Cipher("AES/GCM/NoPadding")` | `aes/AesGcmService` |
| **RSA** | 잠그는 열쇠 ≠ 여는 열쇠 | 공개키 + 개인키 | O (암호화 시) | 키 교환, 전자서명 | `Cipher("RSA/ECB/OAEPWith...")`, `Signature("SHA256withRSA")` | `rsa/RsaService` |
| **RSA + AES** | RSA 로 AES 키 전달, 본문은 AES | 둘 다 | O | 외부 기관과 암호화 전문 송수신 (TLS 원리) | 위 둘 조합 | `hybrid/HybridEncryptionService` |
| **SHA** | 되돌릴 수 없는 요약 | 없음 | X | 위변조(무결성) 확인, 체크섬 | `MessageDigest("SHA-256")` | `hash/HashService` |
| **HMAC** | SHA + 공유 비밀키 | 공유 비밀키 | X | 웹훅/API 요청 서명 (발신자 검증) | `Mac("HmacSHA256")` | `hmac/HmacService` |
| **BCrypt / Argon2** | 일부러 느린 비밀번호 전용 해시 | 없음 (솔트 자동) | X | 비밀번호 저장 | `BCryptPasswordEncoder` | `password/PasswordService` |

---

## 2. 무엇을 쓸지 고르는 법

```
데이터를 나중에 원래 값으로 다시 꺼내 봐야 하나?
├─ YES → 암호화
│   ├─ 우리 서버 안에서 잠그고 여는가?             → AES (GCM)
│   └─ 상대방에게 안전하게 보내야 하는데 공유 키가 없나? → RSA 로 AES 키를 감싸서 전달 (하이브리드)
│
└─ NO → 해시
    ├─ 비밀번호인가?                              → BCrypt / Argon2  (SHA 단독 사용 금지)
    ├─ 바뀌었는지만 확인하면 되나?                   → SHA-256
    └─ "누가 보냈는지"까지 확인해야 하나?
        ├─ 양쪽이 비밀키를 공유한다                    → HMAC-SHA256
        └─ 서명자만 키를 갖고, 누구나 검증 가능해야 한다 → RSA 전자서명 (부인 방지)
```

**정리:** 다시 꺼내 봐야 하면 **AES**, 바뀌었는지만 확인할 땐 **SHA**, 발신자 검증까지 필요하면 **HMAC**, 비밀번호는 **BCrypt/Argon2**.

---

## 3. 방식별 상세

### 3-1. AES — 같은 열쇠로 잠그고 여는 암호화 (대칭키)

- 암호화·복호화에 **같은 키**를 쓴다. 빠르기 때문에 대용량 데이터와 중요한 값을 잠그는 데 쓴다.
- 관건은 **그 키를 상대에게 어떻게 안전하게 넘기느냐**이고, 이 문제를 RSA 가 해결한다.
- 모드는 **GCM**을 쓴다. 암호화와 무결성 검증(인증 태그)을 함께 해 줘서, 암호문이 1바이트만 바뀌어도 복호화가 실패한다.
- **IV(nonce)** 는 암호화할 때마다 새로 랜덤 생성하고, 암호문 앞에 붙여 저장한다. IV 는 비밀이 아니어도 되지만 **재사용하면 안 된다**.

```java
SecretKey key = aes.generateKey();               // AES-256
String c = aes.encrypt("계좌번호 110-123-456789", key);  // Base64(IV || 암호문+태그)
String p = aes.decrypt(c, key);                  // 원문
```

### 3-2. RSA — 잠그는 열쇠와 여는 열쇠가 다른 암호화 (비대칭키)

용도에 따라 **키 쓰는 방향이 반대**인 점이 가장 헷갈린다.

| 용도 | 누가 무엇으로 | 의미 |
|---|---|---|
| 암호화 | **공개키로 잠그고 → 개인키로 연다** | 누구나 보낼 수 있지만, 읽는 건 나만 |
| 전자서명 | **개인키로 서명하고 → 공개키로 검증** | 서명은 나만 할 수 있고, 확인은 누구나 |

- 느리고, 한 번에 암호화할 수 있는 크기도 작다. RSA-2048 + OAEP-SHA256 기준 **최대 190바이트**라서 본문 전체를 직접 암호화하지 않는다. (`RsaAndHybridTest`에서 300바이트를 넣으면 실패하는 것으로 확인)
- 패딩은 **OAEP** 를 쓴다. Java 는 MGF1 해시의 기본값이 SHA-1 이라 다른 언어와 호환이 깨질 수 있으므로 `OAEPParameterSpec`으로 **MGF1도 SHA-256**으로 명시한다.

### 3-3. 하이브리드 (RSA + AES) — 실제 데이터 전송 방식

```
[보내는 쪽]                                  [받는 쪽: 개인키 보유]
1. 랜덤 AES 키 생성 (메시지마다 새로)
2. 본문   ──AES-GCM──▶ encryptedData ───────▶ 4. 개인키로 encryptedKey 복호화 → AES 키
3. AES 키 ──RSA(수신자 공개키)──▶ encryptedKey ─▶ 5. AES 키로 encryptedData 복호화 → 본문
```

외부 기관과 "공개키를 교환하고 암호화 전문을 주고받는" 연계는 대부분 이 구조다. HTTPS(TLS)도 같은 원리로 동작한다.

### 3-4. SHA — 원래대로 되돌릴 수 없는 요약 (해시)

- 같은 입력에서는 항상 같은 값이 나오고, 한 글자만 달라도 완전히 다른 값이 나온다. 해시값에서 원문을 복원할 수 없다.
- 파일과 페이로드의 **위변조(무결성) 확인**에 쓴다. 예를 들어 다운로드한 파일의 체크섬을 비교한다.
- **한계:** 키가 없어서 공격자가 본문을 바꾼 뒤 해시를 다시 계산하면 막을 수 없다. 그래서 발신자 검증에는 HMAC 이 필요하다.
- **비밀번호에는 쓰지 않는다.** SHA 는 너무 빨라서 GPU 로 초당 수십억 번 대입할 수 있다.

### 3-5. HMAC — SHA + 공유 비밀키

- `HMAC(secret, message)`: 비밀키를 아는 쪽만 같은 값을 만들 수 있으므로 **무결성과 발신자 검증**을 함께 한다.
- 외부 연계에서 가장 흔한 패턴은 **웹훅 서명**이다. 결제사나 메신저 등이 이 방식을 쓴다.

```
POST /webhook
X-Timestamp: 1797927572
X-Signature: hex( HMAC-SHA256(secret, timestamp + "." + rawBody) )
```

수신 측 체크리스트 (`HmacService.verifyRequest`):
1. **timestamp 허용 오차(5분)를 넘으면 거부**해서 재전송(replay) 공격을 막는다.
2. 서명은 **받은 원문(raw body) 그대로** 계산한다. JSON 을 파싱했다가 다시 직렬화하면 공백이나 필드 순서가 바뀌어 서명이 깨진다.
3. 비교는 `MessageDigest.isEqual`(상수 시간)로 한다. `String.equals`는 타이밍 공격에 노출된다.
4. 검증을 통과한 뒤에만 비즈니스 로직을 실행한다.

> **HMAC vs RSA 서명:** HMAC 은 양쪽이 같은 키를 가지므로 "상대가 보냈다"는 알 수 있지만, 제3자에게 증명(부인 방지)할 수는 없다. 이것까지 필요하면 RSA 전자서명을 쓴다.

### 3-6. 비밀번호 — BCrypt / Argon2

- 비밀번호는 복호화할 일이 없으므로 AES 는 쓰지 않고, 빠른 해시인 SHA 도 쓰지 않는다. **일부러 느린 전용 해시**를 쓴다.
- BCrypt 는 솔트가 자동으로 포함된다. 그래서 같은 비밀번호도 매번 다른 해시가 나오고, 비교는 반드시 `matches()`로 한다.
- Argon2 는 `org.bouncycastle:bcprov-jdk18on` 의존성을 추가한 뒤 `Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8()`로 쓸 수 있다.

---

## 4. 자주 하는 실수

| 실수 | 왜 문제인가 | 올바른 방법 |
|---|---|---|
| `Cipher.getInstance("AES")` | 기본값이 **ECB 모드**라서 같은 평문 블록이 같은 암호문이 되어 패턴이 드러난다 | `AES/GCM/NoPadding` |
| IV 고정, 재사용 | GCM 에서 같은 키와 IV 를 재사용하면 평문이 노출되고 위조가 가능하다 | 매번 `SecureRandom`으로 12바이트 생성 |
| 비밀번호를 SHA-256 으로 저장 | 너무 빨라서 무차별 대입과 레인보우 테이블에 약하다 | BCrypt / Argon2 |
| 서명을 `equals`로 비교 | 응답 시간 차이로 한 바이트씩 추측할 수 있다 (타이밍 공격) | `MessageDigest.isEqual` |
| 키를 코드나 yaml 에 하드코딩 | Git 에 올라가는 순간 유출된다 | 환경변수, Vault, AWS KMS/Secrets Manager |
| RSA 로 본문 전체 암호화 | 느리고 크기 제한(190B)이 있다 | 하이브리드 (RSA 로 AES 키만 전달) |
| RSA `PKCS1Padding` 암호화 | 패딩 오라클 공격에 취약하다 | OAEP (SHA-256) |
| 웹훅 서명을 파싱한 JSON 으로 계산 | 재직렬화하면 바이트가 달라져 검증이 실패한다 | raw body 로 계산 |
| 서명에 timestamp 미포함 | 가로챈 요청을 그대로 재전송할 수 있다 | timestamp 포함 + 허용 오차 |

---

## 5. 프로젝트 구조

```
src/main/java/com/example/encryption
├── aes/AesGcmService.java              AES-256-GCM 암복호화 (+AAD 지원)
├── aes/CryptoVerificationException.java 복호화/검증 실패 예외
├── rsa/RsaService.java                 RSA-OAEP 암복호화, SHA256withRSA 서명, 키 직렬화
├── hybrid/HybridEncryptionService.java RSA + AES 봉투(Envelope) 암호화
├── hash/HashService.java               SHA-256 (문자열/바이트/스트림), 체크섬 비교
├── hmac/HmacService.java               HMAC-SHA256, 웹훅 서명/검증 (+replay 방지)
├── password/PasswordService.java       BCrypt 해시/검증
├── config/SecurityConfig.java          PasswordEncoder 빈, /api/demo/** 개방
└── demo/
    ├── DemoKeys.java                   데모용 키 (yaml/환경변수 주입, RSA 는 기동 시 생성)
    └── CryptoDemoController.java       역할별 REST 데모 API

src/test/java/com/example/encryption/crypto
├── AesGcmServiceTest.java      왕복, IV 랜덤성, 키 불일치, 1바이트 변조, AAD
├── RsaAndHybridTest.java       암복호화, 크기 한계, 서명 검증, 키 직렬화, 하이브리드
└── HashHmacPasswordTest.java   SHA/HMAC 표준 테스트벡터(RFC 4231), 웹훅 변조·만료, BCrypt
```

---

## 6. 실행 및 테스트

단위 테스트 18개 실행:

```bash
./gradlew test
```

데모 서버 실행 (http://localhost:8080):

```bash
./gradlew bootRun
```

운영처럼 키를 고정하려면 환경변수로 주입한다. 비워 두면 기동할 때마다 AES 키가 새로 생성되므로 재시작 후에는 이전 암호문을 복호화할 수 없다.
RSA 키쌍도 데모에서는 기동할 때마다 새로 만든다. 그래서 재시작 전에 받은 서명이나 하이브리드 봉투는 `valid:false`나 400 이 된다. 실무에서는 키쌍을 KeyStore(PKCS#12)나 KMS 에 보관한다.

```bash
export DEMO_CRYPTO_AES_KEY=$(openssl rand -base64 32)
export DEMO_CRYPTO_HMAC_SECRET=$(openssl rand -hex 32)
```

### Swagger UI 로 확인하기 (가장 쉬움)

`./gradlew bootRun` 후 브라우저에서 **http://localhost:8080/swagger-ui.html** 을 연다.

1. 1~6번 그룹 중 하나를 펼친다.
2. 요약 앞의 ①②③ 순서대로 API 를 열고 **Execute** 를 누른다. 예시 값이 미리 채워져 있다.
3. 앞 단계 응답 값(cipherText, signature, hash, X-Signature 등)을 복사해 다음 단계 입력에 붙여 넣는다.

웹훅(6번)은 ①과 ②의 본문이 **완전히 같아야** 검증을 통과한다. 본문을 한 글자라도 바꾸면 401 이 나는지도 확인해 보자.

### 스크립트로 한 번에 확인하기

서버를 켜 둔 상태에서 다른 터미널에서 아래 스크립트를 실행하면 모든 데모를 순서대로 호출하고 결과를 보여 준다.

```bash
./demo.sh
```

### curl 예시

> `#` 뒤의 내용은 설명입니다. zsh 에서 그대로 붙여넣으면 `#` 이 인자로 넘어가 오류가 날 수 있으니, 명령 부분만 복사하거나 먼저 `setopt interactivecomments` 를 실행하세요.

```bash
B=localhost:8080/api/demo; J='Content-Type: application/json'

# AES: 다시 꺼내 봐야 하는 값
curl -s $B/aes/encrypt -H "$J" -d '{"text":"주민번호 900101-1234567"}'
curl -s $B/aes/decrypt -H "$J" -d '{"cipherText":"<위 결과>"}'

# RSA 전자서명
curl -s $B/rsa/public-key
curl -s $B/rsa/sign   -H "$J" -d '{"text":"amount=10000"}'
curl -s $B/rsa/verify -H "$J" -d '{"text":"amount=10000","signature":"<서명>"}'   # {"valid":true}
curl -s $B/rsa/verify -H "$J" -d '{"text":"amount=1","signature":"<서명>"}'       # {"valid":false}

# 하이브리드
curl -s $B/hybrid/encrypt -H "$J" -d '{"text":"긴 본문"}'        # {"encryptedKey":..., "encryptedData":...}
curl -s $B/hybrid/decrypt -H "$J" -d '<위 결과 JSON 그대로>'

# SHA
curl -s $B/hash -H "$J" -d '{"text":"abc"}'   # ba7816bf...15ad

# 비밀번호
curl -s $B/password/hash    -H "$J" -d '{"password":"P@ss"}'
curl -s $B/password/matches -H "$J" -d '{"password":"P@ss","hash":"<위 해시>"}'

# HMAC 웹훅: 1) 상대 시스템 역할로 서명 헤더 생성  2) 수신
BODY='{"orderId":1,"amount":10000}'
curl -s $B/webhook/sign -H "$J" -d "$BODY"     # {"X-Timestamp":..., "X-Signature":...}
curl -s -w ' %{http_code}\n' $B/webhook -H "$J" \
  -H "X-Timestamp: <ts>" -H "X-Signature: <sig>" -d "$BODY"                   # VALID 200
curl -s -w ' %{http_code}\n' $B/webhook -H "$J" \
  -H "X-Timestamp: <ts>" -H "X-Signature: <sig>" -d '{"orderId":1,"amount":1}' # INVALID_SIGNATURE 401
```

> `/api/demo/**` 는 학습용으로 인증 없이 열려 있고(`SecurityConfig`), 그 외 경로는 Basic 인증이 필요하다(401).
