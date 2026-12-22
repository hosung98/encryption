package com.example.encryption.demo;

import java.time.Instant;
import java.util.Map;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.ExampleObject;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.tags.Tag;

import com.example.encryption.aes.AesGcmService;
import com.example.encryption.aes.CryptoVerificationException;
import com.example.encryption.hash.HashService;
import com.example.encryption.hmac.HmacService;
import com.example.encryption.hmac.HmacService.WebhookResult;
import com.example.encryption.hybrid.HybridEncryptionService;
import com.example.encryption.hybrid.HybridEncryptionService.Envelope;
import com.example.encryption.password.PasswordService;
import com.example.encryption.rsa.RsaService;

/** 역할별 암호화 데모 API. README.md 의 curl 예시 참고. */
@RestController
@RequestMapping("/api/demo")
public class CryptoDemoController {

    static final String TAG_AES = "1. AES (대칭키 암호화)";
    static final String TAG_RSA = "2. RSA (공개키 / 전자서명)";
    static final String TAG_HYBRID = "3. RSA + AES (하이브리드)";
    static final String TAG_SHA = "4. SHA (해시)";
    static final String TAG_PASSWORD = "5. 비밀번호 (BCrypt)";
    static final String TAG_HMAC = "6. HMAC (웹훅 서명)";

    private static final String WEBHOOK_EXAMPLE = "{\"orderId\":1,\"amount\":10000}";

    private final AesGcmService aes;
    private final RsaService rsa;
    private final HybridEncryptionService hybrid;
    private final HashService hash;
    private final HmacService hmac;
    private final PasswordService password;
    private final DemoKeys keys;

    public CryptoDemoController(AesGcmService aes, RsaService rsa, HybridEncryptionService hybrid,
                                HashService hash, HmacService hmac, PasswordService password, DemoKeys keys) {
        this.aes = aes;
        this.rsa = rsa;
        this.hybrid = hybrid;
        this.hash = hash;
        this.hmac = hmac;
        this.password = password;
        this.keys = keys;
    }

    // ---------- AES : 다시 꺼내 봐야 하는 값 (예: 주민번호, 계좌번호 DB 저장) ----------

    @Tag(name = TAG_AES)
    @Operation(summary = "① AES 암호화", description = "같은 평문도 IV 가 랜덤이라 매번 다른 암호문이 나온다. 결과 cipherText 를 복사해 /aes/decrypt 에 넣어 보자.")
    @PostMapping("/aes/encrypt")
    public Map<String, String> aesEncrypt(@RequestBody TextRequest req) {
        return Map.of("cipherText", aes.encrypt(req.text(), keys.aesKey()));
    }

    @Tag(name = TAG_AES)
    @Operation(summary = "② AES 복호화", description = "암호문 한 글자만 바꿔도 GCM 태그 검증에 실패해 400 이 난다.")
    @PostMapping("/aes/decrypt")
    public Map<String, String> aesDecrypt(@RequestBody CipherRequest req) {
        return Map.of("text", aes.decrypt(req.cipherText(), keys.aesKey()));
    }

    // ---------- RSA : 공개키 배포 / 전자서명 ----------

    @Tag(name = TAG_RSA)
    @Operation(summary = "① 공개키 조회", description = "상대방에게 배포하는 키. 개인키는 절대 밖으로 나가지 않는다.")
    @GetMapping("/rsa/public-key")
    public Map<String, String> publicKey() {
        return Map.of("publicKey", rsa.toBase64(keys.rsaKeyPair().getPublic()));
    }

    @Tag(name = TAG_RSA)
    @Operation(summary = "② 전자서명 (개인키)", description = "결과 signature 를 복사해 /rsa/verify 에 넣어 보자. (따옴표 \" 는 빼고 값만, text 는 서명할 때와 똑같이)")
    @PostMapping("/rsa/sign")
    public Map<String, String> sign(@RequestBody SignRequest req) {
        return Map.of("signature", rsa.sign(req.text(), keys.rsaKeyPair().getPrivate()));
    }

    @Tag(name = TAG_RSA)
    @Operation(summary = "③ 서명 검증 (공개키)", description = "text 를 한 글자라도 바꾸면 valid=false.")
    @PostMapping("/rsa/verify")
    public Map<String, Boolean> verify(@RequestBody VerifyRequest req) {
        return Map.of("valid", rsa.verify(req.text(), req.signature(), keys.rsaKeyPair().getPublic()));
    }

    // ---------- 하이브리드 : RSA 로 AES 키 전달 + AES 로 본문 ----------

    @Tag(name = TAG_HYBRID)
    @Operation(summary = "① 하이브리드 암호화", description = "랜덤 AES 키로 본문 암호화 + 그 AES 키를 RSA 공개키로 감싼다. 응답 JSON 전체를 /hybrid/decrypt 에 그대로 넣어 보자.")
    @PostMapping("/hybrid/encrypt")
    public Envelope hybridEncrypt(@RequestBody TextRequest req) {
        return hybrid.encrypt(req.text(), keys.rsaKeyPair().getPublic());
    }

    @Tag(name = TAG_HYBRID)
    @Operation(summary = "② 하이브리드 복호화", description = "개인키로 AES 키를 풀고, 그 키로 본문을 복호화한다.")
    @PostMapping("/hybrid/decrypt")
    public Map<String, String> hybridDecrypt(@RequestBody Envelope envelope) {
        return Map.of("text", hybrid.decrypt(envelope, keys.rsaKeyPair().getPrivate()));
    }

    // ---------- SHA : 바뀌었는지만 확인 ----------

    @Tag(name = TAG_SHA)
    @Operation(summary = "SHA-256 해시", description = "되돌릴 수 없다. 한 글자만 바꿔서 결과를 비교해 보자. (abc → ba7816bf...)")
    @PostMapping("/hash")
    public Map<String, String> sha256(@RequestBody TextRequest req) {
        return Map.of("sha256", hash.sha256Hex(req.text()));
    }

    // ---------- 비밀번호 : BCrypt ----------

    @Tag(name = TAG_PASSWORD)
    @Operation(summary = "① 비밀번호 해시 (BCrypt)", description = "같은 비밀번호도 솔트 때문에 매번 다른 해시가 나온다. DB 에는 이 값만 저장.")
    @PostMapping("/password/hash")
    public Map<String, String> passwordHash(@RequestBody PasswordRequest req) {
        return Map.of("hash", password.hash(req.password()));
    }

    @Tag(name = TAG_PASSWORD)
    @Operation(summary = "② 비밀번호 비교", description = "로그인 시 입력값과 저장된 해시를 비교. hash 에 위에서 받은 값을 넣자.")
    @PostMapping("/password/matches")
    public Map<String, Boolean> passwordMatches(@RequestBody PasswordMatchRequest req) {
        return Map.of("matches", password.matches(req.password(), req.hash()));
    }

    // ---------- HMAC : 외부 시스템 웹훅 수신 (발신자 + 무결성 + 재전송 방지) ----------

    /**
     * 외부 시스템(결제사 등) 입장에서 서명 헤더를 만들어주는 헬퍼. 실제로는 상대 시스템이 만든다.
     * 중요: 서명은 "받은 원문 바이트 그대로" 계산해야 한다. JSON 을 파싱 후 재직렬화하면 공백/순서가 바뀌어 서명이 깨진다.
     */
    @Tag(name = TAG_HMAC)
    @Operation(summary = "① 서명 헤더 만들기 (보내는 쪽 역할)", description = "실제로는 외부 시스템이 만든다. 응답의 X-Timestamp / X-Signature 를 ② 의 헤더에 넣자. 본문은 ② 와 정확히 같아야 한다.")
    @PostMapping("/webhook/sign")
    public Map<String, String> webhookSign(
            @io.swagger.v3.oas.annotations.parameters.RequestBody(content = @Content(mediaType = "application/json", examples = @ExampleObject(value = WEBHOOK_EXAMPLE)))
            @RequestBody String rawBody) {
        long ts = Instant.now().getEpochSecond();
        return Map.of(
                "X-Timestamp", String.valueOf(ts),
                "X-Signature", hmac.signRequest(keys.hmacSecret(), ts, rawBody));
    }

    @Tag(name = TAG_HMAC)
    @Operation(summary = "② 웹훅 수신 (받는 쪽 검증)", description = "정상이면 200 VALID. 본문을 바꾸면 401 INVALID_SIGNATURE, 5분 지난 timestamp 면 401 EXPIRED.")
    @PostMapping("/webhook")
    public ResponseEntity<Map<String, String>> receiveWebhook(
            @Parameter(description = "① 응답의 X-Timestamp") @RequestHeader("X-Timestamp") long timestamp,
            @Parameter(description = "① 응답의 X-Signature") @RequestHeader("X-Signature") String signature,
            @io.swagger.v3.oas.annotations.parameters.RequestBody(content = @Content(mediaType = "application/json", examples = @ExampleObject(value = WEBHOOK_EXAMPLE)))
            @RequestBody String rawBody) {

        WebhookResult result = hmac.verifyRequest(keys.hmacSecret(), timestamp, rawBody, signature);
        if (result != WebhookResult.VALID) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("result", result.name()));
        }
        // 검증 통과 후에야 비즈니스 로직 수행 (rawBody 파싱 등)
        return ResponseEntity.ok(Map.of("result", result.name(), "bodySha256", hash.sha256Hex(rawBody)));
    }

    @ExceptionHandler(CryptoVerificationException.class)
    public ResponseEntity<Map<String, String>> onVerificationFailure(CryptoVerificationException e) {
        return ResponseEntity.badRequest().body(Map.of("error", e.getMessage()));
    }

    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<Map<String, String>> onBadInput(IllegalArgumentException e) {
        return ResponseEntity.badRequest().body(Map.of("error", "입력 형식 오류: " + e.getMessage()));
    }

    public record TextRequest(@Schema(example = "주민번호 900101-1234567") String text) {
    }

    public record SignRequest(@Schema(example = "amount=10000") String text) {
    }

    public record CipherRequest(@Schema(description = "/aes/encrypt 결과") String cipherText) {
    }

    public record VerifyRequest(@Schema(example = "amount=10000") String text,
                                @Schema(description = "/rsa/sign 결과") String signature) {
    }

    public record PasswordRequest(@Schema(example = "P@ssw0rd!") String password) {
    }

    public record PasswordMatchRequest(@Schema(example = "P@ssw0rd!") String password,
                                       @Schema(description = "/password/hash 결과") String hash) {
    }
}
