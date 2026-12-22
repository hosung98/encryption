package com.example.encryption.hmac;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.util.HexFormat;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

/**
 * HMAC = 해시 + 공유 비밀키.
 * "바뀌지 않았는지(무결성)" + "비밀키를 아는 상대가 보냈는지(발신자 검증)"를 함께 확인한다.
 *
 * <p>외부 API 연계에서 가장 흔한 패턴 (웹훅 서명, API 요청 서명):
 * <pre>
 *  X-Timestamp: 1766390400
 *  X-Signature: hex( HMAC-SHA256(secret, timestamp + "." + body) )
 * </pre>
 *
 * <ul>
 *   <li>비교는 반드시 {@link MessageDigest#isEqual} (상수 시간) — String.equals 는 타이밍 공격에 노출</li>
 *   <li>timestamp 를 서명에 포함하고 허용 오차(기본 5분)를 넘으면 거부 → 재전송(replay) 공격 방지</li>
 * </ul>
 */
@Service
public class HmacService {

    private static final String ALGORITHM = "HmacSHA256";
    private static final Duration DEFAULT_TOLERANCE = Duration.ofMinutes(5);

    private final Clock clock;

    @Autowired
    public HmacService() {
        this(Clock.systemUTC());
    }

    /** 테스트에서 시간 고정용 */
    public HmacService(Clock clock) {
        this.clock = clock;
    }

    public String sign(String secret, String message) {
        try {
            Mac mac = Mac.getInstance(ALGORITHM);
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), ALGORITHM));
            return HexFormat.of().formatHex(mac.doFinal(message.getBytes(StandardCharsets.UTF_8)));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    public boolean verify(String secret, String message, String signatureHex) {
        if (signatureHex == null) {
            return false;
        }
        byte[] expected = HexFormat.of().parseHex(sign(secret, message));
        byte[] actual;
        try {
            actual = HexFormat.of().parseHex(signatureHex.toLowerCase());
        } catch (IllegalArgumentException e) {
            return false;
        }
        return MessageDigest.isEqual(expected, actual);
    }

    // ---------- 웹훅/API 요청 서명 ----------

    public String signRequest(String secret, long timestampSeconds, String body) {
        return sign(secret, canonical(timestampSeconds, body));
    }

    public WebhookResult verifyRequest(String secret, long timestampSeconds, String body, String signatureHex) {
        long now = clock.instant().getEpochSecond();
        if (Math.abs(now - timestampSeconds) > DEFAULT_TOLERANCE.toSeconds()) {
            return WebhookResult.EXPIRED;
        }
        return verify(secret, canonical(timestampSeconds, body), signatureHex)
                ? WebhookResult.VALID
                : WebhookResult.INVALID_SIGNATURE;
    }

    private static String canonical(long timestampSeconds, String body) {
        return timestampSeconds + "." + body;
    }

    public enum WebhookResult {
        VALID, INVALID_SIGNATURE, EXPIRED
    }
}
