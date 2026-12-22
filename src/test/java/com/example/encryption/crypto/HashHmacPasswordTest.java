package com.example.encryption.crypto;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;

import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

import com.example.encryption.hash.HashService;
import com.example.encryption.hmac.HmacService;
import com.example.encryption.hmac.HmacService.WebhookResult;
import com.example.encryption.password.PasswordService;

class HashHmacPasswordTest {

    private final HashService hash = new HashService();
    private final PasswordService password = new PasswordService(new BCryptPasswordEncoder());

    // ---------- SHA ----------

    @Test
    void SHA256_표준_테스트벡터() {
        assertThat(hash.sha256Hex("abc"))
                .isEqualTo("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    @Test
    void 한_글자만_달라도_해시는_완전히_다르다() {
        assertThat(hash.sha256Hex("hello")).isNotEqualTo(hash.sha256Hex("hellp"));
        assertThat(hash.matches("abc".getBytes(StandardCharsets.UTF_8),
                "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD")).isTrue();
    }

    // ---------- HMAC ----------

    @Test
    void HMAC_RFC4231_테스트벡터() {
        // RFC 4231 Test Case 2
        assertThat(new HmacService().sign("Jefe", "what do ya want for nothing?"))
                .isEqualTo("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    }

    @Test
    void 웹훅_정상_서명은_통과_본문_변조_키_불일치_만료는_거부() {
        Instant now = Instant.parse("2026-12-22T00:00:00Z");
        HmacService hmac = hmacAt(now);
        long ts = now.getEpochSecond();
        String body = "{\"orderId\":1,\"amount\":10000}";
        String sig = hmac.signRequest("secret", ts, body);

        assertThat(hmac.verifyRequest("secret", ts, body, sig)).isEqualTo(WebhookResult.VALID);
        assertThat(hmac.verifyRequest("secret", ts, body.replace("10000", "1"), sig))
                .isEqualTo(WebhookResult.INVALID_SIGNATURE);
        assertThat(hmac.verifyRequest("other-secret", ts, body, sig))
                .isEqualTo(WebhookResult.INVALID_SIGNATURE);
        assertThat(hmac.verifyRequest("secret", ts, body, "not-hex"))
                .isEqualTo(WebhookResult.INVALID_SIGNATURE);

        // 10분 뒤 같은 요청을 재전송 → 만료
        HmacService later = hmacAt(now.plusSeconds(600));
        assertThat(later.verifyRequest("secret", ts, body, sig)).isEqualTo(WebhookResult.EXPIRED);
    }

    private static HmacService hmacAt(Instant instant) {
        return new HmacService(Clock.fixed(instant, ZoneOffset.UTC));
    }

    // ---------- Password ----------

    @Test
    void BCrypt는_같은_비밀번호도_매번_다른_해시_비교는_matches로() {
        String h1 = password.hash("P@ssw0rd!");
        String h2 = password.hash("P@ssw0rd!");
        assertThat(h1).isNotEqualTo(h2).startsWith("$2a$");
        assertThat(password.matches("P@ssw0rd!", h1)).isTrue();
        assertThat(password.matches("wrong", h1)).isFalse();
    }
}
