package com.example.encryption.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.PublicKey;

import org.junit.jupiter.api.Test;

import com.example.encryption.aes.AesGcmService;
import com.example.encryption.aes.CryptoVerificationException;
import com.example.encryption.hybrid.HybridEncryptionService;
import com.example.encryption.hybrid.HybridEncryptionService.Envelope;
import com.example.encryption.rsa.RsaService;

class RsaAndHybridTest {

    private final RsaService rsa = new RsaService();
    private final HybridEncryptionService hybrid = new HybridEncryptionService(new AesGcmService(), rsa);
    private final KeyPair receiver = rsa.generateKeyPair();

    @Test
    void 공개키로_암호화하고_개인키로_복호화() {
        byte[] cipher = rsa.encrypt("short".getBytes(StandardCharsets.UTF_8), receiver.getPublic());
        assertThat(new String(rsa.decrypt(cipher, receiver.getPrivate()), StandardCharsets.UTF_8))
                .isEqualTo("short");
    }

    @Test
    void RSA는_긴_본문을_직접_암호화할_수_없다() {
        byte[] big = new byte[300]; // RSA-2048 + OAEP-SHA256 한계는 190바이트
        assertThatThrownBy(() -> rsa.encrypt(big, receiver.getPublic()))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void 개인키로_서명하고_공개키로_검증() {
        String sig = rsa.sign("amount=10000", receiver.getPrivate());
        assertThat(rsa.verify("amount=10000", sig, receiver.getPublic())).isTrue();
        assertThat(rsa.verify("amount=99999", sig, receiver.getPublic())).isFalse();
    }

    @Test
    void 다른_사람의_공개키로는_서명_검증_실패() {
        String sig = rsa.sign("hello", receiver.getPrivate());
        assertThat(rsa.verify("hello", sig, rsa.generateKeyPair().getPublic())).isFalse();
    }

    @Test
    void 공개키_Base64_직렬화_왕복() {
        PublicKey restored = rsa.publicKeyFromBase64(rsa.toBase64(receiver.getPublic()));
        assertThat(restored).isEqualTo(receiver.getPublic());
    }

    @Test
    void 하이브리드_암호화로_긴_본문도_전송() {
        String body = "{\"orders\":\"" + "x".repeat(10_000) + "\"}";
        Envelope env = hybrid.encrypt(body, receiver.getPublic());
        assertThat(hybrid.decrypt(env, receiver.getPrivate())).isEqualTo(body);
    }

    @Test
    void 하이브리드_다른_개인키로는_열_수_없다() {
        Envelope env = hybrid.encrypt("secret", receiver.getPublic());
        assertThatThrownBy(() -> hybrid.decrypt(env, rsa.generateKeyPair().getPrivate()))
                .isInstanceOf(CryptoVerificationException.class);
    }
}
