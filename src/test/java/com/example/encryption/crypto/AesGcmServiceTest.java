package com.example.encryption.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;

import javax.crypto.SecretKey;

import org.junit.jupiter.api.Test;

import com.example.encryption.aes.AesGcmService;
import com.example.encryption.aes.CryptoVerificationException;

class AesGcmServiceTest {

    private final AesGcmService aes = new AesGcmService();
    private final SecretKey key = aes.generateKey();

    @Test
    void 암호화_후_같은_키로_복호화하면_원문() {
        String cipher = aes.encrypt("계좌번호 110-123-456789", key);
        assertThat(aes.decrypt(cipher, key)).isEqualTo("계좌번호 110-123-456789");
    }

    @Test
    void 같은_평문이라도_IV가_랜덤이라_암호문은_매번_다르다() {
        assertThat(aes.encrypt("same", key)).isNotEqualTo(aes.encrypt("same", key));
    }

    @Test
    void 다른_키로는_복호화_불가() {
        String cipher = aes.encrypt("secret", key);
        assertThatThrownBy(() -> aes.decrypt(cipher, aes.generateKey()))
                .isInstanceOf(CryptoVerificationException.class);
    }

    @Test
    void 암호문_1바이트만_바꿔도_GCM_태그_검증_실패() {
        byte[] cipher = aes.encrypt("secret".getBytes(StandardCharsets.UTF_8), key, null);
        cipher[cipher.length - 1] ^= 0x01;
        assertThatThrownBy(() -> aes.decrypt(cipher, key, null))
                .isInstanceOf(CryptoVerificationException.class);
    }

    @Test
    void AAD가_다르면_복호화_실패() {
        byte[] cipher = aes.encrypt("secret".getBytes(StandardCharsets.UTF_8), key, "user-1".getBytes());
        assertThatThrownBy(() -> aes.decrypt(cipher, key, "user-2".getBytes()))
                .isInstanceOf(CryptoVerificationException.class);
    }
}
