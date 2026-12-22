package com.example.encryption.hybrid;

import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Base64;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import org.springframework.stereotype.Service;

import com.example.encryption.aes.AesGcmService;
import com.example.encryption.rsa.RsaService;

/**
 * 하이브리드 암호화 = RSA(키 전달) + AES(본문 암호화).
 * HTTPS(TLS) 도 같은 아이디어로 동작한다.
 *
 * <pre>
 *  [보내는 쪽]                                   [받는 쪽 : 개인키 보유]
 *  1. 랜덤 AES 키 생성
 *  2. 본문  --AES-GCM-->  encryptedData  ─────▶  4. 개인키로 encryptedKey 복호화 → AES 키
 *  3. AES키 --RSA(수신자 공개키)--> encryptedKey ─▶  5. AES 키로 encryptedData 복호화 → 본문
 * </pre>
 */
@Service
public class HybridEncryptionService {

    private final AesGcmService aes;
    private final RsaService rsa;

    public HybridEncryptionService(AesGcmService aes, RsaService rsa) {
        this.aes = aes;
        this.rsa = rsa;
    }

    public Envelope encrypt(String plainText, PublicKey receiverPublicKey) {
        SecretKey oneTimeKey = aes.generateKey(); // 메시지마다 새 키
        byte[] data = aes.encrypt(plainText.getBytes(StandardCharsets.UTF_8), oneTimeKey, null);
        byte[] wrappedKey = rsa.encrypt(oneTimeKey.getEncoded(), receiverPublicKey);

        Base64.Encoder b64 = Base64.getEncoder();
        return new Envelope(b64.encodeToString(wrappedKey), b64.encodeToString(data));
    }

    public String decrypt(Envelope envelope, PrivateKey receiverPrivateKey) {
        Base64.Decoder b64 = Base64.getDecoder();
        byte[] rawKey = rsa.decrypt(b64.decode(envelope.encryptedKey()), receiverPrivateKey);
        SecretKey key = new SecretKeySpec(rawKey, "AES");
        byte[] plain = aes.decrypt(b64.decode(envelope.encryptedData()), key, null);
        return new String(plain, StandardCharsets.UTF_8);
    }

    /** 실제로 네트워크로 전송되는 형태 */
    public record Envelope(String encryptedKey, String encryptedData) {
    }
}
