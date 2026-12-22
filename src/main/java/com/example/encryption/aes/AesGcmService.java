package com.example.encryption.aes;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Base64;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.springframework.stereotype.Service;

/**
 * AES (대칭키) : 같은 열쇠로 잠그고 연다.
 *
 * <p>AES-256-GCM 사용.
 * <ul>
 *   <li>GCM 은 암호화 + 무결성(인증 태그)을 함께 제공 → 한 바이트만 바뀌어도 복호화 실패</li>
 *   <li>IV(nonce) 는 매번 새로 12바이트 랜덤 생성, 같은 키로 IV 재사용 절대 금지</li>
 *   <li>결과 포맷: Base64( IV(12) || ciphertext+tag )</li>
 * </ul>
 *
 * <p>주의: {@code Cipher.getInstance("AES")} 는 기본값이 ECB 모드라 패턴이 그대로 드러난다. 쓰지 말 것.
 */
@Service
public class AesGcmService {

    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int IV_LENGTH = 12;      // GCM 권장 IV 길이
    private static final int TAG_BITS = 128;      // 인증 태그 길이
    private static final int KEY_BITS = 256;

    private final SecureRandom random = new SecureRandom();

    /** 새 AES-256 키 생성 */
    public SecretKey generateKey() {
        try {
            KeyGenerator kg = KeyGenerator.getInstance("AES");
            kg.init(KEY_BITS, random);
            return kg.generateKey();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Base64 로 저장된 키 복원 (예: 환경변수/KMS 에서 받아온 값) */
    public SecretKey keyFromBase64(String base64Key) {
        byte[] raw = Base64.getDecoder().decode(base64Key);
        if (raw.length != 16 && raw.length != 24 && raw.length != 32) {
            throw new IllegalArgumentException("AES 키 길이는 16/24/32 바이트여야 합니다.");
        }
        return new SecretKeySpec(raw, "AES");
    }

    public String encrypt(String plainText, SecretKey key) {
        byte[] result = encrypt(plainText.getBytes(StandardCharsets.UTF_8), key, null);
        return Base64.getEncoder().encodeToString(result);
    }

    public String decrypt(String base64CipherText, SecretKey key) {
        byte[] plain = decrypt(Base64.getDecoder().decode(base64CipherText), key, null);
        return new String(plain, StandardCharsets.UTF_8);
    }

    /**
     * @param aad 추가 인증 데이터(암호화는 안 되지만 위변조 검증에 포함). 예: 사용자 ID, 헤더. 없으면 null
     * @return IV || ciphertext+tag
     */
    public byte[] encrypt(byte[] plain, SecretKey key, byte[] aad) {
        try {
            byte[] iv = new byte[IV_LENGTH];
            random.nextBytes(iv);

            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
            if (aad != null) {
                cipher.updateAAD(aad);
            }
            byte[] cipherText = cipher.doFinal(plain);

            return ByteBuffer.allocate(iv.length + cipherText.length)
                    .put(iv)
                    .put(cipherText)
                    .array();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("AES 암호화 실패", e);
        }
    }

    public byte[] decrypt(byte[] ivAndCipherText, SecretKey key, byte[] aad) {
        if (ivAndCipherText.length < IV_LENGTH + TAG_BITS / 8) {
            throw new IllegalArgumentException("암호문 길이가 너무 짧습니다.");
        }
        try {
            ByteBuffer buf = ByteBuffer.wrap(ivAndCipherText);
            byte[] iv = new byte[IV_LENGTH];
            buf.get(iv);
            byte[] cipherText = new byte[buf.remaining()];
            buf.get(cipherText);

            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
            if (aad != null) {
                cipher.updateAAD(aad);
            }
            return cipher.doFinal(cipherText); // 태그 불일치 시 AEADBadTagException
        } catch (GeneralSecurityException e) {
            throw new CryptoVerificationException("AES 복호화 실패 (키가 다르거나 데이터가 변조됨)", e);
        }
    }
}
