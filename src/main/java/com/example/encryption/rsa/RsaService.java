package com.example.encryption.rsa;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;

import org.springframework.stereotype.Service;

import com.example.encryption.aes.CryptoVerificationException;

/**
 * RSA (비대칭키) : 잠그는 열쇠와 여는 열쇠가 다르다.
 *
 * <pre>
 *  암호화  : 공개키로 잠그고  → 개인키로 연다   (누구나 보낼 수 있고, 나만 읽는다)
 *  전자서명: 개인키로 서명하고 → 공개키로 검증   (나만 서명할 수 있고, 누구나 확인한다)
 * </pre>
 *
 * <p>RSA-2048 + OAEP(SHA-256) 기준 한 번에 암호화 가능한 평문은 최대 190바이트.
 * 그래서 본문은 AES 로 암호화하고, RSA 는 그 AES 키만 감싼다 → {@code HybridEncryptionService}
 */
@Service
public class RsaService {

    private static final String CIPHER = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
    private static final String SIGNATURE = "SHA256withRSA";

    /**
     * Java 기본값은 OAEP 해시=SHA-256 이지만 MGF1 해시=SHA-1 이라 다른 언어(Node, Python, Go)와
     * 호환이 깨질 수 있다. 명시적으로 MGF1 도 SHA-256 으로 고정한다.
     */
    private static final OAEPParameterSpec OAEP_SHA256 = new OAEPParameterSpec(
            "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);

    public KeyPair generateKeyPair() {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
            kpg.initialize(2048);
            return kpg.generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    // ---------- 암호화 (공개키 → 개인키) ----------

    public byte[] encrypt(byte[] plain, PublicKey publicKey) {
        try {
            Cipher cipher = Cipher.getInstance(CIPHER);
            cipher.init(Cipher.ENCRYPT_MODE, publicKey, OAEP_SHA256);
            return cipher.doFinal(plain);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("RSA 암호화 실패", e);
        }
    }

    public byte[] decrypt(byte[] cipherText, PrivateKey privateKey) {
        try {
            Cipher cipher = Cipher.getInstance(CIPHER);
            cipher.init(Cipher.DECRYPT_MODE, privateKey, OAEP_SHA256);
            return cipher.doFinal(cipherText);
        } catch (GeneralSecurityException e) {
            throw new CryptoVerificationException("RSA 복호화 실패", e);
        }
    }

    // ---------- 전자서명 (개인키 → 공개키) ----------

    public String sign(String message, PrivateKey privateKey) {
        try {
            Signature s = Signature.getInstance(SIGNATURE);
            s.initSign(privateKey);
            s.update(message.getBytes(StandardCharsets.UTF_8));
            return Base64.getEncoder().encodeToString(s.sign());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("서명 실패", e);
        }
    }

    public boolean verify(String message, String base64Signature, PublicKey publicKey) {
        try {
            Signature s = Signature.getInstance(SIGNATURE);
            s.initVerify(publicKey);
            s.update(message.getBytes(StandardCharsets.UTF_8));
            return s.verify(Base64.getDecoder().decode(base64Signature));
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            return false;
        }
    }

    // ---------- 키 직렬화 (상대방과 공개키 교환용) ----------

    public String toBase64(PublicKey key) {
        return Base64.getEncoder().encodeToString(key.getEncoded()); // X.509 (SubjectPublicKeyInfo)
    }

    public PublicKey publicKeyFromBase64(String base64) {
        try {
            return KeyFactory.getInstance("RSA")
                    .generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(base64)));
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException("공개키 형식 오류", e);
        }
    }

    public PrivateKey privateKeyFromBase64(String base64) {
        try {
            return KeyFactory.getInstance("RSA")
                    .generatePrivate(new PKCS8EncodedKeySpec(Base64.getDecoder().decode(base64)));
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException("개인키 형식 오류", e);
        }
    }
}
