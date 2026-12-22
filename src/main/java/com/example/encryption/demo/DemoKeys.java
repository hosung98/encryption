package com.example.encryption.demo;

import java.security.KeyPair;

import javax.crypto.SecretKey;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import com.example.encryption.aes.AesGcmService;
import com.example.encryption.rsa.RsaService;

/**
 * 데모용 키 보관소.
 *
 * <p>실무에서는 키를 코드/레포에 두지 말고 환경변수, Vault, AWS KMS/Secrets Manager 등에서 주입한다.
 * 여기서는 AES 키·HMAC 비밀키를 application.yaml(=환경변수로 덮어쓰기 가능)에서 읽고,
 * RSA 키쌍은 기동 시 메모리에 생성한다(재시작하면 바뀜).
 */
@Component
public class DemoKeys {

    private final SecretKey aesKey;
    private final KeyPair rsaKeyPair;
    private final String hmacSecret;

    public DemoKeys(AesGcmService aes,
                    RsaService rsa,
                    @Value("${demo.crypto.aes-key:}") String aesKeyBase64,
                    @Value("${demo.crypto.hmac-secret}") String hmacSecret) {
        this.aesKey = aesKeyBase64.isBlank() ? aes.generateKey() : aes.keyFromBase64(aesKeyBase64);
        this.rsaKeyPair = rsa.generateKeyPair();
        this.hmacSecret = hmacSecret;
    }

    public SecretKey aesKey() {
        return aesKey;
    }

    public KeyPair rsaKeyPair() {
        return rsaKeyPair;
    }

    public String hmacSecret() {
        return hmacSecret;
    }
}
