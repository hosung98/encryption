package com.example.encryption.aes;

/** 복호화/서명/HMAC 검증 실패 (키 불일치 또는 위변조) */
public class CryptoVerificationException extends RuntimeException {

    public CryptoVerificationException(String message) {
        super(message);
    }

    public CryptoVerificationException(String message, Throwable cause) {
        super(message, cause);
    }
}
