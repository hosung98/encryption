package com.example.encryption.hash;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

import org.springframework.stereotype.Service;

/**
 * SHA (해시) : 원래대로 되돌릴 수 없는 요약.
 *
 * <ul>
 *   <li>같은 입력 → 항상 같은 출력, 한 글자만 바뀌어도 완전히 다른 값</li>
 *   <li>용도: 파일/페이로드 무결성 확인, 캐시 키, 중복 판별</li>
 *   <li>한계: 키가 없으므로 "누가 보냈는지"는 보장 못 함 → HMAC 필요</li>
 *   <li>비밀번호 저장용으로 쓰지 말 것 (너무 빨라서 무차별 대입에 약함) → {@code PasswordService}</li>
 * </ul>
 */
@Service
public class HashService {

    public String sha256Hex(String input) {
        return sha256Hex(input.getBytes(StandardCharsets.UTF_8));
    }

    public String sha256Hex(byte[] input) {
        return HexFormat.of().formatHex(digest().digest(input));
    }

    /** 대용량 파일도 메모리에 다 올리지 않고 스트리밍으로 해시 */
    public String sha256Hex(InputStream in) throws IOException {
        MessageDigest md = digest();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) != -1) {
            md.update(buf, 0, n);
        }
        return HexFormat.of().formatHex(md.digest());
    }

    /** 다운로드 받은 파일이 공지된 체크섬과 같은지 확인 */
    public boolean matches(byte[] data, String expectedHex) {
        byte[] actual = digest().digest(data);
        byte[] expected = HexFormat.of().parseHex(expectedHex.toLowerCase());
        return MessageDigest.isEqual(actual, expected);
    }

    private static MessageDigest digest() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
