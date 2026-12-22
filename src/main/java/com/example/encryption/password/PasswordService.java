package com.example.encryption.password;

import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

/**
 * 비밀번호는 암호화(AES)도, 단순 해시(SHA)도 아닌 "느린 전용 해시"로 저장한다.
 *
 * <ul>
 *   <li>BCrypt: 솔트 자동 포함, cost(기본 10)로 계산을 일부러 느리게 → 무차별 대입 방어</li>
 *   <li>같은 비밀번호라도 매번 다른 해시가 나옴 (솔트 때문) → 비교는 반드시 matches() 로</li>
 *   <li>Argon2 를 쓰려면 org.bouncycastle:bcprov-jdk18on 의존성 추가 후
 *       {@code Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8()} 사용</li>
 * </ul>
 */
@Service
public class PasswordService {

    private final PasswordEncoder encoder;

    public PasswordService(PasswordEncoder encoder) {
        this.encoder = encoder;
    }

    /** 회원가입 시: DB 에는 이 값만 저장 */
    public String hash(String rawPassword) {
        return encoder.encode(rawPassword);
    }

    /** 로그인 시: 저장된 해시와 비교 */
    public boolean matches(String rawPassword, String storedHash) {
        return encoder.matches(rawPassword, storedHash);
    }
}
