package com.example.encryption.config;

import java.util.List;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.info.Info;
import io.swagger.v3.oas.models.tags.Tag;

/** Swagger UI: http://localhost:8080/swagger-ui.html */
@Configuration
public class OpenApiConfig {

    @Bean
    public OpenAPI openAPI() {
        return new OpenAPI()
                .info(new Info()
                        .title("암호화 기초 데모 (AES · RSA · SHA · HMAC)")
                        .version("1.0")
                        .description("""
                                다시 꺼내 봐야 하면 **AES**, 바뀌었는지만 확인할 땐 **SHA**, \
                                발신자 검증까지 필요하면 **HMAC**, 비밀번호는 **BCrypt**.

                                각 API 를 열고 **Try it out → Execute** 를 누르면 된다. \
                                앞 API 의 결과를 다음 API 에 복사해 넣는 순서로 되어 있다.
                                """))
                // 태그 표시 순서 고정
                .tags(List.of(
                        new Tag().name("1. AES (대칭키 암호화)"),
                        new Tag().name("2. RSA (공개키 / 전자서명)"),
                        new Tag().name("3. RSA + AES (하이브리드)"),
                        new Tag().name("4. SHA (해시)"),
                        new Tag().name("5. 비밀번호 (BCrypt)"),
                        new Tag().name("6. HMAC (웹훅 서명)")));
    }
}
