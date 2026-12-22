#!/usr/bin/env bash
# 데모 API 전체를 순서대로 호출해 결과를 보여준다.
# 사용법: (터미널 1) ./gradlew bootRun   (터미널 2) ./demo.sh
set -euo pipefail

B="${BASE_URL:-http://localhost:8080}/api/demo"
J='Content-Type: application/json'
json() { python3 -c "import sys,json;print(json.load(sys.stdin)['$1'])"; }
title() { printf '\n\033[1;36m== %s ==\033[0m\n' "$1"; }

if ! curl -s -o /dev/null "$B/hash" -H "$J" -d '{"text":""}'; then
  echo "서버에 연결할 수 없습니다. 다른 터미널에서 ./gradlew bootRun 을 먼저 실행하세요."
  exit 1
fi

title "1. AES : 암호화 → 복호화"
C=$(curl -s "$B/aes/encrypt" -H "$J" -d '{"text":"주민번호 900101-1234567"}' | json cipherText)
echo "암호문 : $C"
echo "복호화 : $(curl -s "$B/aes/decrypt" -H "$J" -d "{\"cipherText\":\"$C\"}")"
C2=$(curl -s "$B/aes/encrypt" -H "$J" -d '{"text":"주민번호 900101-1234567"}' | json cipherText)
echo "같은 평문 다시 암호화 : $C2  (IV 가 랜덤이라 매번 다름)"

title "2. RSA : 개인키로 서명 → 공개키로 검증"
S=$(curl -s "$B/rsa/sign" -H "$J" -d '{"text":"amount=10000"}' | json signature)
echo "서명 : ${S:0:40}..."
OK_REQ="{\"text\":\"amount=10000\",\"signature\":\"$S\"}"
BAD_REQ="{\"text\":\"amount=1\",\"signature\":\"$S\"}"
echo "원문 그대로 검증   : $(curl -s "$B/rsa/verify" -H "$J" -d "$OK_REQ")"
echo "금액 바꿔서 검증   : $(curl -s "$B/rsa/verify" -H "$J" -d "$BAD_REQ")"

title "3. 하이브리드 : RSA 로 AES 키 전달 + AES 로 본문"
E=$(curl -s "$B/hybrid/encrypt" -H "$J" -d '{"text":"외부 기관으로 보내는 긴 본문"}')
echo "전송 데이터 : ${E:0:80}..."
echo "수신 측 복호화 : $(curl -s "$B/hybrid/decrypt" -H "$J" -d "$E")"

title "4. SHA-256 : 한 글자만 달라도 완전히 다른 값"
echo "hello → $(curl -s "$B/hash" -H "$J" -d '{"text":"hello"}' | json sha256)"
echo "hellp → $(curl -s "$B/hash" -H "$J" -d '{"text":"hellp"}' | json sha256)"

title "5. 비밀번호 : BCrypt"
H=$(curl -s "$B/password/hash" -H "$J" -d '{"password":"P@ss"}' | json hash)
echo "해시 : $H"
OK_REQ="{\"password\":\"P@ss\",\"hash\":\"$H\"}"
BAD_REQ="{\"password\":\"wrong\",\"hash\":\"$H\"}"
echo "맞는 비밀번호 : $(curl -s "$B/password/matches" -H "$J" -d "$OK_REQ")"
echo "틀린 비밀번호 : $(curl -s "$B/password/matches" -H "$J" -d "$BAD_REQ")"

title "6. HMAC 웹훅 : 정상 / 본문 변조 / 오래된 요청"
BODY='{"orderId":1,"amount":10000}'
HD=$(curl -s "$B/webhook/sign" -H "$J" -d "$BODY")
TS=$(echo "$HD" | json X-Timestamp); SG=$(echo "$HD" | json X-Signature)
echo "서명 헤더 : X-Timestamp=$TS, X-Signature=${SG:0:20}..."
echo "정상 요청   : $(curl -s -w ' (HTTP %{http_code})' "$B/webhook" -H "$J" -H "X-Timestamp: $TS" -H "X-Signature: $SG" -d "$BODY")"
echo "본문 변조   : $(curl -s -w ' (HTTP %{http_code})' "$B/webhook" -H "$J" -H "X-Timestamp: $TS" -H "X-Signature: $SG" -d '{"orderId":1,"amount":1}')"
echo "오래된 요청 : $(curl -s -w ' (HTTP %{http_code})' "$B/webhook" -H "$J" -H "X-Timestamp: 1000" -H "X-Signature: $SG" -d "$BODY")"
echo
