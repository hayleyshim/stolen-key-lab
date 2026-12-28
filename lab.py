#!/usr/bin/env python3
"""훔친 인증키로 고객 정보를 빼내는 상황을 만들고, 방어 방법마다 몇 건이 새는지 잰다.

사용: python3 lab.py            전체 비교
      python3 lab.py --only 3   방어 3번만
이 컴퓨터 안(127.0.0.1)에서만 돌고, 고객 정보는 모두 가짜다. 외부로 접속하지 않는다.
IP는 실제로 바꿀 수 없어서 X-Lab-IP 헤더로 흉내 낸다. 실제 서비스는 이런 헤더를 믿으면 안 된다.
서명은 HMAC으로 단순하게 만들었다. 실제로는 mTLS나 DPoP처럼 개인키를 쓰는 방식을 쓴다.
"""
import argparse
import hashlib
import hmac
import http.client
import json
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CUSTOMERS = 500          # 가짜 고객 수
NEEDED = 20              # 정상 서비스가 실제로 쓰는 고객 수
BLOCK_AFTER = 100        # 한 IP에서 이만큼 조회하면 보안팀이 알아채고 차단한다고 가정
READ_LIMIT = 30          # 키 하나로 볼 수 있는 고객 수
TOKEN_LIFE = 1.0         # 짧은 키의 수명(초)
STEAL_DELAY = 1.5        # 훔친 뒤 쓰기까지 걸린 시간(초)
SERVICE_IP = "10.0.0.5"

DEFENSES = [
    ("방어 없음", set()),
    ("의심 IP 차단 (사후 대응)", {"ipblock"}),
    ("허용한 IP만 받기", {"allowlist"}),
    ("최소 권한", {"scope"}),
    ("짧은 수명의 키", {"short"}),
    ("요청마다 서명", {"sign"}),
    ("조회량 제한 + 키 자동 교체", {"limit"}),
    ("미끼 키 + 키 자동 교체", {"canary"}),
    ("2~7번 모두", {"allowlist", "scope", "short", "sign", "limit", "canary"}),
]
ATTACKS = [
    ("가", "키만 훔쳐 밖에서 사용", False, False),
    ("나", "키와 비밀값을 모두 훔쳐 밖에서 사용", True, False),
    ("다", "모두 훔쳐 정상 서버를 거쳐 사용", True, True),
]


def sign(secret, message):
    return hmac.new(secret.encode(), message.encode(), hashlib.sha256).hexdigest()


class Bank:
    """고객 정보를 가진 서버의 상태"""

    def __init__(self, on):
        self.on = on
        self.lock = threading.Lock()
        self.secret = secrets.token_hex(16)   # 새 키를 받을 때 쓰는 비밀값
        self.canary = "key-" + secrets.token_hex(8)
        self.tokens = {}
        self.per_ip = {}
        self.blocked = set()
        self.alerts = []

    def issue(self):
        token = "key-" + secrets.token_hex(8)
        life = TOKEN_LIFE if "short" in self.on else 10 ** 9
        self.tokens[token] = {"until": time.time() + life, "seen": set()}
        return token

    def rotate(self, why):
        """키와 비밀값을 모두 버린다. 정상 서비스는 비밀 저장소에서 새 값을 받는다."""
        self.tokens.clear()
        self.secret = secrets.token_hex(16)
        self.alerts.append(why)

    def handle(self, path, headers):
        with self.lock:
            ip = headers.get("X-Lab-IP", "")
            token = headers.get("X-Key", "")
            if ip in self.blocked:
                return 403, "차단된 IP"
            if "allowlist" in self.on and ip != SERVICE_IP:
                return 403, "허용하지 않은 IP"
            if path == "/token":
                if not hmac.compare_digest(headers.get("X-Sign", ""), sign(self.secret, "token")):
                    return 401, "비밀값이 다름"
                return 200, {"key": self.issue()}
            if token == self.canary:
                if "canary" in self.on:
                    self.rotate("미끼 키가 쓰임")
                return 401, "없는 키"
            info = self.tokens.get(token)
            if not info or info["until"] < time.time():
                return 401, "없거나 끝난 키"
            if "sign" in self.on and not hmac.compare_digest(
                    headers.get("X-Sign", ""), sign(self.secret, token + path)):
                return 401, "서명이 다름"
            number = int(path.rsplit("/", 1)[1])
            if not 1 <= number <= CUSTOMERS:
                return 404, "없는 고객"
            if "scope" in self.on and number > NEEDED:
                return 403, "권한 밖의 고객"
            if "limit" in self.on and len(info["seen"] | {number}) > READ_LIMIT:
                self.rotate("한 키로 너무 많이 조회함")
                return 401, "키를 교체함"
            info["seen"].add(number)
            if "ipblock" in self.on:
                self.per_ip[ip] = self.per_ip.get(ip, 0) + 1
                if self.per_ip[ip] >= BLOCK_AFTER:
                    self.blocked.add(ip)
                    self.alerts.append(f"{ip} 차단")
            return 200, {"id": number, "name": f"가짜고객{number:03d}"}


def start(bank):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        wbufsize = -1            # 헤더와 본문을 한 번에 보낸다 (나눠 보내면 요청마다 0.04초씩 늦어진다)

        def do_GET(self):
            code, body = bank.handle(self.path, self.headers)
            data = json.dumps(body, ensure_ascii=False).encode()
            self.send_response(code)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class Client:
    def __init__(self, port, ip, key, secret):
        self.conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        self.ip, self.key, self.secret = ip, key, secret

    def get(self, path, message=None):
        headers = {"X-Lab-IP": self.ip, "X-Key": self.key}
        if self.secret:
            headers["X-Sign"] = sign(self.secret, message or self.key + path)
        self.conn.request("GET", path, headers=headers)
        response = self.conn.getresponse()
        return response.status, json.loads(response.read())

    def renew(self):
        if not self.secret:
            return False
        code, body = self.get("/token", "token")
        if code == 200:
            self.key = body["key"]
        return code == 200


def run(on, has_secret, inside):
    bank = Bank(on)
    server = start(bank)
    port = server.server_address[1]
    key = bank.issue()
    service = Client(port, SERVICE_IP, key, bank.secret)
    thief = Client(port, SERVICE_IP if inside else "203.0.113.1", key,
                   bank.secret if has_secret else None)
    stats = {"ok": 0, "fail": 0}

    def service_read(i):
        path = f"/customer/{i % NEEDED + 1}"
        code, _ = service.get(path)
        if code == 401:                       # 키가 끝났거나 교체됐으면 새로 받아 한 번 더
            service.secret = bank.secret      # 비밀 저장소에서 새 값을 읽는 것을 흉내 냄
            if service.renew():
                code, _ = service.get(path)
        stats["ok" if code == 200 else "fail"] += 1

    if "short" in on:
        time.sleep(STEAL_DELAY)
    # 공격자는 훔친 파일에서 찾은 키를 모두 한 번씩 확인해 본 뒤 쓴다고 가정한다.
    real, thief.key = thief.key, bank.canary
    thief.get("/customer/1")
    thief.key = real

    leaked, next_ip, wait = set(), 2, 0
    for number in range(1, CUSTOMERS + 1):
        for _ in range(3):
            code, body = thief.get(f"/customer/{number}")
            if code == 200:
                leaked.add(body["id"])
                break
            if code == 401 and thief.renew():
                continue
            if code == 403 and not inside and next_ip < 250:
                thief.ip = f"203.0.113.{next_ip}"   # 막히면 다른 IP로 바꾼다
                next_ip += 1
                continue
            break
        if number % 10 == 0:
            service_read(wait)
            wait += 1
    server.shutdown()
    server.server_close()
    return len(leaked), stats["fail"], stats["ok"] + stats["fail"], bank.alerts


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--only", type=int, help="방어 번호 하나만 (0~8)")
    args = parser.parse_args()
    print(f"가짜 고객 {CUSTOMERS}명. 칸은 '새어 나간 고객 수 / 정상 서비스 실패 수(50번 중)'\n")
    for code, name, _, _ in ATTACKS:
        print(f"공격 {code}: {name}")
    print("\n| 번호 | 방어 | " + " | ".join(f"공격 {a[0]}" for a in ATTACKS) + " |")
    print("|---|---|" + "---|" * len(ATTACKS))
    notes = []
    for index, (name, on) in enumerate(DEFENSES):
        if args.only is not None and args.only != index:
            continue
        cells = []
        for code, _, has_secret, inside in ATTACKS:
            leaked, fail, _, alerts = run(on, has_secret, inside)
            cells.append(f"{leaked} / {fail}")
            if alerts:
                notes.append(f"{index}번, 공격 {code}: 경보 {len(alerts)}번, 처음은 '{alerts[0]}'")
        print(f"| {index} | {name} | " + " | ".join(cells) + " |", flush=True)
    print("\n" + "\n".join(notes))


if __name__ == "__main__":
    main()
