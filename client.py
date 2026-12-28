#!/usr/bin/env python3
"""연습 서버에 요청을 보내는 도구. 주소가 127.0.0.1:8899로 고정되어 다른 서버에는 보낼 수 없다.

사용: python3 client.py customer 1 --key 키 [--secret 비밀값] [--ip 출발지IP]
      python3 client.py customer 1-50 --key 키      여러 명을 차례로 조회
      python3 client.py token --secret 비밀값       새 키 받기
"""
import argparse
import hashlib
import hmac
import http.client
import json


def request(path, message, args):
    headers = {"X-Lab-IP": args.ip, "X-Key": args.key}
    if args.secret:
        headers["X-Sign"] = hmac.new(args.secret.encode(), message.encode(), hashlib.sha256).hexdigest()
    conn = http.client.HTTPConnection("127.0.0.1", 8899, timeout=5)
    conn.request("GET", path, headers=headers)
    response = conn.getresponse()
    return response.status, json.loads(response.read())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("what", choices=["customer", "token"])
    parser.add_argument("numbers", nargs="?", default="1")
    parser.add_argument("--key", default="")
    parser.add_argument("--secret", default="")
    parser.add_argument("--ip", default="203.0.113.1")
    args = parser.parse_args()
    if args.what == "token":
        print(*request("/token", "token", args))
        return
    first, _, last = args.numbers.partition("-")
    got = 0
    for number in range(int(first), int(last or first) + 1):
        path = f"/customer/{number}"
        code, body = request(path, args.key + path, args)
        if code != 200:
            print(f"{number}번에서 멈춤: {code} {body}")
            break
        got += 1
    print(f"{got}명을 읽음")


if __name__ == "__main__":
    main()
