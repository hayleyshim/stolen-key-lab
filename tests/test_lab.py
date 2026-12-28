import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import lab  # noqa: E402
import serve  # noqa: E402


def attack(game, path, message=None, key=None, secret=None, ip="203.0.113.1"):
    key = key or game.key
    headers = {"X-Lab-IP": ip, "X-Key": key}
    if secret:
        headers["X-Sign"] = lab.sign(secret, message or key + path)
    return game.attack(path, headers)


class GameTest(unittest.TestCase):
    def test_no_defense_leaks(self):
        game = serve.Game(0)
        self.assertEqual(attack(game, "/customer/500")[0], 200)
        self.assertEqual(game.result()["새어나간고객"], 1)

    def test_scope(self):
        game = serve.Game(3)
        self.assertEqual(attack(game, "/customer/20")[0], 200)
        self.assertEqual(attack(game, "/customer/21")[0], 403)

    def test_sign_needs_secret(self):
        game = serve.Game(5)
        self.assertEqual(attack(game, "/customer/1")[0], 401)
        self.assertEqual(attack(game, "/customer/1", secret=game.secret)[0], 200)

    def test_canary_rotates_and_service_recovers(self):
        game = serve.Game(7)
        attack(game, "/customer/1", key=game.bank.canary)
        self.assertEqual(attack(game, "/customer/1")[0], 401)
        self.assertEqual(attack(game, "/token", "token", secret=game.secret)[0], 401)
        game.service_read()
        self.assertEqual(game.service, {"ok": 1, "fail": 0})
        self.assertEqual(len(game.bank.alerts), 1)

    def test_service_reads_are_not_counted_as_leaks(self):
        game = serve.Game(0)
        game.service_read()
        self.assertEqual(game.result()["새어나간고객"], 0)


if __name__ == "__main__":
    unittest.main()
