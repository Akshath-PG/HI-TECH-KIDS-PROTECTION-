"""Run through ci/test-bindings.sh, which sets HTK_LIBRARY and HTK_FIXTURE."""

import os
import pathlib
import unittest

import htk

FIX = pathlib.Path(os.environ["HTK_FIXTURE"])
NOW = 1_781_481_600
DAY = 86_400
FP = ("board", "volume", "guid", "cpu")


def read(name):
    return (FIX / name).read_bytes()


class VaultTest(unittest.TestCase):
    def setUp(self):
        self.ids = (read("master.pub"), read("secret.bin"), FP)
        self.v = htk.Vault(*self.ids, pc_id="PC-01", now=NOW)
        self.addCleanup(self.v.close)

    def fails(self, code, fn, *args):
        with self.assertRaises(htk.HtkError) as c:
            fn(*args)
        self.assertEqual(c.exception.code, code)

    def test_lesson_expiry_and_renewal(self):
        v, template = self.v, read("pumpkin.py.htk")
        self.fails("HTK_E_LICENCE", v.decrypt, "thonny", template, NOW)
        v.import_licence(read("licence.htkl"), NOW)
        self.assertEqual(v.status(NOW)["state"], "active")
        self.assertEqual(v.status(NOW)["print_policy"], "watermark")
        self.assertEqual(v.decrypt("thonny", template, NOW), b"print('pumpkin')\n")
        plain = b"\0binary\0" * 1000
        work = v.encrypt("thonny", "a.py", plain, NOW)
        self.assertEqual(htk.inspect(work)["meta"]["pc_id"], "PC-01")
        self.assertEqual(v.decrypt("thonny", v.encrypt("thonny", "e", b"", NOW), NOW), b"")

        late = NOW + 400 * DAY
        self.fails("HTK_E_EXPIRED", v.decrypt, "thonny", work, late)
        with htk.Vault(*self.ids, state=v.save()) as v2:
            code = read("renew.txt").decode()
            self.assertEqual(v2.redeem_code(code, late)["action"], "renewed")
            self.fails("HTK_E_CODE", v2.redeem_code, code, late)
            self.assertEqual(v2.decrypt("thonny", work, late), plain)

    def test_errors(self):
        self.fails("HTK_E_INTEGRITY", htk.inspect, b"not a vault file")
        self.fails("HTK_E_SIGNATURE", self.v.import_licence, b"x" * 100, NOW)
        self.fails("HTK_E_INTEGRITY", lambda: htk.Vault(*self.ids, state=b"junk"))
        self.v.close()
        self.fails("HTK_E_INPUT", self.v.save)


if __name__ == "__main__":
    unittest.main()
