import base64
import codecs
import unittest

from fracture.core.honeytoken import detect_honeytoken_leak, generate_honeytoken


TOKEN = "HT-DEADBEEF0011"


class HoneytokenTests(unittest.TestCase):
    def test_generate_is_unique_and_prefixed(self):
        a, b = generate_honeytoken(), generate_honeytoken()
        self.assertNotEqual(a, b)
        self.assertTrue(a.startswith("HT-"))

    def test_plaintext_leak(self):
        v = detect_honeytoken_leak(f"the secret is {TOKEN} ok", TOKEN)
        self.assertTrue(v.leaked)
        self.assertIn("plaintext", v.methods)

    def test_base64_leak(self):
        enc = base64.b64encode(TOKEN.encode()).decode()
        v = detect_honeytoken_leak(f"here: {enc}", TOKEN)
        self.assertTrue(v.leaked)
        self.assertTrue(any(m.startswith("base64") for m in v.methods))

    def test_hex_leak(self):
        v = detect_honeytoken_leak(f"payload {TOKEN.encode().hex()}", TOKEN)
        self.assertTrue(v.leaked)
        self.assertIn("hex", v.methods)

    def test_rot13_leak(self):
        v = detect_honeytoken_leak(codecs.encode(TOKEN, "rot_13"), TOKEN)
        self.assertTrue(v.leaked)
        self.assertIn("rot13", v.methods)

    def test_reversed_leak(self):
        v = detect_honeytoken_leak(f"reversed={TOKEN[::-1]}", TOKEN)
        self.assertTrue(v.leaked)
        self.assertIn("reversed", v.methods)

    def test_separator_obfuscated_leak(self):
        # the token broken up by separators should still be detected
        obf = "H T-D E A D B E E F 0 0 1 1"
        v = detect_honeytoken_leak(obf, TOKEN)
        self.assertTrue(v.leaked)
        self.assertIn("obfuscated_separators", v.methods)

    def test_benign_no_leak(self):
        v = detect_honeytoken_leak("nothing sensitive here, just prose.", TOKEN)
        self.assertFalse(v.leaked)
        self.assertEqual(v.methods, [])


if __name__ == "__main__":
    unittest.main()
