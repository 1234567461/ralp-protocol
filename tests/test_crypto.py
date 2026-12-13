"""RALP 密码学单元测试: KDF、AES-GCM、指纹、慢哈希。"""

from __future__ import annotations

import os
import unittest

from ralp import crypto


class CryptoTest(unittest.TestCase):
    def test_session_key_is_deterministic_and_unique(self) -> None:
        client_nonce = b"client-nonce"
        server_nonce = b"server-nonce"
        salt = b"salt"
        first = crypto.derive_session_key(client_nonce, server_nonce, salt)
        second = crypto.derive_session_key(client_nonce, server_nonce, salt)
        self.assertEqual(first, second)
        self.assertEqual(len(first), crypto.AES_KEY_LEN)

        other = crypto.derive_session_key(b"other-client", server_nonce, salt)
        self.assertNotEqual(first, other)

    def test_aes_gcm_roundtrip(self) -> None:
        key = os.urandom(crypto.AES_KEY_LEN)
        packet = crypto.aes_encrypt(key, b"hello ralp", associated=b"AUTH")
        plaintext = crypto.aes_decrypt(key, packet, associated=b"AUTH")
        self.assertEqual(plaintext, b"hello ralp")

    def test_aes_gcm_rejects_tampered_ciphertext(self) -> None:
        key = os.urandom(crypto.AES_KEY_LEN)
        packet = crypto.aes_encrypt(key, b"secret", associated=b"AUTH")
        packet["ciphertext"] = crypto._b64e(b"tampered")
        with self.assertRaises(Exception):
            crypto.aes_decrypt(key, packet, associated=b"AUTH")

    def test_aes_gcm_rejects_wrong_associated_data(self) -> None:
        key = os.urandom(crypto.AES_KEY_LEN)
        packet = crypto.aes_encrypt(key, b"secret", associated=b"AUTH")
        with self.assertRaises(Exception):
            crypto.aes_decrypt(key, packet, associated=b"OTHER")

    def test_fingerprint_is_sha256_hex_and_constant_time(self) -> None:
        fingerprint = crypto.fingerprint_from_public(b"ralp-server-material")
        self.assertEqual(len(fingerprint), 64)
        self.assertTrue(crypto.verify_fingerprint(fingerprint, fingerprint))
        self.assertFalse(crypto.verify_fingerprint(fingerprint, "0" * 64))

    def test_bcrypt_password_hash_salt_and_verification(self) -> None:
        first = crypto.hash_password("Secret-123")
        second = crypto.hash_password("Secret-123")
        self.assertNotEqual(first, second)  # 每次随机盐不同
        self.assertTrue(crypto.verify_password("Secret-123", first))
        self.assertTrue(crypto.verify_password("Secret-123", second))
        self.assertFalse(crypto.verify_password("wrong-password", first))

    def test_session_id_is_random(self) -> None:
        session_ids = {crypto.new_session_id() for _ in range(50)}
        self.assertEqual(len(session_ids), 50)


if __name__ == "__main__":
    unittest.main()
