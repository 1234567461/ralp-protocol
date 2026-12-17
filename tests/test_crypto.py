"""RALP 密码学单元测试: ECDHE、HKDF、密钥确认、签名、AES-GCM、慢哈希。"""

from __future__ import annotations

import os
import unittest

from ralp import crypto


class CryptoTest(unittest.TestCase):
    def test_ecdh_both_sides_agree(self) -> None:
        a = crypto.generate_ecdh_keypair()
        b = crypto.generate_ecdh_keypair()
        secret_a = crypto.ecdh_shared_secret(a, crypto.ecdh_public_b64(b))
        secret_b = crypto.ecdh_shared_secret(b, crypto.ecdh_public_b64(a))
        self.assertEqual(secret_a, secret_b)
        self.assertEqual(len(secret_a), 32)

    def test_ecdh_rejects_bad_public_key(self) -> None:
        a = crypto.generate_ecdh_keypair()
        with self.assertRaises(ValueError):
            crypto.ecdh_shared_secret(a, crypto._b64e(b"short"))

    def test_session_keys_are_derived_and_separated(self) -> None:
        a = crypto.generate_ecdh_keypair()
        b = crypto.generate_ecdh_keypair()
        shared = crypto.ecdh_shared_secret(a, crypto.ecdh_public_b64(b))
        salt = crypto.handshake_salt(b"client-nonce", b"server-nonce")
        session_key, finished_key = crypto.derive_session_keys(shared, salt)

        self.assertEqual(len(session_key), crypto.AES_KEY_LEN)
        self.assertEqual(len(finished_key), crypto.FINISHED_KEY_LEN)
        # 派生密钥不能等于共享秘密本身, 且两个用途必须不同
        self.assertNotEqual(session_key, shared)
        self.assertNotEqual(session_key, finished_key)

        # 不同盐 -> 不同密钥 (每会话独立)
        other_key, _ = crypto.derive_session_keys(shared, b"\x00" * 32)
        self.assertNotEqual(session_key, other_key)

    def test_transcript_is_canonical_and_field_sensitive(self) -> None:
        fields = {"session_id": "a" * 32, "client_nonce": "n1", "server_nonce": "n2"}
        first = crypto.transcript_hash(fields)
        reordered = crypto.transcript_hash(
            {"server_nonce": "n2", "client_nonce": "n1", "session_id": "a" * 32}
        )
        self.assertEqual(first, reordered)  # 与字典顺序无关

        changed = crypto.transcript_hash({**fields, "session_id": "b" * 32})
        self.assertNotEqual(first, changed)

    def test_finished_mac_detects_tampering(self) -> None:
        key = os.urandom(crypto.FINISHED_KEY_LEN)
        transcript = crypto.transcript_hash({"x": "1"})
        mac = crypto.finished_mac(key, transcript, b"client finished")

        self.assertTrue(crypto.verify_finished(key, transcript, b"client finished", mac))
        self.assertFalse(crypto.verify_finished(key, transcript, b"server finished", mac))
        self.assertFalse(crypto.verify_finished(os.urandom(32), transcript, b"client finished", mac))

    def test_host_signature_binds_transcript(self) -> None:
        host = crypto.generate_host_key()
        public = crypto.host_public_raw(host)
        transcript = crypto.transcript_hash({"session_id": "c" * 32})
        signature = crypto.sign_transcript(host, transcript)

        self.assertTrue(crypto.verify_transcript_signature(public, signature, transcript))
        # 换一份 transcript -> 签名失效
        other = crypto.transcript_hash({"session_id": "d" * 32})
        self.assertFalse(crypto.verify_transcript_signature(public, signature, other))
        # 换一把公钥 -> 签名失效
        self.assertFalse(
            crypto.verify_transcript_signature(
                crypto.host_public_raw(crypto.generate_host_key()), signature, transcript
            )
        )

    def test_host_key_file_roundtrip(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "host_key.pem")
            first = crypto.load_or_create_host_key(path)
            second = crypto.load_or_create_host_key(path)
            self.assertEqual(
                crypto.host_public_raw(first), crypto.host_public_raw(second)
            )
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)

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

    def test_auth_ad_binds_session_and_seq(self) -> None:
        key = os.urandom(crypto.AES_KEY_LEN)
        ad = crypto.auth_associated_data("a" * 32, 5)
        packet = crypto.aes_encrypt(key, b"pw", associated=ad)
        with self.assertRaises(Exception):
            crypto.aes_decrypt(key, packet, associated=crypto.auth_associated_data("a" * 32, 6))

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

    def test_dummy_verify_always_false(self) -> None:
        self.assertFalse(crypto.dummy_verify("anything"))

    def test_session_id_is_128bit_hex(self) -> None:
        session_ids = {crypto.new_session_id() for _ in range(50)}
        self.assertEqual(len(session_ids), 50)
        for sid in session_ids:
            self.assertRegex(sid, r"\A[0-9a-f]{32}\Z")

    def test_reconnect_token_is_hashed_for_storage(self) -> None:
        token = crypto.new_reconnect_token()
        self.assertGreaterEqual(len(token), 32)
        digest = crypto.hash_token(token)
        self.assertEqual(len(digest), 64)
        self.assertNotEqual(digest, token)
        self.assertEqual(digest, crypto.hash_token(token))


if __name__ == "__main__":
    unittest.main()
