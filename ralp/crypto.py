"""RALP 密码学封装: KDF、AES-GCM、主机指纹、慢哈希密码存储.

算法分工:
- SHA-256: 哈希/派生材料, 单向不可逆;
- AES-256-GCM: 会话数据对称加密 (可逆, 带认证标签);
- bcrypt: 慢哈希, 服务端保存密码.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets

import bcrypt

# ---------- 随机数 ----------


def nonce_b64(length: int = 16) -> str:
    """生成 base64 随机 nonce。"""
    return base64.b64encode(secrets.token_bytes(length)).decode("ascii")


# ---------- 密钥派生 (KDF, SHA-256 作派生材料) ----------


def derive_session_key(client_nonce: bytes, server_nonce: bytes, salt: bytes) -> bytes:
    """从双方 nonce + 盐派生 256 位会话密钥。

    SHA-256 在此作为派生材料; 每会话 nonce 不同 -> 会话密钥独立, 不复用。
    """
    digest = hashlib.sha256()
    digest.update(salt)
    digest.update(client_nonce)
    digest.update(server_nonce)
    digest.update(b"RALP-v1")
    return digest.digest()


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(data: str) -> bytes:
    return base64.b64decode(data.encode("ascii"))


# ---------- AES-256-GCM 会话加密 ----------

# GCM nonce 固定 12 字节; 密钥 32 字节 (AES-256)
AES_KEY_LEN = 32
GCM_NONCE_LEN = 12


def aes_encrypt(key: bytes, plaintext: bytes, associated: bytes = b"") -> dict:
    """AES-GCM 加密, 返回 nonce + 密文(含认证标签) 的 base64 字段。"""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    if len(key) != AES_KEY_LEN:
        raise ValueError("session key must be 32 bytes (AES-256)")
    aesgcm = AESGCM(key)
    nonce = secrets.token_bytes(GCM_NONCE_LEN)
    ciphertext = aesgcm.encrypt(nonce, plaintext, associated)
    return {"nonce": _b64e(nonce), "ciphertext": _b64e(ciphertext)}


def aes_decrypt(key: bytes, packet: dict, associated: bytes = b"") -> bytes:
    """AES-GCM 解密; 认证标签校验失败会抛异常。"""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    aesgcm = AESGCM(key)
    nonce = _b64d(packet["nonce"])
    ciphertext = _b64d(packet["ciphertext"])
    return aesgcm.decrypt(nonce, ciphertext, associated)


# ---------- 主机指纹 ----------


def fingerprint_from_public(public_bytes: bytes) -> str:
    """主机指纹: 公钥的 SHA-256 摘要 hex。"""
    return hashlib.sha256(public_bytes).hexdigest()


def verify_fingerprint(expected: str, actual: str) -> bool:
    """恒定时间比较指纹, 避免时序侧信道。"""
    return hmac.compare_digest(expected, actual)


# ---------- 密码慢哈希 (bcrypt) ----------


def hash_password(password: str) -> str:
    """生成 bcrypt 慢哈希摘要 (内含盐), 可直接入库。"""
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12)).decode("ascii")


def verify_password(password: str, stored_hash: str) -> bool:
    """校验提交密码与存储摘要是否一致。"""
    try:
        return bcrypt.checkpw(password.encode("utf-8"), stored_hash.encode("ascii"))
    except ValueError:
        return False


# ---------- 会话 ID ----------


def new_session_id() -> str:
    """随机会话标识, 避免抓包枚举在线用户数量。"""
    return secrets.token_hex(4)  # 示例: MMCCVV 风格的随机短 ID
