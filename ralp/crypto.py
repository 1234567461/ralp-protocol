"""RALP 密码学封装: ECDHE 密钥协商、HKDF 派生、密钥确认、AES-GCM、
Ed25519 主机身份、bcrypt 慢哈希密码存储。

算法分工:
- X25519: 临时密钥协商 (ECDHE), 提供前向保密;
- HKDF-SHA256: 从 ECDHE 共享秘密派生会话密钥与确认密钥;
- HMAC-SHA256: Finished 密钥确认 (证明双方算出同一把密钥);
- Ed25519: 主机长期身份密钥, 对握手 transcript 签名;
- SHA-256: 摘要/指纹材料 (单向, 不可逆), 不作密码存储;
- AES-256-GCM: 会话数据对称加密 (可逆, 带认证标签);
- bcrypt: 慢哈希, 服务端保存密码.

注意: SHA-256 不是加密算法; 密码不能只用 SHA-256 存储.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
from functools import lru_cache

import bcrypt
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# ---------- 常量 ----------

AES_KEY_LEN = 32            # AES-256
FINISHED_KEY_LEN = 32       # HMAC-SHA256
GCM_NONCE_LEN = 12          # GCM 标准 nonce 长度
NONCE_LEN = 32              # 握手 nonce 长度 (字节)
SESSION_ID_BYTES = 16       # 128 bit 会话标识
RECONNECT_TOKEN_BYTES = 32  # 256 bit 重连令牌

PROTOCOL_VERSION = "1.1"
PROTOCOL_LABEL = b"RALP-v1"

# HKDF info 标签: 不同用途派生出不同的密钥, 避免复用
INFO_SESSION = b"RALP-v1 session key"
INFO_FINISHED = b"RALP-v1 finished key"

# ---------- 基础编码 ----------


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(data: str) -> bytes:
    return base64.b64decode(data.encode("ascii"))


def nonce_b64(length: int = NONCE_LEN) -> str:
    """生成 base64 随机 nonce。"""
    return _b64e(secrets.token_bytes(length))


# ---------- ECDHE (X25519) ----------


def generate_ecdh_keypair() -> x25519.X25519PrivateKey:
    """生成一次性的 X25519 临时密钥对 (每条连接一份)。"""
    return x25519.X25519PrivateKey.generate()


def ecdh_public_b64(private_key: x25519.X25519PrivateKey) -> str:
    """导出临时公钥 (base64, 32 字节原始编码)。"""
    raw = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return _b64e(raw)


def ecdh_shared_secret(
    private_key: x25519.X25519PrivateKey, peer_public_b64: str
) -> bytes:
    """计算 ECDHE 共享秘密; 对端公钥非法时抛 ValueError。"""
    peer_raw = _b64d(peer_public_b64)
    if len(peer_raw) != 32:
        raise ValueError("peer X25519 public key must be 32 bytes")
    peer = x25519.X25519PublicKey.from_public_bytes(peer_raw)
    return private_key.exchange(peer)


# ---------- HKDF 派生 ----------


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    """HKDF-SHA256 派生。"""
    return HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt,
        info=info,
    ).derive(ikm)


def derive_session_keys(shared_secret: bytes, salt: bytes) -> tuple[bytes, bytes]:
    """从 ECDHE 共享秘密派生 (会话加密密钥, 密钥确认密钥)。

    两个用途用不同 info 派生, 保证密钥分离。
    """
    session_key = hkdf_sha256(shared_secret, salt, INFO_SESSION, AES_KEY_LEN)
    finished_key = hkdf_sha256(shared_secret, salt, INFO_FINISHED, FINISHED_KEY_LEN)
    return session_key, finished_key


def handshake_salt(client_nonce: bytes, server_nonce: bytes) -> bytes:
    """握手盐: 双方 nonce 的哈希, 双方可独立计算, 无需额外传输。"""
    return hashlib.sha256(
        PROTOCOL_LABEL + b"|salt|" + client_nonce + b"|" + server_nonce
    ).digest()


# ---------- 握手 transcript ----------


def transcript_hash(fields: dict[str, str]) -> bytes:
    """对握手关键字段做规范化哈希, 用于签名与密钥确认绑定。

    按 key 排序后拼接, 保证跨语言实现得到同一结果。
    """
    lines = [f"{key}={value}".encode("utf-8") for key, value in sorted(fields.items())]
    body = PROTOCOL_LABEL + b"|transcript|\n" + b"\n".join(lines)
    return hashlib.sha256(body).digest()


def finished_mac(finished_key: bytes, transcript: bytes, label: bytes) -> str:
    """计算 Finished MAC: HMAC-SHA256(finished_key, label | transcript)。"""
    msg = label + b"|" + transcript
    return _b64e(hmac.new(finished_key, msg, hashlib.sha256).digest())


def verify_finished(
    finished_key: bytes, transcript: bytes, label: bytes, mac_b64: str
) -> bool:
    """恒定时间校验 Finished MAC。"""
    expected = finished_mac(finished_key, transcript, label)
    return hmac.compare_digest(expected, mac_b64)


# ---------- 主机身份 (Ed25519) ----------


def generate_host_key() -> ed25519.Ed25519PrivateKey:
    """生成主机长期身份私钥。"""
    return ed25519.Ed25519PrivateKey.generate()


def load_or_create_host_key(path: str) -> ed25519.Ed25519PrivateKey:
    """加载主机身份私钥; 不存在则生成并以 0600 权限落盘。"""
    if os.path.exists(path):
        with open(path, "rb") as f:
            return serialization.load_pem_private_key(f.read(), password=None)

    key = generate_host_key()
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, pem)
    finally:
        os.close(fd)
    return key


def host_public_raw(private_key: ed25519.Ed25519PrivateKey) -> bytes:
    """导出主机公钥原始字节。"""
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def fingerprint_from_public(public_bytes: bytes) -> str:
    """主机指纹: 公钥的 SHA-256 摘要 hex。"""
    return hashlib.sha256(public_bytes).hexdigest()


def verify_fingerprint(expected: str, actual: str) -> bool:
    """恒定时间比较指纹, 避免时序侧信道。"""
    return hmac.compare_digest(expected.strip().lower(), actual.strip().lower())


def sign_transcript(private_key: ed25519.Ed25519PrivateKey, transcript: bytes) -> str:
    """用主机私钥对握手 transcript 签名; 把身份绑定到本次会话。"""
    return _b64e(private_key.sign(transcript))


def verify_transcript_signature(
    public_bytes: bytes, signature_b64: str, transcript: bytes
) -> bool:
    """用主机公钥校验 transcript 签名。"""
    try:
        public_key = ed25519.Ed25519PublicKey.from_public_bytes(public_bytes)
        public_key.verify(_b64d(signature_b64), transcript)
        return True
    except Exception:
        return False


# ---------- AES-256-GCM 会话加密 ----------


def aes_encrypt(key: bytes, plaintext: bytes, associated: bytes = b"") -> dict:
    """AES-GCM 加密, 返回 nonce + 密文(含认证标签) 的 base64 字段。"""
    if len(key) != AES_KEY_LEN:
        raise ValueError("session key must be 32 bytes (AES-256)")
    aesgcm = AESGCM(key)
    nonce = secrets.token_bytes(GCM_NONCE_LEN)
    ciphertext = aesgcm.encrypt(nonce, plaintext, associated)
    return {"nonce": _b64e(nonce), "ciphertext": _b64e(ciphertext)}


def aes_decrypt(key: bytes, packet: dict, associated: bytes = b"") -> bytes:
    """AES-GCM 解密; 认证标签校验失败会抛异常。"""
    if len(key) != AES_KEY_LEN:
        raise ValueError("session key must be 32 bytes (AES-256)")
    aesgcm = AESGCM(key)
    nonce = _b64d(packet["nonce"])
    ciphertext = _b64d(packet["ciphertext"])
    return aesgcm.decrypt(nonce, ciphertext, associated)


def auth_associated_data(session_id: str, seq: int) -> bytes:
    """AUTH 帧的附加认证数据: 把密文绑定到会话与序号。"""
    return f"AUTH|{session_id}|{seq}".encode("utf-8")


# ---------- 密码慢哈希 (bcrypt) ----------


def hash_password(password: str) -> str:
    """生成 bcrypt 慢哈希摘要 (内含盐), 可直接入库。"""
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12)).decode("ascii")


def verify_password(password: str, stored_hash: str) -> bool:
    """校验提交密码与存储摘要是否一致。"""
    try:
        return bcrypt.checkpw(password.encode("utf-8"), stored_hash.encode("ascii"))
    except (ValueError, TypeError):
        return False


@lru_cache(maxsize=1)
def _dummy_hash() -> str:
    """惰性生成的假摘要, 用于用户不存在时做等时校验。"""
    return hash_password(secrets.token_urlsafe(16))


def dummy_verify(password: str) -> bool:
    """用户不存在时也消耗一次 bcrypt 时间, 抵抗用户名枚举。"""
    verify_password(password, _dummy_hash())
    return False


# ---------- 会话标识与重连令牌 ----------


def new_session_id() -> str:
    """128 bit 随机会话标识 (32 位 hex)。"""
    return secrets.token_hex(SESSION_ID_BYTES)


def new_reconnect_token() -> str:
    """一次性重连令牌明文 (只下发给客户端, 服务端存哈希)。"""
    return secrets.token_urlsafe(RECONNECT_TOKEN_BYTES)


def hash_token(token: str) -> str:
    """重连令牌的存储形式 (SHA-256 hex); 令牌本身是高熵随机值。"""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()
