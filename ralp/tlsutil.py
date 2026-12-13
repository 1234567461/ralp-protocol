"""RALP TLS 通道封装.

原型说明:
- 服务端 / 客户端在普通 TCP 连接之上再包一层 TLS, RALP 消息帧照常跑在加密隧道里;
- 证书为本地自签证书, 首次运行自动生成到 ``data/certs/`` (运行时目录, 不进 Git);
- 演示环境关闭主机名校验与链校验; 生产环境必须换成受信任 CA 签发的证书,
  并开启 ``check_hostname`` / 证书链校验。

密码学分工不变: TLS 只负责传输通道加密; 协议层的会话密钥、凭证加密与慢哈希认证
仍由 ``crypto.py`` 负责。
"""

from __future__ import annotations

import datetime
import hashlib
import ipaddress
import os
import ssl

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

#: 原型默认开启 TLS; 置为 False 可退回裸 TCP 仅用于本地调试。
USE_TLS = True

DATA_DIR = os.path.join(os.path.dirname(__file__), "..", "data")
CERT_DIR = os.path.join(DATA_DIR, "certs")
CERT_FILE = os.path.join(CERT_DIR, "server.crt")
KEY_FILE = os.path.join(CERT_DIR, "server.key")


def _ensure_dir() -> None:
    os.makedirs(CERT_DIR, exist_ok=True)


def certificate_fingerprint(der: bytes) -> str:
    """证书 DER 编码的 SHA-256 指纹 (hex)。"""
    return hashlib.sha256(der).hexdigest()


def ensure_certificates() -> None:
    """证书或私钥缺失时生成一份自签证书 (CN=localhost, SAN 含 127.0.0.1)。"""
    _ensure_dir()
    if os.path.exists(CERT_FILE) and os.path.exists(KEY_FILE):
        return

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "localhost")]
    )
    now = datetime.datetime.now(datetime.timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .sign(private_key, hashes.SHA256())
    )

    key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    cert_pem = certificate.public_bytes(serialization.Encoding.PEM)

    with open(KEY_FILE, "wb") as f:
        f.write(key_pem)
    with open(CERT_FILE, "wb") as f:
        f.write(cert_pem)

    # 私钥仅本机可读。
    os.chmod(KEY_FILE, 0o600)


def build_server_context() -> ssl.SSLContext:
    """服务端 TLS 上下文, 加载自签证书链。"""
    ensure_certificates()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(CERT_FILE, KEY_FILE)
    return context


def wrap_server(raw_sock) -> ssl.SSLSocket:
    """把已 accept 的原始 socket 包成服务端 TLS 连接。"""
    return build_server_context().wrap_socket(raw_sock, server_side=True)


def build_client_context() -> ssl.SSLContext:
    """客户端 TLS 上下文。

    原型使用自签证书, 因此关闭链校验与主机名校验; 生产环境应:
    ``context.verify_mode = ssl.CERT_REQUIRED``、``check_hostname = True``,
    并用 ``load_verify_locations`` 加载受信任 CA。
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def wrap_client(raw_sock, server_hostname: str = "localhost") -> ssl.SSLSocket:
    """把已连接的原始 socket 包成客户端 TLS 连接。"""
    return build_client_context().wrap_socket(
        raw_sock, server_hostname=server_hostname
    )


if __name__ == "__main__":
    ensure_certificates()
    print(f"certificate: {CERT_FILE}")
    print(f"private key: {KEY_FILE}")
