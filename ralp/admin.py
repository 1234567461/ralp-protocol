"""RALP 本地管理命令: 列出用户 / 添加用户 / 修改密码。

管理命令需要本地管理员密码鉴权，不能任意进程直接改用户表。

用法:
    python3 -m ralp.admin list
    python3 -m ralp.admin add <user> <password>
    python3 -m ralp.admin passwd <user> <new-password>

鉴权:
    - 首次运行自动生成管理员密码并显示一次;
    - 交互式输入密码 (不回显); 也可用环境变量 RALP_ADMIN_PASSWORD 提供;
    - 管理员密码哈希存于 data/admin.json, 与业务用户表分开。

业务用户和密码存到 data/users.json; 服务端启动自动加载, 运行中也会热重载。
"""

from __future__ import annotations

import getpass
import json
import os
import secrets
import sys

from . import crypto
from .server import RalpServer

ADMIN_FILE = os.path.join(RalpServer.DATA_DIR, "admin.json")


def _read_admin_store() -> dict:
    with open(ADMIN_FILE, encoding="utf-8") as f:
        return json.load(f)


def ensure_admin() -> str | None:
    """首次运行创建管理员账号; 返回生成的明文密码, 已存在则返回 None。"""
    if os.path.exists(ADMIN_FILE):
        return None
    plain = secrets.token_urlsafe(12)
    record = {"admin": crypto.hash_password(plain)}
    tmp = ADMIN_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(record, f, ensure_ascii=False, indent=2)
    os.replace(tmp, ADMIN_FILE)
    return plain


def authenticate() -> bool:
    stored = _read_admin_store()
    provided = os.environ.get("RALP_ADMIN_PASSWORD") or getpass.getpass("admin password: ")
    return crypto.verify_password(provided, stored["admin"])


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__)
        return 1

    cmd, args = argv[0], argv[1:]

    generated = ensure_admin()
    if generated:
        print(f"generated admin password: {generated}")
        print("set RALP_ADMIN_PASSWORD=<password> to skip the prompt")

    if not authenticate():
        print("error: admin authentication failed")
        return 1

    server = RalpServer()
    server._load_users()

    if cmd == "list":
        if not server.users:
            print("(no users)")
            return 0
        for name in server.users:
            print(name)
        return 0

    if cmd == "add" and len(args) == 2:
        server.add_user(args[0], args[1])
        print(f"added user: {args[0]}")
        return 0

    if cmd == "passwd" and len(args) == 2:
        try:
            server.change_password(args[0], args[1])
        except KeyError as exc:
            print(f"error: {exc}")
            return 1
        print(f"password updated: {args[0]}")
        return 0

    print(__doc__)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
