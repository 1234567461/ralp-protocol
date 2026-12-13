"""RALP 下载页静态服务。

用法:
    python3 web/serve.py [端口]      # 默认 8080

页面:
    http://<本机IP>:8080/web/index.html
打包:
    http://<本机IP>:8080/ralp-prototype.zip

绑定 0.0.0.0 供同一网络内其他设备访问；若要从公网访问，
需要部署到静态托管平台或做端口转发 / 内网穿透。
"""

from __future__ import annotations

import http.server
import os
import sys

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
os.chdir(ROOT)


class Handler(http.server.SimpleHTTPRequestHandler):
    def end_headers(self) -> None:
        self.send_header("Cache-Control", "no-store")
        super().end_headers()


http.server.ThreadingHTTPServer.allow_reuse_address = True
with http.server.ThreadingHTTPServer(("0.0.0.0", PORT), Handler) as httpd:
    print(f"serving root: {ROOT}")
    print(f"page: http://0.0.0.0:{PORT}/web/index.html")
    print(f"zip : http://0.0.0.0:{PORT}/web/ralp-prototype.zip")
    httpd.serve_forever()
