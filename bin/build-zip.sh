#!/bin/sh
# 构建 RALP 源码打包到 web/ralp-prototype.zip（排除 Git、运行时数据与缓存）。
set -eu

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
ROOT_DIR=$(cd "$SCRIPT_DIR/.." && pwd)
cd "$ROOT_DIR"

python3 - <<'PY'
import os
import zipfile

root = os.getcwd()
out = os.path.join(root, "web", "ralp-prototype.zip")
exclude_dirs = {".git", "__pycache__", "data"}
exclude_files = {"web/ralp-prototype.zip"}

with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [name for name in dirnames if name not in exclude_dirs]
        for filename in filenames:
            full = os.path.join(dirpath, filename)
            rel = os.path.relpath(full, root)
            if rel in exclude_files:
                continue
            archive.write(full, rel)

print(out)
PY
