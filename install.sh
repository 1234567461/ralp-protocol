#!/bin/sh
# Install RALP into a local virtualenv and expose the `ralp` command.
set -eu

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
ROOT_DIR=$(cd "$SCRIPT_DIR" && pwd)
PYTHON=${PYTHON3:-python3}
VENV="$ROOT_DIR/.venv"
BIN_DIR=${RALP_BIN_DIR:-$HOME/.local/bin}

if [ ! -x "$VENV/bin/python" ]; then
    "$PYTHON" -m venv "$VENV"
fi

"$VENV/bin/pip" install -e "$ROOT_DIR"
mkdir -p "$BIN_DIR"
ln -sf "$VENV/bin/ralp" "$BIN_DIR/ralp"
chmod +x "$ROOT_DIR/bin/ralp"

printf 'installed: %s/ralp\n' "$BIN_DIR"
case ":$PATH:" in
    *":$BIN_DIR:"*) ;;
    *) printf 'note: add %s to PATH to use the ralp command\n' "$BIN_DIR" ;;
esac
