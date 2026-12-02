#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/netmod"
mkdir -p "$STATE_DIR"
LOG_FILE="$STATE_DIR/launcher.log"
exec >>"$LOG_FILE" 2>&1
cd "$ROOT"

has_runtime() {
    "$1" -c 'import PySide6, paramiko, psutil' >/dev/null 2>&1
}

PY=""
if [[ -x "$ROOT/.venv/bin/python" ]] && has_runtime "$ROOT/.venv/bin/python"; then
    PY="$ROOT/.venv/bin/python"
elif [[ -x "$HOME/.local/share/netmod/.venv/bin/python" ]] && has_runtime "$HOME/.local/share/netmod/.venv/bin/python"; then
    PY="$HOME/.local/share/netmod/.venv/bin/python"
elif command -v /usr/bin/python3 >/dev/null 2>&1 && has_runtime /usr/bin/python3; then
    PY=/usr/bin/python3
fi

if [[ -z "$PY" ]]; then
    MESSAGE="NetMod dependencies are missing. Run:\n\n$ROOT/setup-deps.sh\n\nStartup log: $LOG_FILE"
    echo -e "$MESSAGE"
    if command -v zenity >/dev/null 2>&1; then
        zenity --error --title="NetMod cannot start" --width=500 --text="$MESSAGE" || true
    fi
    exit 1
fi

exec "$PY" "$ROOT/netmod/app.py" "$@"
