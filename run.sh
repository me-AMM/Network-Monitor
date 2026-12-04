#!/usr/bin/env bash
# Starts the Network Monitor on Linux. Options are passed on, for example:
#   sudo ./run.sh                          the window (with the tray icon)
#   sudo ./run.sh --tray                   start hidden in the tray
#   sudo ./run.sh --headless               no window, web page only (also used when there is no screen)
#   sudo ./run.sh --headless --allow-scans ... and give the one-time permission to scan your own devices
#   ./run.sh --test-email                  send a test email with the settings in settings.json
#   ./run.sh                               as your own user, after  ./install.sh --setcap
cd "$(dirname "$0")"

PY=python3
[ -x .venv/bin/python ] && PY=.venv/bin/python

has_caps() {
    command -v getcap >/dev/null 2>&1 || return 1
    getcap "$(readlink -f "$(command -v nmap)" 2>/dev/null)" 2>/dev/null | grep -q cap_net_raw
}

if [ "$(id -u)" -ne 0 ] && ! has_caps; then
    echo "Tip: start with sudo (or run ./install.sh --setcap once) so nmap can find MAC addresses and the operating system."
fi

exec "$PY" app.py "$@"
