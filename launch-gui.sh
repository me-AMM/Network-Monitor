#!/usr/bin/env bash
# One-click start of the window, used by the menu / desktop launcher that install.sh makes.
#  - when nmap was given permission with  ./install.sh --setcap  the program starts as your own user (no password,
#    and the tray icon can show)
#  - otherwise it asks for the admin password (pkexec) so nmap can find MAC addresses and the operating system
cd "$(dirname "$(readlink -f "$0")")" || exit 1
HERE="$(pwd)"

if [ -x "$HERE/.venv/bin/python" ]; then PY="$HERE/.venv/bin/python"; else PY="$(command -v python3)"; fi

has_caps() {
    command -v getcap >/dev/null 2>&1 || return 1
    getcap "$(readlink -f "$(command -v nmap)" 2>/dev/null)" 2>/dev/null | grep -q cap_net_raw
}

if [ "$(id -u)" -eq 0 ] || has_caps; then
    exec "$PY" "$HERE/app.py" "$@"
fi

if command -v pkexec >/dev/null 2>&1; then
    # let the root process draw on this desktop
    command -v xhost >/dev/null 2>&1 && xhost +SI:localuser:root >/dev/null 2>&1
    exec pkexec /usr/bin/env \
        DISPLAY="$DISPLAY" XAUTHORITY="${XAUTHORITY:-$HOME/.Xauthority}" \
        WAYLAND_DISPLAY="$WAYLAND_DISPLAY" XDG_RUNTIME_DIR="$XDG_RUNTIME_DIR" \
        DBUS_SESSION_BUS_ADDRESS="$DBUS_SESSION_BUS_ADDRESS" \
        "$PY" "$HERE/app.py" "$@"
fi

# no pkexec: start without the extra permissions
exec "$PY" "$HERE/app.py" "$@"
