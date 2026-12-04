#!/usr/bin/env bash
# Installs what the Network Monitor needs on Ubuntu, Kali or Debian (desktop or server).
#   ./install.sh              desktop: the window, the tray icon and a menu/desktop launcher
#   ./install.sh --server     no window: web page only (for a server without a screen)
#   ./install.sh --setcap     also let nmap scan fully WITHOUT root (OS detection, MAC addresses). Then the app runs as
#                             your own user: no password, and the tray icon works. Read the note in README.txt first.
#   ./install.sh --unsetcap   take that permission away again
#   ./install.sh --service    run it in the background as a system service (starts with the computer, no window)
#   ./install.sh --autostart  desktop: start the app hidden in the tray when you log in (needs --setcap)
#   ./install.sh --firewall   if the ufw firewall is on, open the web page port (1717) for your own networks
# Options can be combined, for example:  ./install.sh --server --service --firewall
# Run it as your normal user (it uses sudo itself for the system parts).
set -e
cd "$(dirname "$0")"
HERE="$(pwd)"

SERVER=0; SETCAP=0; UNSETCAP=0; SERVICE=0; AUTOSTART=0; FIREWALL=0
for arg in "$@"; do
    case "$arg" in
        --server)    SERVER=1 ;;
        --setcap)    SETCAP=1 ;;
        --unsetcap)  UNSETCAP=1 ;;
        --service)   SERVICE=1 ;;
        --autostart) AUTOSTART=1 ;;
        --firewall)  FIREWALL=1 ;;
        -h|--help)   sed -n '2,13p' "$0"; exit 0 ;;
        *) echo "Unknown option: $arg  (see ./install.sh --help)"; exit 2 ;;
    esac
done

if [ "$(id -u)" -eq 0 ] && [ -z "$SUDO_USER" ]; then
    OWNER=root
elif [ "$(id -u)" -eq 0 ]; then
    OWNER="$SUDO_USER"
else
    OWNER="$(id -un)"
fi
USER_HOME="$(getent passwd "$OWNER" | cut -d: -f6)"
CAPS="cap_net_raw,cap_net_admin+eip"

set_caps() {            # $1 = the capabilities, or -r to remove them
    path="$(command -v nmap || true)"
    [ -n "$path" ] || return 0
    if [ "$1" = "-r" ]; then sudo setcap -r "$(readlink -f "$path")" 2>/dev/null || true
    else sudo setcap "$1" "$(readlink -f "$path")"; fi
}

if [ "$UNSETCAP" = 1 ]; then
    set_caps -r
    echo "Removed. Start the program with sudo again (the launcher will ask for the admin password)."
    exit 0
fi

PACKAGES="python3 python3-venv python3-pip nmap iputils-ping iproute2 libcap2-bin"
[ "$SERVER" = 0 ] && PACKAGES="$PACKAGES python3-tk"

echo "== Installing system packages: $PACKAGES"
sudo apt-get update
sudo apt-get install -y $PACKAGES

if [ "$SERVER" = 0 ]; then
    # tray icon support (optional: when these are missing the program still works, the icon may just not show)
    # (package names differ between versions: pkexec on Ubuntu 24.04, policykit-1 on older ones)
    EXTRAS=""
    for p in python3-gi gir1.2-ayatanaappindicator3-0.1 gir1.2-appindicator3-0.1 pkexec policykit-1 x11-xserver-utils; do
        apt-cache show "$p" >/dev/null 2>&1 && EXTRAS="$EXTRAS $p"
    done
    sudo apt-get install -y $EXTRAS \
        || echo "(Tray extras were not installed. The tray icon may not show on your desktop.)"
fi

echo "== Setting up the Python packages in .venv"
python3 -m venv --system-site-packages .venv
.venv/bin/pip install --upgrade pip >/dev/null
if [ "$SERVER" = 1 ]; then
    .venv/bin/pip install --upgrade flask cheroot cryptography keyring
else
    .venv/bin/pip install --upgrade -r requirements.txt
fi
chmod +x run.sh launch-gui.sh
[ "$(id -u)" -eq 0 ] && chown -R "$OWNER" "$HERE" || true

if [ "$SETCAP" = 1 ]; then
    echo
    echo "== Letting nmap scan without root ($CAPS)"
    echo "Note: every user on this computer can now run nmap with raw-network rights."
    set_caps "$CAPS"
    echo "If nmap is updated by apt later, run  ./install.sh --setcap  again."
fi

# ---- launcher in the applications menu (and on the desktop)
if [ "$SERVER" = 0 ]; then
    ICON="$HERE/netmon.png"
    .venv/bin/python -c "import tray; tray.save_icon('netmon.png')" 2>/dev/null || ICON="utilities-system-monitor"
    entry() {           # $1 = extra arguments for the launcher
        printf '%s\n' "[Desktop Entry]" "Type=Application" "Name=Network Monitor" \
            "Comment=Ping lab devices, scan them and report incidents" \
            "Exec=\"$HERE/launch-gui.sh\"$1" "Icon=$ICON" "Terminal=false" \
            "Categories=Network;Monitor;" "StartupNotify=false"
    }
    install_entry() {   # $1 = folder, $2 = extra arguments
        mkdir -p "$1"
        entry "$2" > "$1/network-monitor.desktop"
        chmod +x "$1/network-monitor.desktop"
        [ "$(id -u)" -eq 0 ] && chown "$OWNER" "$1" "$1/network-monitor.desktop" || true
        command -v gio >/dev/null && gio set "$1/network-monitor.desktop" metadata::trusted true 2>/dev/null || true
        echo "Launcher created: $1/network-monitor.desktop"
    }
    install_entry "$USER_HOME/.local/share/applications" ""
    DESKTOP_DIR="$(sudo -u "$OWNER" xdg-user-dir DESKTOP 2>/dev/null || true)"
    [ -n "$DESKTOP_DIR" ] && [ -d "$DESKTOP_DIR" ] && install_entry "$DESKTOP_DIR" ""
    if [ "$AUTOSTART" = 1 ]; then
        if ! getcap "$(readlink -f "$(command -v nmap)")" 2>/dev/null | grep -q cap_net_raw; then
            echo "(--autostart works best with --setcap: otherwise it asks for the admin password at every login.)"
        fi
        install_entry "$USER_HOME/.config/autostart" " --tray"
    fi
fi

# ---- background service (systemd)
if [ "$SERVICE" = 1 ]; then
    if getcap "$(readlink -f "$(command -v nmap)")" 2>/dev/null | grep -q cap_net_raw && [ "$OWNER" != root ]; then
        RUN_AS="$OWNER"
    else
        RUN_AS=root
    fi
    echo "== Creating the service 'netmon' (runs as $RUN_AS, no window)"
    sudo tee /etc/systemd/system/netmon.service >/dev/null <<EOF
[Unit]
Description=Network Monitor (Project 76)
After=network-online.target
Wants=network-online.target

[Service]
User=$RUN_AS
WorkingDirectory=$HERE
ExecStart=$HERE/.venv/bin/python $HERE/app.py --headless
Restart=on-failure
RestartSec=10
# Environment=NETMON_SMTP_PASSWORD=your-app-password

[Install]
WantedBy=multi-user.target
EOF
    sudo systemctl daemon-reload
    sudo systemctl enable --now netmon
    echo "Service started. See it with:  systemctl status netmon     and its messages with:  journalctl -u netmon -f"
    echo "Scans stay off until you allow them once:  sudo $HERE/run.sh --headless --allow-scans  (then Ctrl+C)"
    echo "   ... or create the file $HERE/scan_consent.txt yourself, then:  sudo systemctl restart netmon"
fi

# ---- firewall (only when ufw is switched on)
if [ "$FIREWALL" = 1 ]; then
    if command -v ufw >/dev/null && sudo ufw status | grep -q "Status: active"; then
        for net in $(ip -4 -o addr show scope global | grep -vE ' (docker|br-|veth|virbr)' | awk '{print $4}'); do
            sub="$(python3 -c "import ipaddress,sys; print(ipaddress.ip_network(sys.argv[1], strict=False))" "$net")"
            sudo ufw allow from "$sub" to any port 1717 proto tcp comment "Network Monitor web page"
            echo "Opened the web page port 1717 for $sub"
        done
    else
        echo "The ufw firewall is not switched on, so nothing needed opening."
    fi
fi

echo
if [ "$SERVER" = 1 ]; then
    echo "Done. Start it with:   sudo ./run.sh --headless"
    echo "(the first time add --allow-scans to allow the automatic quick scans of your own devices)"
else
    echo "Done. Open \"Network Monitor\" from the applications menu or the desktop, or from a terminal:   sudo ./run.sh"
    if [ "$SETCAP" = 0 ]; then
        echo "The launcher asks for the admin password. The tray icon often cannot show for a program started as root;"
        echo "run  ./install.sh --setcap  to start it as your own user instead (see README.txt)."
    fi
    echo "GNOME shows tray icons only with the AppIndicator extension (sudo apt install gnome-shell-extension-appindicator)."
fi
