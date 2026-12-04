"""Runs nmap on one IP address and returns the scan dictionary.

Quick scan: the 200 most common TCP ports, light version check, no DNS, no OS detection. A few seconds per device.
Deep scan:  the 1,000 most common TCP ports, full version check and OS detection (as Administrator). On demand only.
"""
import functools, glob, ipaddress, json, os, platform, shutil, subprocess, sys, threading, time

import monitor, parser

SCAN_DIR = os.path.join(monitor.BASE_DIR, "scans")
NMAP_PATHS = [r"C:\Program Files (x86)\Nmap\nmap.exe", r"C:\Program Files\Nmap\nmap.exe"]

QUICK, DEEP = "Quick", "Deep"
QUICK_ARGS = ["-sV", "--version-light", "--top-ports", "200", "-n", "--max-retries", "1",
              "--host-timeout", "90s", "--open", "-T4"]
DEEP_ARGS = ["-sV", "--open", "-T4", "--host-timeout", "240s"]
TIMEOUT = {QUICK: 120, DEEP: 300}          # seconds before the app stops a stuck nmap

# How many nmap runs may work at the same time. One run per device keeps results coming in as each device
# finishes. Measure in your own lab with:  python benchmark.py  and change this number if needed.
MAX_PARALLEL = 6
_SLOTS = threading.BoundedSemaphore(MAX_PARALLEL)


def find_nmap():
    found = shutil.which("nmap")
    if found:
        return found
    return next((p for p in NMAP_PATHS if os.path.exists(p)), None)


def _is_root():
    try:
        if platform.system() == "Windows":
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False


@functools.lru_cache(maxsize=1)
def has_setcap():
    """Linux: nmap was given raw-network rights with  ./install.sh --setcap  (so it can scan fully without root)."""
    if platform.system() != "Linux":
        return False
    nmap, getcap = find_nmap(), shutil.which("getcap") or "/usr/sbin/getcap"
    if not nmap or not os.path.exists(getcap):
        return False
    try:
        out = subprocess.run([getcap, os.path.realpath(nmap)], capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.TimeoutExpired):
        return False
    return "cap_net_raw" in out


def is_admin():
    """True when nmap can do everything (OS detection, MAC addresses): Administrator on Windows,
    root on Linux, or a Linux nmap with setcap rights."""
    return _is_root() or has_setcap()


def _privileged():
    """With setcap (not root) nmap must be told that it may use its raw-network rights."""
    return ["--privileged"] if not _is_root() and has_setcap() else []


def run_nmap(cmd, timeout):
    extra = {"creationflags": subprocess.CREATE_NO_WINDOW} if platform.system() == "Windows" else {}
    if len(cmd) > 1 and cmd[1] != "--privileged":
        cmd = cmd[:1] + _privileged() + cmd[1:]
    return subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout,
                          stdin=subprocess.DEVNULL, **extra)


def build_command(nmap, ip, kind, out, admin):
    if kind == QUICK:
        return [nmap] + QUICK_ARGS + ["-oX", out, ip]
    return [nmap] + (["-O"] if admin else []) + DEEP_ARGS + ["-oX", out, ip]


def _failed(ip, kind, error):
    scan = parser.empty_scan(ip, "error", error)
    scan["scan_type"] = kind
    return scan


def _clean_old(ip, kind):
    """Keeps only the newest XML file per device and scan type (and removes version 1 files)."""
    files = sorted(glob.glob(os.path.join(SCAN_DIR, f"{ip}_{kind.lower()}_*.xml")))[:-1]
    files += glob.glob(os.path.join(SCAN_DIR, f"{ip}_2*.xml"))
    for old in files:
        try:
            os.remove(old)
        except OSError:
            pass


def scan_device(ip, kind=DEEP):
    kind = QUICK if kind == QUICK else DEEP
    try:
        ip = str(ipaddress.IPv4Address(str(ip).strip()))
    except ValueError:
        return _failed(str(ip), kind, "That is not a valid IPv4 address.")
    nmap = find_nmap()
    if not nmap:
        return _failed(ip, kind, "nmap is not installed. Run build.bat to install it.")
    os.makedirs(SCAN_DIR, exist_ok=True)
    stamp = time.strftime("%Y%m%d_%H%M%S") + f"{int(time.time() * 1000) % 1000:03d}"
    out = os.path.join(SCAN_DIR, f"{ip}_{kind.lower()}_{stamp}.xml")
    admin = is_admin()
    cmd = build_command(nmap, ip, kind, out, admin)
    try:
        with _SLOTS:
            proc = run_nmap(cmd, TIMEOUT[kind])
            if proc.returncode != 0 and "-O" in cmd:          # OS detection needs Npcap; try again without it
                proc = run_nmap(build_command(nmap, ip, kind, out, False), TIMEOUT[kind])
    except subprocess.TimeoutExpired:
        return _failed(ip, kind, "The scan took too long and was stopped.")
    except OSError:
        return _failed(ip, kind, "nmap could not be started.")
    if not os.path.exists(out):
        first = (proc.stderr or "").strip().splitlines()
        return _failed(ip, kind, first[0][:120] if first else "The scan failed.")
    scan = parser.parse_xml(out)
    scan["ip"] = scan["ip"] or ip
    scan["scan_type"] = kind
    if kind == DEEP and not admin:
        scan["note"] = ("Run the app as Administrator for operating-system detection." if platform.system() == "Windows"
                        else "Start the app with sudo (or run ./install.sh --setcap once) for operating-system detection.")
    _clean_old(ip, kind)
    return scan


if __name__ == "__main__":
    print(json.dumps(scan_device(sys.argv[1] if len(sys.argv) > 1 else "",
                                 sys.argv[2] if len(sys.argv) > 2 else DEEP), indent=2))
