"""Runs nmap on one IP address and returns the scan dictionary.

Quick scan: the 200 most common TCP ports, light version check, no DNS, no OS detection. A few seconds per device.
Deep scan:  the 1,000 most common TCP ports, full version check and OS detection (as Administrator). On demand only.

Do not add nmap's --open option: it leaves out devices without open ports, so they look switched off.
"""
import glob, ipaddress, json, os, shutil, subprocess, sys, threading, time

import monitor, parser

SCAN_DIR = os.path.join(monitor.DATA_DIR, "scans")
NMAP_PATHS = [r"C:\Program Files (x86)\Nmap\nmap.exe", r"C:\Program Files\Nmap\nmap.exe"]

QUICK, DEEP = "Quick", "Deep"
QUICK_ARGS = ["-sV", "--version-light", "--top-ports", "200", "-n", "--max-retries", "1",
              "--host-timeout", "90s", "-T4"]
DEEP_ARGS = ["-sV", "-T4", "--host-timeout", "240s"]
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


def is_admin():
    """True when the app runs as Administrator, so nmap can do everything (OS detection, MAC addresses)."""
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def run_nmap(cmd, timeout):
    return subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout,
                          stdin=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW)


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
        return _failed(ip, kind, "nmap is not installed. Install it from https://nmap.org/download (the setup offers to do this), then try again.")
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
        scan["note"] = "Run the app as Administrator for operating-system detection."
    _clean_old(ip, kind)
    return scan


if __name__ == "__main__":
    print(json.dumps(scan_device(sys.argv[1] if len(sys.argv) > 1 else "",
                                 sys.argv[2] if len(sys.argv) > 2 else DEEP), indent=2))
