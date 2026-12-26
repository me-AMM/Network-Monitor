"""Runs nmap on one IP address and returns the scan dictionary.

Quick scan: every port that has a rule plus the 200 most common TCP ports, light version check, no DNS, no OS detection.
Deep scan:  every port that has a rule plus the 1,000 most common, full version check and OS detection (as
            Administrator). On demand only.
UDP scan:   the ports whose rule says udp. Once a day per device. First a quick look, then a version check of only the
            ports that answered: checking silent ports takes many times longer and rarely tells us more.

Do not add nmap's --open option: it leaves out devices without open ports, so they look switched off.
"""
import glob, ipaddress, json, os, re, shutil, subprocess, sys, threading, time

import monitor, parser, rules

SCAN_DIR = os.path.join(monitor.DATA_DIR, "scans")
NMAP_PATHS = [r"C:\Program Files (x86)\Nmap\nmap.exe", r"C:\Program Files\Nmap\nmap.exe"]

QUICK, DEEP, UDP = "Quick", "Deep", "UDP"
QUICK_ARGS = ["-sV", "--version-light", "-n", "--max-retries", "1",
              "--host-timeout", "90s", "-T4"]
DEEP_ARGS = ["-sV", "-T4", "--host-timeout", "240s"]
COMMON = {QUICK: 200, DEEP: 1000}          # how many of nmap's most common ports are added to the rule ports
UDP_ARGS = ["-sU", "-n", "--max-retries", "1", "--host-timeout", "240s", "-T4"]
TIMEOUT = {QUICK: 120, DEEP: 300, UDP: 300}          # seconds before the app stops a stuck nmap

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


def common_ports(nmap, how_many):
    """The most common open TCP ports, from the list that comes with nmap. (nmap cannot combine its own
    --top-ports option with a list of ports.) If that list is missing: ports 1 to 1024."""
    seen = {}
    try:
        with open(os.path.join(os.path.dirname(nmap), "nmap-services"), encoding="utf-8", errors="replace") as f:
            for line in f:                                 # name <tab> 22/tcp <tab> how often it was found open
                m = re.match(r"\S+\s+(\d+)/tcp\s+([\d.]+)", line)
                if m:
                    seen[int(m.group(1))] = float(m.group(2))
    except OSError:
        pass
    return set(sorted(seen, key=seen.get, reverse=True)[:how_many]) or set(range(1, 1025))


def tcp_ports(nmap, kind):
    """What a scan looks at: every port that has a rule (yours too) and the common ports."""
    try:
        with_rule = set(rules.load_rules())
    except rules.RulesError:                               # scanflow.build_result reports this
        with_rule = set()
    return parser.port_text(with_rule | common_ports(nmap, COMMON[kind]))


def udp_ports():
    try:
        return parser.port_text(n for n, r in rules.load_rules().items() if "udp" in r["protocol"])
    except rules.RulesError:                               # scanflow.build_result reports this
        return "161"


def build_command(nmap, ip, kind, out, admin):
    if kind == UDP:
        return [nmap] + UDP_ARGS + ["-p", udp_ports(), "-oX", out, ip]
    args = QUICK_ARGS if kind == QUICK else (["-O"] if admin else []) + DEEP_ARGS
    return [nmap] + args + ["-p", tcp_ports(nmap, kind), "-oX", out, ip]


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


def _identify_udp(nmap, ip, scan, out):
    """The second, slower step: ask only the ports that answered what they are. Without a result they stay "not confirmed"."""
    if scan["status"] != "ok" or not scan["ports"]:
        return
    second = out[:-4] + "_names.xml"
    try:
        with _SLOTS:
            run_nmap([nmap] + UDP_ARGS + ["-sV", "--version-light", "-p", parser.port_text(p["port"] for p in scan["ports"]),
                                          "-oX", second, ip], TIMEOUT[UDP])
        named = {p["port"]: p for p in parser.parse_xml(second)["ports"]}
        scan["ports"] = [named.get(p["port"], p) for p in scan["ports"]]
    except (subprocess.TimeoutExpired, OSError):
        pass
    finally:
        if os.path.exists(second):
            os.remove(second)


def scan_device(ip, kind=DEEP):
    kind = kind if kind in (QUICK, UDP) else DEEP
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
    if kind == UDP:
        _identify_udp(nmap, ip, scan, out)
    if kind == DEEP and not admin:
        scan["note"] = "Run the app as Administrator for operating-system detection."
    _clean_old(ip, kind)
    return scan


if __name__ == "__main__":
    print(json.dumps(scan_device(sys.argv[1] if len(sys.argv) > 1 else "",
                                 sys.argv[2] if len(sys.argv) > 2 else DEEP), indent=2))
