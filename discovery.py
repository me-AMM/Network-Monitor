"""Finds the devices on the PC's own network (a /24) and suggests which ones to monitor."""
import ipaddress, os, re, socket, subprocess, time

import monitor, parser, scanner, explain, shared

SCAN_DIR = os.path.join(monitor.BASE_DIR, "scans")
ARP_RE = re.compile(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})\s+(\w+)")


def local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))                  # no data is sent, this only picks the right network card
        return s.getsockname()[0]
    except OSError:
        try:
            return socket.gethostbyname(socket.gethostname())
        except OSError:
            return "127.0.0.1"
    finally:
        s.close()


def _run(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=10,
                              stdin=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""


def _neighbours():
    """(ip, mac, kind) from the computer's ARP table (arp -a). kind is 'dynamic' for an entry it learned from the network."""
    return ARP_RE.findall(_run(["arp", "-a"]))


def _arp(net):
    found = []
    for ip, mac, kind in _neighbours():
        try:
            addr = ipaddress.IPv4Address(ip)
        except ValueError:
            continue
        if addr in net and addr not in (net.network_address, net.broadcast_address) and kind.lower() == "dynamic":
            found.append({"ip": ip, "mac": mac.replace("-", ":").upper(), "vendor": "", "hostname": ""})
    return found


def suggest_name(device, taken):
    base = device["hostname"].split(".")[0] or device["vendor"].split()[0] if (device["hostname"] or device["vendor"]) else "device"
    base = re.sub(r"[^A-Za-z0-9_.\-]", "", base)[:14] or "device"
    name = f"{base}-{device['ip'].split('.')[-1]}"
    n = 2
    while name.lower() in taken:
        name = f"{base}-{device['ip'].split('.')[-1]}-{n}"[:20]
        n += 1
    taken.add(name.lower())
    return name[:20]


def discover():
    nmap = scanner.find_nmap()
    if not nmap:
        raise RuntimeError("nmap is not installed. Install it from https://nmap.org/download (the setup offers to do this), then try again.")
    net = ipaddress.ip_network(local_ip() + "/24", strict=False)
    me = local_ip()
    os.makedirs(SCAN_DIR, exist_ok=True)
    out = os.path.join(SCAN_DIR, "discovery.xml")
    try:
        scanner.run_nmap([nmap, "-sn", "-T4", "-oX", out, str(net)], 240)
    except subprocess.TimeoutExpired:
        raise RuntimeError("The network scan took too long and was stopped.")
    except OSError:
        raise RuntimeError("nmap could not be started.")
    found = {d["ip"]: d for d in parser.parse_discovery(out)}
    for d in _arp(net):                             # devices that answered nmap's probes are now in the ARP table
        found.setdefault(d["ip"], d)
    found.pop(me, None)
    devices = []
    for d in found.values():
        d["type"] = explain.device_type({"vendor": d["vendor"], "hostname": d["hostname"], "os_guess": "", "ports": []})
        d["rank"] = explain.rank(d["type"])
        devices.append(d)
    devices.sort(key=lambda d: (d["rank"], ipaddress.IPv4Address(d["ip"])))
    return {"network": str(net), "devices": devices}


# ---------------------------------------------------------------- a device that moved to a new IP address

def local_ips():
    """Every IPv4 address of this PC (all network cards, including VMware ones)."""
    ips = {local_ip()}
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ips.add(info[4][0])
    except OSError:
        pass
    return {ip for ip in ips if not ip.startswith("127.")}


def on_local_network(ip):
    """MAC addresses are only visible on this PC's own networks (not across a router)."""
    try:
        net = ipaddress.ip_network(ip + "/24", strict=False)
        return any(ipaddress.IPv4Address(me) in net for me in local_ips())
    except ValueError:
        return False


def _norm_mac(mac):
    return (mac or "").replace("-", ":").upper()


def sweep_subnet(ip):
    """One cheap sweep (nmap -sn, then the ARP table) of the /24 around `ip`. Returns {MAC: {ip, ...}}.
    Empty when the /24 is not one of this PC's own networks (MACs are not visible across a router)."""
    nmap = scanner.find_nmap()
    if not nmap or not on_local_network(ip):
        return {}
    net = ipaddress.ip_network(ip + "/24", strict=False)
    os.makedirs(SCAN_DIR, exist_ok=True)
    out = os.path.join(SCAN_DIR, f"sweep_{net.network_address}.xml")
    try:
        scanner.run_nmap([nmap, "-sn", "-n", "-T4", "-oX", out, str(net)], 120)
        found = parser.parse_discovery(out)
    except (OSError, subprocess.TimeoutExpired):
        found = []
    finally:
        try:
            os.remove(out)
        except OSError:
            pass
    seen = {}
    for d in found + _arp(net):
        if d["mac"]:
            seen.setdefault(_norm_mac(d["mac"]), set()).add(d["ip"])
    return seen


def moved_to(ip, mac, seen):
    """The new addresses (not `ip`) where `mac` answered in a sweep result."""
    hits = set(seen.get(_norm_mac(mac), set())) - {ip}
    return sorted(hits, key=ipaddress.IPv4Address)


def sweep_for_mac(ip, mac):
    """Never changes anything; only reports where the MAC answers now."""
    return moved_to(ip, mac, sweep_subnet(ip)) if mac else []
