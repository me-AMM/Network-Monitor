"""Turns nmap XML into the agreed scan dictionary."""
import re
import xml.etree.ElementTree as ET
from datetime import datetime


def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def empty_scan(ip="", status="ok", error=""):
    return {"ip": ip, "scanned_at": now(), "status": status, "error": error, "os_guess": "", "vendor": "",
            "mac": "", "hostname": "", "note": "", "ports": [], "scan_type": "", "scanned_ports": "", "unknown_ports": ""}


def port_set(spec):
    """'1,3-5,80' (nmap's list of the ports it tried) -> {1, 3, 4, 5, 80}. Empty text -> None (not known)."""
    if not spec:
        return None
    out = set()
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            a, b = part.split("-", 1)
            if a.isdigit() and b.isdigit():
                out.update(range(int(a), int(b) + 1))
        elif part.isdigit():
            out.add(int(part))
    return out or None


def port_text(ports):
    """The opposite of port_set: {1, 2, 3, 80} -> '1-3,80'."""
    out = []
    for p in sorted(ports):
        if out and p == out[-1][1] + 1:
            out[-1][1] = p
        else:
            out.append([p, p])
    return ",".join(str(a) if a == b else f"{a}-{b}" for a, b in out)


def _closed_ports(host):
    """nmap lists each closed port, or groups many of them in one <extraports> element."""
    out = {int(p.get("portid", 0)) for p in host.findall("ports/port")
           if p.find("state") is not None and p.find("state").get("state") == "closed"}
    for group in host.findall("ports/extraports[@state='closed']/extrareasons"):
        out |= port_set(group.get("ports", "")) or set()
    return out


# nmap's script mqtt-subscribe puts the text a message broker sends about itself ("mosquitto version 2.1.4", or only
# "2.1.4") where the service name belongs. Real service names have no spaces and do not start with a version number.
BROKER_TEXT = re.compile(r"\s|^\d+\.\d")


def parse_xml(path):
    scan = empty_scan()
    try:
        root = ET.parse(path).getroot()
    except (ET.ParseError, OSError):
        scan.update(status="error", error="The scan result could not be read.")
        return scan
    args = (root.get("args") or "").split()
    scan["ip"] = args[-1] if args else ""
    info = [s.get("services") or "" for s in root.findall("scaninfo")]      # one scan is only TCP or only UDP
    scan["scanned_ports"] = ",".join(i for i in info if i)
    # Only a completed scan of a device that answered is "ok". Every other status closes no incidents.
    finished, hosts = root.find("runstats/finished"), root.find("runstats/hosts")
    if finished is not None and finished.get("exit", "success") != "success":
        scan.update(status="error", error="nmap stopped before the scan was complete.")
        return scan
    host = root.find("host")
    state = host.find("status") if host is not None else None
    if host is None and hosts is not None and hosts.get("up", "0") != "0":
        scan.update(status="error", error="The device is up, but nmap gave no details about it.")
        return scan
    if host is None or (state is not None and state.get("state") != "up"):
        scan.update(status="host_down", error="The device did not answer the scan. It may be switched off or blocking scans.")
        return scan
    if host.get("timedout") == "true":
        scan.update(status="timeout", error="The device is up, but it answered too slowly and the scan ran out of time.")
        return scan
    for a in host.findall("address"):
        if a.get("addrtype") == "ipv4":
            scan["ip"] = a.get("addr") or scan["ip"]
        elif a.get("addrtype") == "mac":
            scan["mac"], scan["vendor"] = a.get("addr") or "", a.get("vendor") or ""
    name = host.find("hostnames/hostname")
    scan["hostname"] = (name.get("name") if name is not None else "") or ""
    for p in host.findall("ports/port"):
        st = p.find("state")
        if st is None or st.get("state") != "open":
            continue
        svc = p.find("service")
        get = (lambda k: (svc.get(k) or "") if svc is not None else "")
        scan["ports"].append({"port": int(p.get("portid", 0)), "protocol": p.get("protocol") or "tcp",
                              "service": get("name"), "product": get("product"), "version": get("version"),
                              "method": get("method"), "tunnel": get("tunnel"), "extra": get("extrainfo")})         # used by matching.py
        if BROKER_TEXT.search(scan["ports"][-1]["service"]):
            scan["ports"][-1].update(service="mqtt", product=scan["ports"][-1]["service"])
    if root.find("scaninfo[@protocol='udp']") is not None:
        # An answer means open, a "nothing here" reply means closed. Everything else is unknown.
        judged = {p["port"] for p in scan["ports"]} | _closed_ports(host)
        scan["unknown_ports"] = port_text((port_set(scan["scanned_ports"]) or set()) - judged)
        scan["scanned_ports"] = port_text(judged)
    best, best_acc = "", -1
    for m in host.findall("os/osmatch"):
        try:
            acc = int(m.get("accuracy") or 0)
        except ValueError:
            acc = 0
        if acc > best_acc:
            best, best_acc = m.get("name") or "", acc
    scan["os_guess"] = best
    return scan


def parse_discovery(path):
    """Result of `nmap -sn`: a list of {ip, mac, vendor, hostname}."""
    out = []
    try:
        root = ET.parse(path).getroot()
    except (ET.ParseError, OSError):
        return out
    for host in root.findall("host"):
        st = host.find("status")
        if st is not None and st.get("state") != "up":
            continue
        d = {"ip": "", "mac": "", "vendor": "", "hostname": ""}
        for a in host.findall("address"):
            if a.get("addrtype") == "ipv4":
                d["ip"] = a.get("addr") or ""
            elif a.get("addrtype") == "mac":
                d["mac"], d["vendor"] = a.get("addr") or "", a.get("vendor") or ""
        n = host.find("hostnames/hostname")
        d["hostname"] = (n.get("name") if n is not None else "") or ""
        if d["ip"]:
            out.append(d)
    return out
