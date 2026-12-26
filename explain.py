"""Device type guess and a short plain-English summary. No AI, only templates."""
import csv, os

import monitor, parser

TYPES_FILE = monitor.data_file("device_types.csv")


def _types():
    try:
        with open(TYPES_FILE, newline="", encoding="utf-8-sig") as f:
            return [r for r in csv.DictReader(f) if r.get("keyword")]
    except OSError:
        return []


def device_type(scan):
    parts = [scan.get("vendor", ""), scan.get("hostname", ""), scan.get("os_guess", "")]
    for p in scan.get("ports", []):
        parts += [p.get("service", ""), p.get("product", ""), p.get("version", "")]
    blob = " ".join(parts).lower()
    for r in _types():
        if r["keyword"].strip().lower() in blob:
            return r["device_type"]
    return "Unknown device"


def rank(dtype):
    """Lower number = more interesting to monitor (used to order suggestions)."""
    t = dtype.lower()
    for words, n in ((("router", "network device", "firewall", "access point"), 0), (("storage", "server", "linux"), 1),
                     (("camera",), 2), (("printer",), 3), (("windows",), 4), (("android", "apple", "phone"), 6)):
        if any(w in t for w in words):
            return n
    return 5


def _udp_summary(scan, findings):
    n = len(findings)
    text = f"{n} UDP service{'s' if n != 1 else ''} answered." if n else "No UDP service answered."
    silent = len(parser.port_set(scan.get("unknown_ports", "")) or ())
    if silent:
        text += (f" {silent} port{'s' if silent != 1 else ''} gave no answer, so it is not known whether they are open or "
                 f"blocked: {scan['unknown_ports']}.")
    return text


def summary(scan, findings):
    if scan.get("status") != "ok":
        return f"The scan could not finish. {scan.get('error', '')}".strip()
    if scan.get("scan_type") == "UDP":
        return _udp_summary(scan, findings)
    dtype = device_type(scan)
    text = f"This looks like: {dtype.replace('Likely ', '').lower()}." if dtype != "Unknown device" else "The type of this device could not be worked out."
    if scan.get("os_guess"):
        text += f" It appears to run {scan['os_guess']}."
    risky = [f for f in findings if f["risk"] == "High"]
    medium = [f for f in findings if f["risk"] == "Medium"]
    unknown = [f for f in findings if not f["known"]]
    weak = sum(any(r["id"].startswith("CVE") for r in f.get("references", ())) for f in findings)
    if not findings:
        text += " No open ports were found."
    elif risky:
        names = "; ".join(f["title"] for f in risky[:3]) + (" and more" if len(risky) > 3 else "")
        text += f" {len(risky)} risky service{'s are' if len(risky) != 1 else ' is'} open: {names}."
    elif medium:
        text += f" {len(medium)} service{'s need' if len(medium) != 1 else ' needs'} a closer look."
    elif not weak:
        text += " No risky services were found."
    if weak:
        text += f" {weak} service{'s have' if weak != 1 else ' has'} a version with a possible known weakness."
    if unknown:
        text += f" {len(unknown)} service{'s were' if len(unknown) != 1 else ' was'} not recognised and should be checked."
    return text
