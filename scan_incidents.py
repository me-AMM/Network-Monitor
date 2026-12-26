"""Opens, keeps and closes scan incidents in incident_reports.csv (same file as the ping incidents).

Each device (see device_ids.py) has two baselines, one per scan type: the first Quick scan and the first Deep scan (or the one
you accept as normal). A scan is only compared with the baseline of its own type, so a Quick scan never
reports ports as "new" just because it looked at fewer ports than a Deep scan.

Who may close what:
- A Quick scan closes only incidents a Quick scan found, and only for ports the Quick scan looked at.
- A Deep scan closes its own incidents, and also Quick incidents it can judge (it looks at every port the
  Quick scan looks at).
- A port the baseline scan did not look at (an upgrade or a new rule added it) is never "new". The first scan that
  does look at it adds it to the baseline (_learn_added_ports). A risky service there still opens its incident.
- A UDP scan and the TCP scans never touch each other's incidents: their types say "UDP port 161" and "port 161".
  A UDP port without an answer is unknown, so it is not in the list of ports that the scan looked at.
- "Accept as normal" closes the change incidents (new port, software, MAC) of that scan type.
  Accepting a Deep scan also closes the Quick ones and starts a fresh Quick baseline.
"""
import json, os, re

import device_ids, monitor, parser

PREFIXES = monitor.SCAN_PREFIXES
CHANGE_PREFIXES = ("New open port", "Software changed", "Device changed")
QUICK, DEEP, UDP = "Quick", "Deep", "UDP"
SCAN_DIR = os.path.join(monitor.DATA_DIR, "scans")
_PORT_KEY = re.compile(r"\((?:UDP )?port (\d+)\)$")


def _baseline_path(name, kind=DEEP):
    return device_ids.file_path(SCAN_DIR, "baseline", name, kind)


def load_baseline(name, kind=DEEP):
    try:
        with open(_baseline_path(name, kind), encoding="utf-8") as f:
            base = json.load(f)
        base.setdefault("scan_type", kind)
        return base
    except (OSError, ValueError):
        return None


def save_baseline(name, scan, kind=None):
    os.makedirs(SCAN_DIR, exist_ok=True)
    kind = kind or scan.get("scan_type") or DEEP
    with open(_baseline_path(name, kind), "w", encoding="utf-8") as f:
        json.dump(scan, f)


def drop_baseline(name, kind):
    try:
        os.remove(_baseline_path(name, kind))
    except OSError:
        pass


def _family(os_guess):
    return (os_guess.split() or [""])[0].lower()


def _covered(*scans):
    """Ports every one of these scans looked at. None means not known (then nothing is filtered)."""
    out = None
    for s in scans:
        ports = parser.port_set((s or {}).get("scanned_ports", ""))
        if ports is not None:
            out = ports if out is None else out & ports
    return out


def _looked_at(base):
    """The ports a baseline can judge. Very old baselines have no list: then only the ports that were open."""
    return parser.port_set(base.get("scanned_ports", "")) or {p["port"] for p in base.get("ports", [])}


def _learn_added_ports(name, scan, base, kind):
    """Adds the ports this scan looked at and the baseline did not. Ports the baseline knows are not touched."""
    known = _looked_at(base)
    added = (parser.port_set(scan.get("scanned_ports", "")) or set()) - known
    if not added:
        return
    base["ports"] = base.get("ports", []) + [p for p in scan["ports"] if p["port"] in added]
    base["scanned_ports"] = parser.port_text(known | added)
    save_baseline(name, base, kind)
    monitor.log_text(f"{monitor.now()} | {name:<10} | {kind} scan now also checks {len(added)} more ports; what is open there now counts as normal")


def _wanted(scan, findings, base, limit=None):
    """The incidents this scan says should be open, compared with `base` (a baseline of the same type).
    limit = only look at these ports (None = all)."""
    inside = (lambda n: True) if limit is None else (lambda n: n in limit)
    label = "UDP port" if scan.get("scan_type") == UDP else "port"
    want, risky = {}, set()
    for f in findings:
        if f["opens_incident"] and f["known"] and inside(f["port"]):
            want[f"Risky service open ({label} {f['port']})"] = (f["risk"], f"{f['title']}: {f['meaning']} How to fix it: {f['action']} How sure: {f['sure']}")
            risky.add(f["port"])
    if not base:
        return want
    known = _looked_at(base)
    no_lists = _covered(scan, base) is None              # nmap always writes the list; only hand-made scans have none
    seen_by_both = lambda n: (no_lists or n in known) and inside(n)
    old = {p["port"]: p for p in base.get("ports", [])}
    for p in scan["ports"]:
        n = p["port"]
        if not seen_by_both(n):
            continue
        if n not in old:
            if n not in risky:
                want[f"New open port ({label} {n})"] = ("Medium", f"{label[0].upper()}{label[1:]} {n} ({p['service'] or 'unknown service'}) was not open in the first {scan.get('scan_type', '').lower() or 'saved'} scan of this device.")
        else:
            a = f"{old[n]['product']} {old[n]['version']}".strip()
            b = f"{p['product']} {p['version']}".strip()
            if a and b and a != b:
                want[f"Software changed ({label} {n})"] = ("Medium", f"Software on {label} {n} changed from {a} to {b}.")
    if scan.get("scan_type") == UDP:
        return want                                      # the TCP scans watch the MAC address and the operating system
    if _family(base.get("os_guess", "")) and _family(scan.get("os_guess", "")) and _family(base["os_guess"]) != _family(scan["os_guess"]):
        want["Software changed (OS)"] = ("Medium", f"Operating system changed from {base['os_guess']} to {scan['os_guess']}.")
    if base.get("mac") and scan.get("mac") and base["mac"].lower() != scan["mac"].lower():
        want["Device changed (MAC)"] = ("Medium", "A different device now answers at this IP address (its MAC address changed).")
    return want


def _quick_may_close(key, covered):
    """A Quick scan only judges ports it looked at (and the MAC). It never judges the operating system."""
    if key.endswith("(MAC)"):
        return True
    m = _PORT_KEY.search(key)
    if not m:
        return False
    return covered is None or int(m.group(1)) in covered


def _open_scan_incidents(name, kind):
    """The open incidents this type of scan may look at: UDP only its own, Quick and Deep everything else."""
    return {r["incident_type"]: r for r in monitor.open_incidents(name)
            if r["incident_type"].startswith(PREFIXES) and (r["found_by"] == UDP) == (kind == UDP)}


def _kind(scan):
    return scan["scan_type"] if scan.get("scan_type") in (QUICK, UDP) else DEEP


def process_scan(name, scan, findings, opened=None):
    """Applies the incident rules. Returns the ids of incidents opened or closed.
    opened (a list) receives the types of the incidents this scan opened."""
    if scan.get("status") != "ok":
        return []                                   # a failed scan is a message, not an incident
    kind = _kind(scan)
    base = load_baseline(name, kind)
    if base is None:
        save_baseline(name, scan, kind)
    want = _wanted(scan, findings, base)
    changed = []
    with monitor.FILE_LOCK:
        open_now = _open_scan_incidents(name, kind)
        for key, (severity, details) in want.items():
            if key not in open_now:
                iid = monitor.create_incident(name, scan["ip"], monitor.now(), details, key, severity, found_by=kind)
                if iid:
                    changed.append(iid)
                    if opened is not None:
                        opened.append(key)

        if kind in (QUICK, UDP):
            covered = _covered(scan) or set()            # an empty list means: this scan could judge no port
            close = [k for k, row in open_now.items()
                     if row["found_by"] == kind and k not in want and _quick_may_close(k, covered)]
        else:
            qbase = load_baseline(name, QUICK)
            quick_ports = _covered(qbase) if qbase else None
            quick_view = _wanted(scan, findings, qbase, limit=quick_ports)
            open_ports = {p["port"] for p in scan["ports"]}
            close = []
            for k, row in open_now.items():
                if row["found_by"] == QUICK:
                    if k.startswith("Software changed"):
                        # versions from a Deep scan are worded differently from a Quick scan, so only a
                        # closed port settles this one
                        m = _PORT_KEY.search(k)
                        if m and int(m.group(1)) not in open_ports:
                            close.append(k)
                    elif k not in quick_view:
                        close.append(k)
                elif k not in want:
                    close.append(k)
        for k in close:
            monitor.resolve_incident(name, monitor.now(), None, k)
            changed.append(open_now[k]["incident_id"])
    if base:
        _learn_added_ports(name, scan, base, kind)
    return changed


def accept_baseline(name, scan):
    """The user says this scan is normal. Saves it as the baseline and closes the change incidents it explains."""
    kind = _kind(scan)
    save_baseline(name, scan, kind)
    if kind == DEEP:
        drop_baseline(name, QUICK)             # the next Quick scan becomes the new Quick baseline
    with monitor.FILE_LOCK:
        for key, row in _open_scan_incidents(name, kind).items():
            if key.startswith(CHANGE_PREFIXES) and (kind in (DEEP, UDP) or row["found_by"] == QUICK):
                monitor.resolve_incident(name, monitor.now(), row["details"] + " Accepted as normal.", key)
