"""Compares the versions of the program in the lab, 3 rounds each, against lab/expected.csv.

    docker compose -f lab/compose.yaml up -d --build
    python lab/measure.py                 measures every version (about 40 minutes)
    python lab/measure.py fixed           only this version. The results of the others stay as they are
    python lab/measure.py check           only looks whether the lab is right
    python lab/measure.py report          only counts the saved results again

The raw results are in lab/results/. docs/LAB_RESULTS.md explains them.
"""
import csv, io, json, os, re, shutil, statistics, subprocess, sys, tarfile, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO, OUT = os.path.dirname(HERE), os.path.join(HERE, "results")
COMMITS = {"4.2.0": "146dd7767f979b03ec7bd8ba5df8e960db31018b", "4.3.0": "0a1fcaec1bd867c45bc43eb6333090425c558a65"}
VERSIONS = {"4.2.0": ["Quick", "Deep"], "4.3.0": ["Quick", "UDP", "Deep"], "fixed": ["Quick", "UDP", "Deep"]}      # fixed = the files here
ROUNDS = 3
with open(os.path.join(HERE, "expected.csv"), encoding="utf-8") as f:
    EXPECTED = list(csv.DictReader(f))


def docker(*args):
    return subprocess.run(["docker", *args], capture_output=True, text=True, check=True).stdout


def listening(container):
    """What really listens in a container, read from Linux itself and not from a scan: {("tcp", 23), ...}"""
    found = set()
    for proto, state in (("tcp", "0A"), ("udp", "07")):
        text = docker("exec", container, "sh", "-c", f"cat /proc/net/{proto} /proc/net/{proto}6 2>/dev/null; true")
        for line in text.splitlines():
            part = line.split()
            if len(part) > 3 and part[3] == state and part[1][6:8] != "7F":
                found.add((proto, int(part[1].split(":")[1], 16)))
    return found


def check_lab():
    """Stops when the lab is not closed off, or when a device is not what expected.csv says."""
    problems = []
    if docker("network", "inspect", "netmon-lab_lab", "-f", "{{.Internal}}").strip() != "true":
        problems.append("the lab network is not internal")
    if any(l.split()[1] == "00000000" for l in docker("exec", "netmon-lab-scanner-1", "cat", "/proc/net/route").splitlines()[1:]):
        problems.append("the scanner has a way out")
    if docker("ps", "--filter", "name=netmon-lab", "--format", "{{.Ports}}").count("->"):
        problems.append("a lab port is open on this PC")
    for device in dict.fromkeys(r["device"] for r in EXPECTED):
        want = {(r["protocol"], int(r["port"])) for r in EXPECTED if r["device"] == device and r["port"]}
        have = listening(f"netmon-lab-{device}-1")
        if want != have:
            problems.append(f"{device}: expected {sorted(want)}, really listening {sorted(have)}")
    print("\n".join(problems) or "The lab is closed off, and every device runs exactly what expected.csv says.")
    return not problems


def measure(only):
    work = tempfile.mkdtemp(prefix="netmon_lab_")
    program = {"fixed": REPO}
    for version in set(only) & set(COMMITS):
        program[version] = os.path.join(work, "program-" + version)
        source = subprocess.run(["git", "-C", REPO, "archive", COMMITS[version]], capture_output=True, check=True).stdout
        tarfile.open(fileobj=io.BytesIO(source)).extractall(program[version], filter="data")
    os.makedirs(OUT, exist_ok=True)
    for n in range(1, ROUNDS + 1):
        for version in only[::1 if n % 2 else -1]:                  # take turns in going first
            for kind in VERSIONS[version]:
                target = os.path.join(OUT, f"{version}_{kind}_{n}.json")
                subprocess.run([sys.executable, os.path.join(HERE, "judge.py"), program[version],
                                os.path.join(work, "data-" + version), kind, target], check=True)
                print("done:", os.path.basename(target), flush=True)
    shutil.rmtree(work, ignore_errors=True)


def port_of(incident):
    m = re.search(r"\((UDP )?port (\d+)\)", incident["incident_type"])
    return ("udp" if m.group(1) else "tcp", m.group(2)) if m else None


def judge(version, kind, n):
    """One round of one kind of scan against the list."""
    with open(os.path.join(OUT, f"{version}_{kind}_{n}.json"), encoding="utf-8") as f:
        r = json.load(f)
    out = {"seconds": r["seconds"], "found": [], "wrong name": [], "missed": [], "false alarm": [], "unclear": [], "cve": [],
           "wrong cve": [], "slowest": max(r["scans"], key=lambda s: s["seconds"]), "status": {s["device"]: s["status"] for s in r["scans"]},
           "changes": len(r["opened"]) + len(r["closed"])}
    incidents = {(i["device_name"], *port_of(i)): i for i in r["open"] if port_of(i) and i["found_by"] == kind}
    seen = {(s["device"], "udp" if kind == "UDP" else "tcp", str(f["port"])): f for s in r["scans"] for f in s["findings"]}
    known = set()
    for e in EXPECTED:
        key = (e["device"], e["protocol"], e["port"])
        name = f"{e['device']} {e['protocol']} {e['port']}"
        if e["expect"] == "incident" and (e["protocol"] == "udp") == (kind == "UDP"):
            known.add(key)
            f = seen.get(key)
            if not f or not f["opens_incident"]:
                out["missed"].append(name)              # not there, or shown without an incident
            else:
                out["found" if e["words"] in f"{f['title']} {f['meaning']} {f.get('service', '')}".lower() else "wrong name"].append(name)
        elif e["expect"] == "unclear":
            known.add(key)
            if key in seen and seen[key]["opens_incident"]:
                out["unclear"].append(name)
        elif e["expect"] == "cve" and kind != "UDP":
            out["cve"] += [name] if any(x["id"] == e["words"] for x in (seen.get(key) or {}).get("references", [])) else []
    cve_ok = {(e["device"], e["protocol"], e["port"]) for e in EXPECTED if e["expect"] == "cve"}
    out["wrong cve"] = [" ".join(k) for k, f in seen.items() if k not in cve_ok and any(x["id"].startswith("CVE") for x in f.get("references", []))]
    out["false alarm"] = sorted({" ".join(k) for k in incidents if k not in known} | {" ".join(k) for k, f in seen.items() if f["opens_incident"] and k not in known})
    return out


def report():
    lines = []
    for version, kinds in VERSIONS.items():
        for kind in kinds:
            if not os.path.exists(os.path.join(OUT, f"{version}_{kind}_{ROUNDS}.json")):
                continue
            rounds = [judge(version, kind, n) for n in range(1, ROUNDS + 1)]
            lines.append(f"\n### {version}, {kind} scan\n")
            for key in ("found", "wrong name", "missed", "false alarm", "unclear", "cve", "wrong cve"):
                sets = [r[key] for r in rounds]
                same = all(s == sets[0] for s in sets)
                lines.append(f"- {key}: " + ("/".join(str(len(s)) for s in sets)) + (f" ({', '.join(sets[0]) or 'none'})" if same else f" DIFFERENT PER ROUND {sets}"))
            lines.append(f"- incidents opened or closed in rounds 2 and 3: {rounds[1]['changes']} and {rounds[2]['changes']}")
            t = [r["seconds"] for r in rounds]
            lines.append(f"- seconds for all 16 devices: {t}, middle value {statistics.median(t)}")
            lines.append("- slowest device: " + ", ".join(f"{r['slowest']['device']} {r['slowest']['seconds']} s" for r in rounds))
            odd = {d: s for r in rounds for d, s in r["status"].items() if s != "ok"}
            lines.append(f"- scans that did not finish normally: {odd or 'none'}")
    print("\n".join(lines))


if __name__ == "__main__":
    if sys.argv[1:] != ["report"]:
        if not check_lab():
            raise SystemExit(1)
        if sys.argv[1:] == ["check"]:
            raise SystemExit(0)
        measure([v for v in VERSIONS if v in sys.argv[1:]] or list(VERSIONS))
    report()
