"""Checks the incident CSV files against the journal, and checks anchors from alert emails (NM-SEC-04)."""
import json


def read_entries(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def rebuild_incidents(entries):
    """Replay incident events -> {incident_id: {csv field: value}}."""
    incidents = {}
    for e in entries:
        if e["category"] != "incident":
            continue
        iid = e["target"]
        if e["action"] in ("INCIDENT_OPENED", "INCIDENT_IMPORTED"):
            incidents[iid] = dict(e["details"])
        elif e["action"] in ("INCIDENT_RESOLVED", "INCIDENT_ACCEPTED_AS_NORMAL"):
            incidents.setdefault(iid, {}).update(e["details"])
        elif e["action"] == "INCIDENT_REMOVED":           # an admin accepted that this row is gone
            incidents.pop(iid, None)
    return incidents


def compare_with_csv(incidents, csv_rows):
    """csv_rows = incident CSV + archive rows, already passed through csv_unsafe()."""
    problems, seen = [], set()
    for row in csv_rows:
        iid = row["incident_id"]
        seen.add(iid)
        if iid not in incidents:
            problems.append(f"{iid}: in the CSV but not in the journal (added outside the app)")
            continue
        for field, value in row.items():
            if str(incidents[iid].get(field, "")) != value:
                problems.append(f"{iid}: '{field}' was changed outside the app")
    for iid in sorted(incidents.keys() - seen):
        problems.append(f"{iid}: missing from the CSV (deleted outside the app)")
    return problems


def check_anchor(entries, anchor):
    """anchor looks like '#1042 9f3a1c0b' (copied from an alert email)."""
    try:
        seq_text, prefix = anchor.strip().lstrip("#").split()
        int(seq_text)
    except ValueError:
        return False
    for e in entries:
        if e["seq"] == int(seq_text):
            return e["hash"].startswith(prefix)
    return False   # that entry no longer exists: the log was cut or rewritten
