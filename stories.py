"""Turns incidents into plain sentences for the web page: what is wrong, why it matters, how to fix it. Only templates, no AI.

    problem(row, finding)       one open incident as three steps
    together(rows)              devices that stopped answering at the same moment
    history(rows, kind_of)      what happened, as a list of short stories

A row is an incident with the fields of store.FIELDS. Nothing is read or saved here, so it is easy to test."""
import re
from datetime import datetime, timedelta

import dashboard

QUIET, RISK, NEW_PORT, SOFTWARE, DEVICE = ("No ping response", "Risky service open", "New open port", "Software changed", "Device changed")
SORTS = {QUIET: "quiet", RISK: "risk", NEW_PORT: "change", SOFTWARE: "change", DEVICE: "change"}
WITHIN = timedelta(seconds=60)      # so close after each other counts as the same moment (one round of checks takes 30 seconds)
AT_LEAST = 3                        # two devices at once is often chance, for example two people going home
AT_START = "Already down when monitoring started."
_PORT = re.compile(r"\((UDP )?port (\d+)\)$")


def sort_of(row):
    return SORTS.get(dashboard.base_type(row["incident_type"]), "other")


def port_of(row):
    """("tcp" or "udp", number), or None."""
    found = _PORT.search(row["incident_type"])
    return ("udp" if found[1] else "tcp", int(found[2])) if found else None


def _from_details(details):
    """The details of a risk are "title: meaning How to fix it: action How sure: sure" (scan_incidents.py)."""
    text, _, sure = details.partition(" How sure: ")
    text, _, action = text.partition(" How to fix it: ")
    title, _, meaning = text.partition(": ")
    return {"title": title, "meaning": meaning, "action": action, "sure": sure, "references": []}


def _quiet(row):
    at_start = row["details"].startswith(AT_START)
    fix = ["Is it switched on, and is the network cable in or the Wi-Fi connected?", "Switch it off and on again, and give it a minute.",
           "Switched off on purpose? Then there is nothing to do. This closes by itself when it answers again."]
    if at_start:
        fix.append("Does it work, but never answers here? Some computers do not answer a ping. Allow ping (ICMP) in its firewall.")
    return {"short": "Not answering",
            "title": f"{row['device_name']} " + ("does not answer" if at_start else "stopped answering"),
            "wrong": row["details"].removeprefix(AT_START).strip() + (" It did not answer since the monitoring started." if at_start else ""),
            "why": "While it is away nobody can use it, and I cannot check whether it is safe.", "fix": fix, "sure": "", "refs": []}


def _risk(row, finding):
    f = finding or _from_details(row["details"])
    protocol, number = port_of(row) or ("tcp", 0)
    where = f"{'UDP port' if protocol == 'udp' else 'port'} {number}"
    return {"short": f["title"], "title": f["title"], "wrong": f"This service is open on {where} of {row['device_name']}.",
            "why": f["meaning"], "fix": [f["action"]] if f["action"] else [], "sure": f["sure"], "refs": f.get("references") or []}


def _change(row):
    name, kind, port = row["device_name"], dashboard.base_type(row["incident_type"]), port_of(row)
    known = "Did you expect this? Then press \"This is normal\", and I stop mentioning it."
    if kind == NEW_PORT:
        return {"short": f"Something new on port {port[1]}" if port else "Something new", "title": f"Something new is running on {name}",
                "why": "After an update or a new app this can be normal. It can also mean that somebody installed something.",
                "fix": ["Find out what was installed or switched on.", known, "Not expected? Switch it off on the device."]}
    if kind == SOFTWARE:
        return {"short": "Its software changed", "title": f"The software on {name} changed",
                "why": "Usually this is an update. If nobody updated it, somebody else may have changed it.",
                "fix": ["Ask who looks after this device whether it was updated.", known, "Nobody knows? Treat the device with care until you do."]}
    return {"short": "Another device answers here", "title": f"A different device answers as {name}",
            "why": "The device may have been replaced. Another device may also have taken over its address.",
            "fix": ["Was the device or its network card replaced?", known,
                    "Not replaced? Look for the device that now uses this address, and take it off the network."]}


def problem(row, finding=None):
    """finding = what the newest scan says about the same port (rules.py), or None when there is none."""
    sort = sort_of(row)
    story = _quiet(row) if sort == "quiet" else _risk(row, finding) if sort == "risk" else _change(row) if sort == "change" else \
        {"short": row["incident_type"], "title": row["incident_type"], "why": "", "fix": []}
    return dict({"wrong": row["details"], "sure": "", "refs": []}, **story, sort=sort, type=row["incident_type"],
                since=row["detected_at"], severity=row["severity"], found=row["found_by"], id=row["incident_id"])


def finding_for(row, entry):
    """The finding of the newest scan for the port of this incident. entry = {"Quick": result or None, "Deep": ..., "UDP": ...}"""
    where = port_of(row)
    if not where:
        return None
    results = [r for kind, r in (entry or {}).items() if r and (kind == "UDP") == (where[0] == "udp")]
    for result in sorted(results, key=lambda r: r["scan"]["scanned_at"], reverse=True):
        for f in result["findings"]:
            if f["port"] == where[1]:
                return f
    return None


def together(rows):
    """Groups of outages that began at the same moment, at least AT_LEAST devices each. A device that was already down when the
    monitoring started is left out: nobody knows when it stopped."""
    outages = sorted((r for r in rows if r["incident_type"] == QUIET and not r["details"].startswith(AT_START)
                      and dashboard.parse(r["detected_at"])), key=lambda r: r["detected_at"])
    groups, last = [], None
    for r in outages:
        when = dashboard.parse(r["detected_at"])
        if last is None or when - last > WITHIN:
            groups.append([])
        groups[-1].append(r)
        last = when
    return [g for g in groups if len({r["device_name"] for r in g}) >= AT_LEAST]


def lead_of(names, kind_of):
    """The box that probably connects them: the first network device of the group, or "" when there is none. Only a guess, because
    nobody can see the cables from here."""
    return next((n for n in names if kind_of(n) == "network"), "")


def _day(when):
    return f"{when.day} {when:%B}"


def _ending(rows):
    """How it ended, for a line like "08:02, back at 08:09, after 7 min"."""
    start = min(dashboard.parse(r["detected_at"]) for r in rows)
    end = max((dashboard.parse(r["resolved_at"]) or start for r in rows))
    clock = f"{end:%H:%M}" if end.date() == start.date() else f"{end:%H:%M} on {_day(end)}"
    after = f", after {dashboard.duration_text((end - start).total_seconds())}"
    if any("device was changed or removed" in r["details"] for r in rows):
        return f"closed at {clock}, because the device was changed or removed"
    if rows[0]["incident_type"] == QUIET:
        return f"{'all ' if len(rows) > 1 else ''}back at {clock}{after}"
    if "ccepted as" in rows[0]["details"]:
        return f"accepted as normal at {clock}"
    return f"gone at {clock}{after}"


def _event(rows, kind_of):
    r, names = rows[0], list(dict.fromkeys(x["device_name"] for x in rows))
    still, story = [x["device_name"] for x in rows if x["status"] == "Open"], problem(r)
    out = {"at": r["detected_at"], "sort": story["sort"], "type": r["incident_type"], "names": names, "kind": kind_of(names[0]),
           "open": list(dict.fromkeys(still)), "ending": "" if still else _ending(rows), "severity": r["severity"],
           "found": r["found_by"], "id": r["incident_id"], "text": r["details"]}
    if len(names) > 1:
        lead = lead_of(names, kind_of)
        out.update(title=f"{len(names)} devices went quiet together", kind="network" if lead else out["kind"], id="",
                   text="They stopped answering within the same minute, so they probably share one cause. That is my guess: I cannot see "
                        "the cables. " + (f"{lead} connects devices, so start there. " if lead else "") + "Devices: " + ", ".join(names) + ".")
    elif story["sort"] == "risk":
        out["title"] = f"{names[0]}: {story['title']}"
    else:
        out["title"] = story["title"] if story["sort"] in ("quiet", "change") else f"{names[0]}: {story['title']}"
    return out


def history(rows, kind_of):
    """The newest first. kind_of(name) = the kind of the device (kinds.py), for the drawing."""
    rows = [r for r in rows if dashboard.parse(r["detected_at"])]
    groups = together(rows)
    used = {r["incident_id"] for g in groups for r in g}
    events = [_event(g, kind_of) for g in groups + [[r] for r in rows if r["incident_id"] not in used]]
    return sorted(events, key=lambda e: e["at"], reverse=True)
