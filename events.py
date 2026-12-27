"""The tamper-evident journal and audit trail, as used by the rest of the program (security task NM-SEC-04).

app.py calls init() once, after the single-copy lock is taken (one writer only). Until then every function
here does nothing, so the tests and the command-line tools work without a journal.

    audit(action, actor, source, target, result, **details)   an admin action (login, device edit, rules ...)
    incident_event(action, row)                                an incident was opened, resolved or archived
    incident_events([(action, row), ...])                      several at once: all of them are written, or none
    run_check(rows_fn)                                         verify the chain and compare it with the incident list
"""
import getpass
import os
import threading

import integrity_check
import journal
import keystore
import open_journal

JOURNAL = None
STATE = {"checked_at": "", "ok": None, "problems": [], "head": ""}
_lock = threading.Lock()


def journal_dir(base_dir):
    return os.path.join(base_dir, "journal")


def desktop_actor():
    try:
        return f"desktop:{getpass.getuser()}"
    except Exception:
        return "desktop"


def head():
    return JOURNAL.head() if JOURNAL else ""


def _import_rows(rows, why):
    """Records every incident that exists now, so later edits of those rows can be detected."""
    items = [("incident", "INCIDENT_IMPORTED", "engine", "engine", r["incident_id"],
              dict({k: str(v) for k, v in r.items()}, _note=why)) for r in rows]
    JOURNAL.append_many(items)


def load_key(base_dir):
    """Finds the key and puts it into the data folder. The setup calls this too, as the person who used the app."""
    folder = journal_dir(base_dir)
    return keystore.load_journal_key(os.path.join(folder, "journal.key"), os.path.join(folder, "events.jsonl"))


def init(base_dir, rows_fn):
    """Opens the journal (or starts it). rows_fn() returns the current incident rows (current and archived).
    Returns the problems found while opening it ([] = fine)."""
    global JOURNAL
    folder = journal_dir(base_dir)
    os.makedirs(folder, exist_ok=True)
    key = load_key(base_dir)
    path = os.path.join(folder, "events.jsonl")
    first = not os.path.exists(path)
    JOURNAL, problems = open_journal.open_journal(path, key)
    if first:
        _import_rows(rows_fn(), "existed before the tamper-evident log was switched on")
    elif problems:
        _import_rows(rows_fn(), "existed when the damaged log was replaced")
    return problems


def audit(action, actor, source, target="", result="ok", **details):
    """One admin action. Never pass passwords, cookies or keys in details."""
    if JOURNAL is None:
        return
    try:
        JOURNAL.append("audit", action, actor, source, target, details, result)
    except OSError:
        pass                                    # a full disk must never stop the monitor


def incident_event(action, row):
    """row = the incident with its exact fields."""
    incident_events([(action, row)])


def incident_events(items):
    if JOURNAL is not None:
        JOURNAL.append_many([("incident", action, "engine", "engine", row.get("incident_id", ""),
                              {k: str(v) for k, v in row.items()}) for action, row in items])


def has_incidents(what, rows):
    """True when the newest lines of the journal are already about exactly these incidents (after a crash)."""
    if JOURNAL is None or not os.path.exists(JOURNAL.path):
        return False
    wanted = [(a, r["incident_id"]) for a, r in zip(what, rows)]
    with _lock:
        lines = [e for e in integrity_check.read_entries(JOURNAL.path) if e["category"] == "incident"]
    return [(e["action"], e["target"]) for e in lines[-len(wanted):]] == wanted


def run_check(rows_fn, now_text=""):
    """Checks the chain, then the incident files against it. Returns the problems ([] = fine)."""
    if JOURNAL is None:
        return []
    with _lock:
        problems, _, _ = journal.verify(JOURNAL.path, JOURNAL.key)
        if not problems:
            entries = integrity_check.read_entries(JOURNAL.path)
            problems = integrity_check.compare_with_list(integrity_check.rebuild_incidents(entries), rows_fn())
        STATE.update(checked_at=now_text, ok=not problems, problems=problems, head=JOURNAL.head())
    audit("INTEGRITY_CHECK", "engine", "engine", result="ok" if not problems else "problem",
          anchor=JOURNAL.head(), problems=problems[:20])
    return problems


def check_anchor(anchor):
    """True when an anchor copied from an alert email ('#1042 9f3a1c0b') is still in the chain."""
    if JOURNAL is None:
        return False
    with _lock:
        return integrity_check.check_anchor(integrity_check.read_entries(JOURNAL.path), anchor)


def accept_current(rows_fn, actor, source, problems):
    """An admin checked the differences and accepts the incident files as they are now."""
    if JOURNAL is None:
        return
    audit("INTEGRITY_ACCEPTED", actor, source, result="ok", problems=problems[:50])
    rows = rows_fn()
    with _lock:
        known = integrity_check.rebuild_incidents(integrity_check.read_entries(JOURNAL.path))
    gone = sorted(set(known) - {r["incident_id"] for r in rows})
    JOURNAL.append_many([("incident", "INCIDENT_REMOVED", actor, source, iid, {"_note": "accepted as removed"})
                         for iid in gone])
    _import_rows(rows, f"accepted as correct by {actor} after a log integrity problem")
