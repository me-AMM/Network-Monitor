"""Tamper-evident journal (security task NM-SEC-04).

An append-only file with one JSON object per line. Every line carries the HMAC-SHA256 of its own fields plus
the hash of the line before it, so editing, removing or reordering a line breaks the chain. Without the secret
key nobody can recompute the hashes. This DETECTS tampering; it cannot prevent it.
"""
import datetime
import hashlib
import hmac
import json
import os
import threading

GENESIS = "0" * 64


def _canonical(entry):
    """Exact bytes that get signed: sorted keys, no spaces, UTF-8. Never change this after release."""
    body = {k: v for k, v in entry.items() if k != "hash"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _sign(key, entry):
    return hmac.new(key, _canonical(entry), hashlib.sha256).hexdigest()


def _now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


class Journal:
    """Append-only, HMAC-chained event log (one JSON object per line)."""

    def __init__(self, path, key):
        self.path, self.key = path, key
        self._lock = threading.Lock()
        self.seq, self.last_hash = 0, GENESIS
        if os.path.exists(path):
            problems, self.seq, self.last_hash = verify(path, key)
            if problems:
                raise RuntimeError(f"Journal failed verification: {problems[0]}")

    def _entry(self, seq, prev, category, action, actor, source, target, details, result):
        entry = {
            "seq": seq,
            "ts": _now(),
            "category": category,      # "incident" or "audit"
            "action": action,          # e.g. INCIDENT_OPENED, LOGIN_FAILED
            "actor": actor,            # e.g. "web:admin", "desktop:CH", "engine"
            "source": source,          # e.g. "web 192.168.100.20", "desktop", "engine"
            "target": target,          # e.g. incident ID or device name
            "details": details or {},
            "result": result,
            "prev": prev,
        }
        entry["hash"] = _sign(self.key, entry)
        return entry

    def _write(self, entries):
        text = "".join(json.dumps(e, sort_keys=True, ensure_ascii=False) + "\n" for e in entries)
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())

    def append(self, category, action, actor, source, target="", details=None, result="ok"):
        with self._lock:
            entry = self._entry(self.seq + 1, self.last_hash, category, action, actor, source, target, details, result)
            self._write([entry])
            self.seq, self.last_hash = entry["seq"], entry["hash"]
            return entry

    def append_many(self, items):
        """items = [(category, action, actor, source, target, details), ...]; written with one disk sync."""
        with self._lock:
            seq, prev, entries = self.seq, self.last_hash, []
            for category, action, actor, source, target, details in items:
                e = self._entry(seq + 1, prev, category, action, actor, source, target, details, "ok")
                entries.append(e)
                seq, prev = e["seq"], e["hash"]
            if entries:
                self._write(entries)
                self.seq, self.last_hash = seq, prev
            return len(entries)

    def head(self):
        """Short anchor to put in emails and the hourly summary, e.g. '#1042 9f3a1c0b'."""
        return f"#{self.seq} {self.last_hash[:8]}"


def verify(path, key):
    """Return (problems, last_seq, last_hash). problems == [] means the chain is intact."""
    problems, prev, expected_seq = [], GENESIS, 1
    with open(path, encoding="utf-8") as f:
        lines = f.read().split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    for n, line in enumerate(lines, start=1):
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            last = n == len(lines)
            kind = "incomplete last line (crash while writing?)" if last else "unreadable line"
            problems.append(f"line {n}: {kind}")
            break
        if entry.get("seq") != expected_seq:
            problems.append(f"line {n}: expected seq {expected_seq}, found {entry.get('seq')} "
                            "(line removed or reordered)")
        if entry.get("prev") != prev:
            problems.append(f"line {n}: chain broken (previous entry changed, removed or reordered)")
        if not hmac.compare_digest(entry.get("hash", ""), _sign(key, entry)):
            problems.append(f"line {n}: entry was edited (hash does not match)")
        prev, expected_seq = entry.get("hash", ""), expected_seq + 1
    return problems, expected_seq - 1, prev
