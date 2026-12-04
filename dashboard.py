"""Numbers for the web dashboards (weekly incidents and one page per device). No Flask here, so it is easy to test.

build(reports, days, device) takes the incident rows (dicts with the monitor.FIELDS keys) and returns everything a
page needs: totals, the comparison with the period before, incidents per day, and the by-type, by-severity and
by-device counts. "Day" means a calendar day, counted by the time the incident was detected.
"""
from collections import Counter
from datetime import datetime, timedelta

TIME_FORMAT = "%Y-%m-%d %H:%M:%S"
SEVERITY_ORDER = ["High", "Medium", "Low", "Unverified"]


def parse(ts):
    try:
        return datetime.strptime(ts, TIME_FORMAT)
    except (TypeError, ValueError):
        return None


def base_type(incident_type):
    """'Risky service open (port 23)' -> 'Risky service open', so ports are not counted as separate problems."""
    return (incident_type or "Other").split(" (")[0].strip() or "Other"


def duration_text(seconds):
    seconds = int(max(0, seconds))
    if seconds < 60:
        return f"{seconds} s"
    if seconds < 3600:
        return f"{seconds // 60} min"
    if seconds < 86400:
        h, m = divmod(seconds // 60, 60)
        return f"{h} h {m} min" if m else f"{h} h"
    d, h = divmod(seconds // 3600, 24)
    return f"{d} d {h} h" if h else f"{d} d"


def _day_text(d):
    return f"{d.day} {d:%b}"


def _sorted_counts(counter):
    return sorted(counter.items(), key=lambda kv: (-kv[1], kv[0].lower()))


def build(reports, days=7, device=None, now=None):
    now = now or datetime.now()
    today = now.replace(hour=0, minute=0, second=0, microsecond=0)
    start = today - timedelta(days=days - 1)
    prev_start = start - timedelta(days=days)
    rows = [r for r in reports if device is None or r.get("device_name") == device]

    current, before = [], 0
    per_day = Counter()
    for r in rows:
        d = parse(r.get("detected_at"))
        if d is None:
            continue
        if d >= start:
            current.append(r)
            per_day[d.date()] += 1
        elif d >= prev_start:
            before += 1

    n = len(current)
    open_now = sum(1 for r in current if r.get("status") == "Open")
    resolved = [r for r in current if r.get("status") != "Open" and parse(r.get("resolved_at"))]
    secs = [(parse(r["resolved_at"]) - parse(r["detected_at"])).total_seconds() for r in resolved]
    average = duration_text(sum(secs) / len(secs)) if secs else "none yet"

    diff = n - before
    if diff > 0:
        compare = f"{diff} more than the {days} days before ({before})"
    elif diff < 0:
        compare = f"{-diff} fewer than the {days} days before ({before})"
    else:
        compare = f"same as the {days} days before ({before})"

    chart = []
    for i in range(days):
        day = (start + timedelta(days=i)).date()
        chart.append({"count": per_day.get(day, 0), "full": f"{day:%a} {day.day} {day:%b}",
                      "label": f"{day:%a} {day.day}" if days <= 7 else str(day.day)})
    top = max([c["count"] for c in chart] + [1])
    for c in chart:
        c["pct"] = round(c["count"] / top * 100) if c["count"] else 0

    by_type = _sorted_counts(Counter(base_type(r.get("incident_type")) for r in current))
    sev = Counter(r.get("severity") or "Unverified" for r in current)
    by_severity = [(s, sev[s]) for s in SEVERITY_ORDER if sev.get(s)] + _sorted_counts(
        Counter({k: v for k, v in sev.items() if k not in SEVERITY_ORDER}))
    by_device = _sorted_counts(Counter(r.get("device_name") or "?" for r in current))

    downtime = None
    if device is not None:                        # time without a ping answer, inside the window
        total = (now - start).total_seconds() or 1
        down = 0.0
        for r in rows:
            if base_type(r.get("incident_type")) != "No ping response":
                continue
            a = parse(r.get("detected_at"))
            if a is None:
                continue
            b = parse(r.get("resolved_at")) if r.get("status") != "Open" else None
            a, b = max(a, start), min(b or now, now)
            if b > a:
                down += (b - a).total_seconds()
        downtime = {"text": duration_text(down), "available": round(max(0.0, 100 - down / total * 100), 2)}

    return {"days": days, "total": n, "before": before, "compare": compare, "open": open_now, "resolved": len(resolved),
            "average": average, "chart": chart, "by_type": by_type, "by_severity": by_severity,
            "by_device": by_device, "downtime": downtime,
            "window": f"{_day_text(start)} to {_day_text(today)} {today.year}",
            "rows": sorted(current, key=lambda r: r.get("detected_at") or "", reverse=True)}
