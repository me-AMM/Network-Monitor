"""What a signed-in admin can do on the web page, besides the pages in engine_api.py. Every function here is on the engine's list
(@allow("admin")), gets the caller, and writes who did it to the tamper-evident log."""
import contextlib, os, tempfile, threading

import devices_io, discovery, events, mailer, monitor, outside, rules, scanner, service, settings, shared
from engine_api import Problem, allow

MAX_UPLOAD = 1024 * 1024
FIND = {"state": "idle", "result": None, "problem": ""}         # the search for devices runs in the background
_find_lock = threading.Lock()

# What the Settings page may change. The secrets (settings.SECRETS) come apart from these and are never sent to the page.
EDITABLE = ("tray_popups", "email_enabled", "email_resolved", "smtp_host", "smtp_port", "smtp_security", "smtp_user", "mail_from",
            "mail_to", "telegram_enabled", "telegram_resolved", "telegram_chat", "heartbeat_enabled", "web_https", "web_port", "web_bind")
MAIL_SERVER = ("smtp_host", "smtp_port", "smtp_security", "smtp_user")


@contextlib.contextmanager
def _as_file(text):
    """The checks of an uploaded file read it from disk. It is kept in the private data folder, and only for a moment."""
    if not isinstance(text, str) or len(text.encode()) > MAX_UPLOAD:
        raise Problem("The file is too large.")
    handle, path = tempfile.mkstemp(suffix=".upload", dir=monitor.DATA_DIR)
    try:
        with os.fdopen(handle, "w", encoding="utf-8", newline="") as f:
            f.write(text)
        yield path
    finally:
        os.remove(path)


def _name(filename):
    return os.path.basename(str(filename).replace("\\", "/"))[:100] or "file"


# ---------------------------------------------------------------- monitoring
@allow("admin")
def status(api, caller):
    """The line above the device table."""
    svc = api.svc
    return {"paused": svc.paused, "checking": svc.checking, "last_round": svc.last_round, "every": monitor.INTERVAL,
            "consent": svc.has_consent(), "consent_text": service.CONSENT_TEXT, "messages": svc.recent_messages(),
            "nmap": bool(scanner.find_nmap()), "log_ok": events.STATE["ok"], "busy": len(svc.busy)}


@allow("admin")
def pause(api, caller, paused):
    api._on_main(api.svc.set_paused, paused is True, who=caller.who)


@allow("admin")
def check_now(api, caller):
    api._on_main(api.svc.check_now)


@allow("admin")
def check_again(api, caller, name, kind):
    """One device, now. kind = "Ping" or a scan type. Returns the time: a check from before it does not count."""
    if name not in dict(api.svc.devices) or kind not in ("Ping", scanner.QUICK, scanner.DEEP, scanner.UDP):
        raise Problem("This cannot be checked again.")
    if kind != "Ping" and not api.svc.has_consent():
        raise Problem("Allow scanning first (Settings, Scanning).")
    return api._on_main(api.svc.check_again, name, kind, who=caller.who)


# ---------------------------------------------------------------- scans
@allow("admin")
def allow_scans(api, caller):
    api._on_main(api.svc.give_consent, f"the web page, by {caller.user} from {caller.ip}", who=caller.who)


@allow("admin")
def deep_scan(api, caller, names):
    """names = a list of device names, or None for all devices."""
    if not api.svc.has_consent():
        raise Problem("Allow scanning first (Settings, Scanning).")
    known = [n for n, _ in api.svc.devices]
    return api._on_main(api.svc.deep_scan, known if names is None else [n for n in known if n in names], who=caller.who)


@allow("admin")
def accept_as_normal(api, caller, name, kind):
    if kind not in (scanner.QUICK, scanner.DEEP, scanner.UDP) or not api._on_main(api.svc.accept_baseline, name, kind, who=caller.who):
        raise Problem("There is no finished scan of this kind to accept.")


# ---------------------------------------------------------------- the device list
def _upload_devices(api, caller, path, name):
    problems, saved = api._on_main(api.svc.upload_devices, path, name=name, who=caller.who)
    if problems:
        raise Problem("Nothing was changed. Fix these lines and upload the file again:\n" + "\n".join(problems[:30]))
    return {"devices": len(api.svc.devices), "saved": os.path.basename(saved) if saved else ""}


@allow("admin")
def upload_devices(api, caller, filename, text):
    with _as_file(text) as path:
        return _upload_devices(api, caller, path, _name(filename))


def _changed(problem):
    if problem:
        raise Problem(problem)


@allow("admin")
def edit_device(api, caller, name, new_name, address, kind):
    """name = the device as it is called now, "" to add one. kind = see kinds.py, "" to let the scan decide."""
    _changed(api._on_main(api.svc.edit_device, str(name), str(new_name), str(address), str(kind), who=caller.who))


@allow("admin")
def remove_device(api, caller, name):
    _changed(api._on_main(api.svc.remove_device, str(name), who=caller.who))


@allow("admin")
def empty_devices(api, caller):
    problem, saved = api._on_main(api.svc.empty_devices, who=caller.who)
    if problem:
        raise Problem(problem)
    return {"devices": 0, "saved": os.path.basename(saved) if saved else ""}


@allow("admin")
def saved_device_lists(api, caller):
    return devices_io.list_backups()


@allow("admin")
def restore_device_list(api, caller, name):
    if name not in devices_io.list_backups():                      # only a name from our own list, never a path
        raise Problem("This copy does not exist any more.")
    return _upload_devices(api, caller, os.path.join(devices_io.BACKUP_DIR, name), name)


@allow("admin")
def find_devices(api, caller):
    """Starts one search of this PC's own network. find_result() says how it goes."""
    if not api.svc.has_consent():
        raise Problem("Allow scanning first (Settings, Scanning).")
    with _find_lock:
        if FIND["state"] == "running":
            return
        FIND.update(state="running", result=None, problem="")
    events.audit("FIND_DEVICES", caller.who, caller.source)

    def work():
        try:
            FIND.update(result=discovery.discover(), state="done")
        except Exception as e:
            FIND.update(problem=str(e) or "The network scan failed.", state="done")
    threading.Thread(target=work, daemon=True, name="find").start()


@allow("admin")
def find_result(api, caller):
    if FIND["state"] != "done" or FIND["problem"]:
        return {"state": FIND["state"], "problem": FIND["problem"]}
    devices = api.svc.devices
    have, taken, found = {ip for _, ip in devices}, {n.lower() for n, _ in devices}, []
    for d in FIND["result"]["devices"]:
        if d["ip"] not in have:
            found.append({"name": discovery.suggest_name(d, taken), "ip": d["ip"], "type": d["type"], "vendor": d["vendor"]})
    return {"state": "done", "problem": "", "network": FIND["result"]["network"], "found": found,
            "free": max(0, shared.MAX_DEVICES - len(devices))}


# ---------------------------------------------------------------- rules
def _rules_done(caller, result, name, action):
    if not result["ok"]:
        events.audit("RULES_UPLOAD_REJECTED", caller.who, caller.source, result="refused", file=name, first_problem=result["problems"][0])
        raise Problem("Nothing was changed. Fix these places and upload the file again:\n" + "\n".join(result["problems"][:100]))
    events.audit(action, caller.who, caller.source, file=name, total=result["total"])
    monitor.log_text(f"{monitor.now()} | RULES      | {action.split('_')[1].lower()} {name}")
    return {k: result[k] for k in ("total", "replaced", "added") if k in result}


def _try_rules(change, path):
    try:
        return change(path)
    except (OSError, rules.RulesError) as e:
        raise Problem(f"The rules could not be saved ({e}). Close my_rules.csv in Excel and try again.")


@allow("admin")
def rules_page(api, caller):
    return {"count": rules.count(), "columns": list(rules.COLUMNS),
            "backups": [{k: b[k] for k in ("name", "when", "rules")} for b in rules.list_backups()]}


@allow("admin")
def upload_rules(api, caller, filename, text):
    with _as_file(text) as path:
        return _rules_done(caller, _try_rules(rules.merge_file, path), _name(filename), "RULES_UPLOADED")


@allow("admin")
def restore_rules(api, caller, name):
    backup = next((b for b in rules.list_backups() if b["name"] == name), None)
    if backup is None:
        raise Problem("This copy does not exist any more.")
    return _rules_done(caller, _try_rules(rules.restore, backup["path"]), name, "RULES_RESTORED")


# ---------------------------------------------------------------- settings
@allow("admin")
def settings_page(api, caller):
    cfg = api.svc.cfg
    return dict({k: cfg[k] for k in EDITABLE}, saved={k: bool(cfg[k]) for k in settings.SECRETS})


def _new_settings(api, values, secrets, mail=False):
    """secrets = {name: text}. An empty one means: keep what is saved. mail = an email is sent now."""
    cfg = dict(api.svc.cfg)
    for key, value in values.items():
        if key not in EDITABLE or type(value) is not type(settings.DEFAULTS[key]):
            raise Problem(f"The value of {str(key)[:30]} cannot be used.")
        cfg[key] = value.strip() if isinstance(value, str) else value
    for key, value in (secrets or {}).items():
        if key not in settings.SECRETS or not isinstance(value, str):
            raise Problem(f"The value of {str(key)[:30]} cannot be used.")
        if value.strip():
            cfg[key] = value if key == "smtp_password" else value.strip()
    if cfg["smtp_password"] and not (secrets or {}).get("smtp_password") and any(cfg[k] != api.svc.cfg[k] for k in MAIL_SERVER):
        # otherwise somebody could enter their own mail server here and be sent the saved password
        if mail or cfg["email_enabled"]:
            raise Problem("You changed the mail server or its user, so type the mail password again.")
        cfg["smtp_password"] = ""                   # email is off: forget it, and do not hold up the other settings
    problem = settings.port_problem(cfg) or (mailer.problem_with(cfg) if cfg["email_enabled"] else None) \
        or (outside.telegram_problem(cfg) if cfg["telegram_enabled"] else None) \
        or (outside.heartbeat_problem(cfg) if cfg["heartbeat_enabled"] else None)
    if cfg["web_bind"] not in ("all", "local") or problem:
        raise Problem(problem or "Choose where the web page listens.")
    return cfg


@allow("admin")
def save_settings(api, caller, values, secrets=None):
    """Returns True when the web page must start again to use the new settings."""
    cfg = _new_settings(api, values, secrets)
    again = any(cfg[k] != api.svc.cfg[k] for k in ("web_https", "web_port", "web_bind"))
    api._on_main(api.svc.save_settings, cfg, who=caller.who)
    return again


@allow("admin")
def test_email(api, caller, values, secrets=None):
    cfg = _new_settings(api, values, secrets, mail=True)
    problem = mailer.problem_with(cfg) or mailer.send_test(cfg)
    if problem:
        raise Problem(f"Not sent: {problem}")
    return cfg["mail_to"]


@allow("admin")
def test_telegram(api, caller, values, secrets=None):
    problem = outside.send_telegram(_new_settings(api, values, secrets), "Network Monitor: this is a test. Alerts will reach this chat.")
    if problem:
        raise Problem(f"Not sent: {problem}")


@allow("admin")
def find_chat(api, caller, values, secrets=None):
    """Saves the token, and the chat when exactly one wrote to the bot. Otherwise the admin chooses. Returns [(chat ID, name)]."""
    cfg = _new_settings(api, dict(values, telegram_enabled=False), secrets)
    chats, problem = outside.telegram_chats(cfg["telegram_token"])
    if problem or not chats:
        raise Problem(problem or "Nobody wrote to the bot lately. Send any message to your bot in Telegram, then press the button again.")
    only = len(chats) == 1
    cfg.update(telegram_chat=chats[0][0] if only else "", telegram_enabled=only and values.get("telegram_enabled") is True)
    api._on_main(api.svc.save_settings, cfg, who=caller.who)
    return chats


@allow("admin")
def test_heartbeat(api, caller, values, secrets=None):
    problem = outside.call_heartbeat(_new_settings(api, values, secrets))
    if problem:
        raise Problem(problem)


@allow("admin")
def certificate_renewed(api, caller):
    """The web page makes the certificate itself, in its own folder. The engine checks who asks and writes it down."""
    events.audit("CERTIFICATE_RENEWED", caller.who, caller.source)
    api.svc.restart_web(after=4)


# ---------------------------------------------------------------- the tamper-evident log
@allow("admin")
def log_page(api, caller):
    return dict(events.STATE, running=events.JOURNAL is not None, anchor=events.head() if events.JOURNAL else "",
                problems=list(events.STATE["problems"])[:200])


@allow("admin")
def check_log(api, caller):
    return len(api.svc.check_integrity())


@allow("admin")
def accept_log(api, caller, seen):
    """seen = the problems that the admin saw. When there are other ones by now, nothing is accepted."""
    problems = list(events.STATE["problems"])
    if not problems or seen != len(problems) or api.svc.check_integrity() != problems:
        raise Problem("The differences changed since you opened the page. Look at them again.")
    api.svc.accept_integrity(problems, who=caller.who)


@allow("admin")
def check_anchor(api, caller, anchor):
    ok = events.check_anchor(anchor.strip())
    events.audit("ANCHOR_CHECKED", caller.who, caller.source, anchor=anchor[:60], result="ok" if ok else "not found")
    return ok
