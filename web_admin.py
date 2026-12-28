"""What an admin can change on the web page: monitoring, scans, devices, rules, settings, passwords and the log. Every button of the app
sends a form to one of the addresses here and gets {"note": text} or {"error": text} back. The work happens in the engine
(engine_actions.py); this file only hands it on."""
from flask import request

import web
from web import Problem, app, ask, need

NUMBERS, SWITCHES = ("smtp_port", "web_port"), ("tray_popups", "email_enabled", "email_resolved", "telegram_enabled",
                                                   "telegram_resolved", "heartbeat_enabled", "web_https")
TEXTS = ("smtp_host", "smtp_security", "smtp_user", "mail_from", "mail_to", "telegram_chat", "web_bind")
SECRETS = ("smtp_password", "telegram_token", "heartbeat_url")


def some(n, word):
    return f"{n} {word}" + ("" if n == 1 else "s")


def sent(key):
    return request.form.get(key, "")


def uploaded():
    """(name, text) of the file that was sent with the form."""
    f = request.files.get("file")
    if f is None or not f.filename:
        raise Problem("Choose a file first.")
    try:
        return f.filename, f.read().decode("utf-8-sig")
    except UnicodeDecodeError:
        raise Problem("The file is not saved as UTF-8 text. In Excel use Save As > CSV UTF-8.")


def agreed(text):
    if sent("agree") != "yes":
        raise Problem(text)


def action(path):
    """A button: an admin sends a form, fn() does it and returns the text for the admin, or a dict with more in it."""
    def deco(fn):
        def view():
            answer = fn()
            return answer if isinstance(answer, dict) else {"note": answer}
        app.add_url_rule(path, fn.__name__, need("admin")(view), methods=["POST"])
        return fn
    return deco


# ---------------------------------------------------------------- monitoring and scans
@action("/admin/pause")
def pause():
    paused = sent("paused") == "yes"
    ask("pause", paused=paused)
    return "Paused. Nothing is checked until you choose Resume." if paused else "Monitoring runs again."


@action("/admin/check")
def check_now():
    ask("check_now")
    return "All devices are being checked now."


@action("/admin/check-again")
def check_again():
    return {"asked": ask("check_again", name=sent("name"), kind=sent("kind"))}


@action("/admin/allow-scans")
def allow_scans():
    agreed("Tick the box first: only scan devices that you own or may test.")
    ask("allow_scans")
    return "Scanning is allowed. Quick scans run by themselves now."


@action("/admin/deep-scan")
def deep_scan():
    n = ask("deep_scan", names=[sent("name")] if sent("name") else None)
    return f"Deep scan started for {some(n, 'device')}. It can take a few minutes per device." if n else "This is already being deep scanned."


@action("/admin/accept")
def accept_as_normal():
    ask("accept_as_normal", name=sent("name"), kind=sent("kind"))
    return f"{sent('name')}: the latest {sent('kind')} scan is now treated as normal."


@action("/admin/move")
def move():
    yes = sent("answer") == "yes"
    ask("answer_move", name=sent("name"), new_ip=sent("new_ip"), yes=yes)
    return f"{sent('name')} now uses {sent('new_ip')}." if yes else f"{sent('name')} keeps its old address."


# ---------------------------------------------------------------- the device list
def _list_saved(r):
    return f"{some(r['devices'], 'device')} in the list now." + (f" The list before was saved as {r['saved']}." if r["saved"] else "")


@action("/admin/device")
def edit_device():
    """One device. An empty old name adds a new one."""
    ask("edit_device", name=sent("name"), new_name=sent("new_name"), address=sent("address"), kind=sent("kind"))
    return "Saved." if sent("name") else f"{sent('new_name')} was added. I am checking it now."


@action("/admin/device/remove")
def remove_device():
    agreed("Nothing was removed.")
    ask("remove_device", name=sent("name"))
    return f"{sent('name')} was removed."


@action("/admin/devices")
def devices():
    """The whole list as text, one device per line: name,address."""
    pairs = []
    for line in sent("devices").splitlines():
        if line.strip():
            parts = [p.strip() for p in line.split(",")]
            pairs.append((parts[0], parts[1] if len(parts) > 1 else ""))
    return f"Saved. {some(ask('save_devices', devices=pairs), 'device')} in the list now."


@action("/admin/devices/upload")
def upload_devices():
    name, text = uploaded()
    return _list_saved(ask("upload_devices", filename=name, text=text))


@action("/admin/devices/restore")
def restore_device_list():
    return _list_saved(ask("restore_device_list", name=sent("name")))


@action("/admin/devices/empty")
def empty_devices():
    agreed("Tick the box first. Nothing was changed.")
    return _list_saved(ask("empty_devices"))


@app.route("/api/found")
@need("admin")
def api_found():
    return ask("find_result")


@action("/admin/find")
def find():
    ask("find_devices")
    return "Searching. This can take a minute."


@action("/admin/find/add")
def add_found():
    """The devices that were ticked in the result of the search."""
    ticked = [i for i in request.form.getlist("tick") if i.isdigit()]
    new = [(sent(f"name{i}"), sent(f"ip{i}")) for i in ticked]
    if not new:
        raise Problem("Tick at least one device.")
    old = [(r["name"], r["ip"]) for r in ask("overview")["rows"]]
    return f"Added {len(new)}. {some(ask('save_devices', devices=old + new), 'device')} in the list now."


# ---------------------------------------------------------------- rules
@action("/admin/rules/upload")
def upload_rules():
    name, text = uploaded()
    r = ask("upload_rules", filename=name, text=text)
    return f"{r['replaced']} rules replaced, {r['added']} added. They are used from the next scan."


@action("/admin/rules/restore")
def restore_rules():
    return f"Done. {ask('restore_rules', name=sent('name'))['total']} services and ports are covered now."


# ---------------------------------------------------------------- settings
@app.route("/api/settings")
@need("admin")
def api_settings():
    """Everything the settings map shows, in one answer. The secrets are never in it, only whether one is saved."""
    return {"settings": ask("settings_page"), "rules": ask("rules_page"), "log": ask("log_page"), "codes": ask("recovery_left"),
            "lists": ask("saved_device_lists"), "fingerprint": web.certificate_fingerprint()}


def _form_values():
    values = {key: sent(key) for key in TEXTS}
    for key in NUMBERS:
        text = sent(key).strip()
        values[key] = int(text) if text.isascii() and text.isdigit() and len(text) < 6 else 0
    for key in SWITCHES:
        values[key] = key in request.form
    return {"values": values, "secrets": {k: sent(k) for k in SECRETS}}


@action("/admin/settings")
def settings():
    """The form always holds all settings, also those that did not change."""
    what, form = sent("what"), _form_values()
    if what == "test":
        return f"Sent to {ask('test_email', **form)}. Look in the inbox and the spam folder. Nothing was saved."
    if what == "telegram":
        ask("test_telegram", **form)
        return "Sent. Look in Telegram. Nothing was saved."
    if what == "heartbeat":
        ask("test_heartbeat", **form)
        return "The service took the call. Nothing was saved."
    if what == "chat":
        chats = ask("find_chat", **form)
        names = ", ".join(f"{name} = {number}" for number, name in chats)
        return {"chats": chats, "note": f"Saved. The alerts go to this chat: {names}. If that is not you, change the chat ID." if len(chats) == 1 else
                                        "Several people wrote to the bot. Pick yourself and save."}
    if what != "save":
        raise Problem("Nothing was changed.")
    return "Saved. The web page starts again with the new address in a few seconds." if ask("save_settings", **form) else "Saved."


@action("/admin/certificate")
def certificate():
    ask("certificate_renewed")                         # the engine says no unless this is an admin
    web.new_certificate()
    return "New certificate made. It is used after the web page starts again, and the browser then warns once more."


# ---------------------------------------------------------------- passwords
@action("/admin/password")
def password():
    ask("set_password", who=sent("who"), pw=sent("pw"))
    return f"The {sent('who')} password was saved."


@action("/admin/recovery")
def recovery():
    """The new codes are in this one answer and never again: the engine keeps only hashes of them."""
    return {"codes": ask("new_recovery_codes", code=sent("code"))}


# ---------------------------------------------------------------- the tamper-evident log
@action("/admin/log/check")
def check_log():
    n = ask("check_log")
    return f"{some(n, 'problem')} found." if n else "The log and the incident list are fine."


@action("/admin/log/accept")
def accept_log():
    agreed("Tick the box first. Nothing was accepted.")
    seen = sent("seen")
    ask("accept_log", seen=int(seen) if seen.isdigit() else 0)
    return "Accepted. The decision is in the log."


@action("/admin/log/anchor")
def check_anchor():
    return ("The anchor is in the log: nothing up to that email was changed." if ask("check_anchor", anchor=sent("anchor"))
            else "Anchor not found. The log was cut or rewritten after that email, or the anchor was copied wrong.")
