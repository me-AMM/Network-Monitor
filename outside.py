"""The two things that call a server on the internet. Both are off until an admin switches them on:

Telegram    the same alerts as by email, as a message from the admin's own bot. No IP or MAC addresses, because the text is
            stored on Telegram's servers.
Heartbeat   calls one web address every few minutes. A PC that died cannot send an alert, so a service outside notices that the
            calls stopped, and warns. The call holds no data.

The bot token and the heartbeat address are secrets: whoever has them can write as the bot, or pretend that this PC is fine.
They are never shown again, never logged, and never part of an error message."""
import http.client, ipaddress, json, re, socket, ssl, threading, time, urllib.error, urllib.parse, urllib.request

import mailer

TELEGRAM = "https://api.telegram.org"
CONTEXT = None                      # None = the certificates that Windows trusts (the tests use their own)
TIMEOUT = 20
MAX_ANSWER = 1024 * 1024
MAX_TEXT = 3500                     # Telegram takes 4096 characters
EVERY, RETRY = 300, 60              # seconds between two heartbeats, and after one that failed


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_):
        return None                 # then the answer counts as an error: only the address that was entered is called


def _call(url, data=None):
    """Returns (status, answer as bytes). Raises OSError or HTTPException when there is no answer."""
    headers = {"User-Agent": "NetworkMonitor"}
    if data is not None:
        data, headers["Content-Type"] = json.dumps(data).encode(), "application/json"
    opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=CONTEXT or ssl.create_default_context()))
    try:
        with opener.open(urllib.request.Request(url, data=data, headers=headers), timeout=TIMEOUT) as r:
            return r.status, r.read(MAX_ANSWER)
    except urllib.error.HTTPError as e:
        with e:
            return e.code, e.read(MAX_ANSWER)


def _why(e, host):
    """The error in plain English. Not the text of the error itself, because it could hold the address."""
    e = getattr(e, "reason", e) if isinstance(e, urllib.error.URLError) else e
    if isinstance(e, ssl.SSLError):
        return f"The secure connection to {host} failed. Check the date and time of this PC."
    if isinstance(e, socket.gaierror):
        return f"Cannot find {host}. Check the internet connection."
    if isinstance(e, TimeoutError):
        return f"{host} did not answer in {TIMEOUT} seconds."
    return f"Cannot connect to {host}."


# ---------------------------------------------------------------- Telegram
def _token_problem(token):
    if not re.fullmatch(r"[0-9]{5,20}:[A-Za-z0-9_-]{30,80}", token):
        return "Enter the bot token exactly as BotFather shows it: numbers, a colon, then letters."
    return None


def telegram_problem(cfg):
    """What is missing or wrong in the settings, or None."""
    if not re.fullmatch(r"-?[0-9]{1,20}|@[A-Za-z0-9_]{4,40}", cfg["telegram_chat"]):
        return _token_problem(cfg["telegram_token"]) or "Enter the chat ID (a number), or press \"Save and find my chat\"."
    return _token_problem(cfg["telegram_token"])


def _telegram(token, method, data):
    """Returns (result, None) or (None, problem)."""
    try:
        status, body = _call(f"{TELEGRAM}/bot{token}/{method}", data)
    except (OSError, http.client.HTTPException) as e:
        return None, _why(e, "Telegram")
    try:
        answer = json.loads(body)
    except ValueError:
        answer = None
    if not isinstance(answer, dict):
        return None, f"Telegram gave an answer that cannot be read (code {status})."
    if status == 200 and answer.get("ok") is True:
        return answer.get("result"), None
    said = str(answer.get("description", ""))
    if status in (401, 404):
        return None, "Telegram does not know this bot token. Copy it again from BotFather."
    if status == 403 or "chat not found" in said:
        return None, "The bot may not write to this chat. Open your bot in Telegram, press Start, and check the chat ID."
    if status == 429:
        return None, "Telegram got too many messages from this bot. Try again in a minute."
    return None, f"Telegram said (code {status}): {' '.join(said.replace(token, '...').split())[:200]}"


def send_telegram(cfg, text):
    """Sends one message. Returns a problem as text, or None when it was sent."""
    return telegram_problem(cfg) or _telegram(cfg["telegram_token"], "sendMessage", {
        "chat_id": cfg["telegram_chat"], "text": text, "disable_web_page_preview": True})[1]


def telegram_chats(token):
    """Who wrote to the bot lately: ([(chat ID, name)], problem). Anyone can write to a bot, so the admin must recognise the name."""
    problem = _token_problem(token)
    result, problem = (None, problem) if problem else _telegram(token, "getUpdates", {"limit": 100})
    chats = {}
    for update in result if isinstance(result, list) else []:
        for part in update.values() if isinstance(update, dict) else []:
            chat = part.get("chat") if isinstance(part, dict) else None
            if isinstance(chat, dict) and isinstance(chat.get("id"), int):
                chats[str(chat["id"])] = str(chat.get("title") or chat.get("first_name") or chat.get("username") or "no name")[:40]
    return list(chats.items()), problem


def _hide(match):
    """A word of hex digits, colons and dots: is it an IPv6 address? (12:30:00 is not.)"""
    for end in ("", ".", ":"):                      # the sentence may go on right after it
        try:
            ipaddress.ip_address(match[0].removesuffix(end))
            return "[address]" + end
        except ValueError:
            pass
    return match[0]


def hide_addresses(text):
    """Takes the IP and MAC addresses out of a text."""
    text = re.sub(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b", "[address]", text)
    text = re.sub(r"(?<![0-9.])[0-9]{1,3}(?:\.[0-9]{1,3}){3}(?![0-9])", "[address]", text)
    return re.sub(r"(?<![\w.:])[0-9A-Fa-f:.]{3,}(?![\w:])", _hide, text)


def compose(batch):
    """batch = [(time, text)] -> the text of one message."""
    lines = list(dict.fromkeys(hide_addresses(text)[:300] for _, text in batch))
    text, shown = f"Network Monitor: {len(lines)} alert{'s' if len(lines) != 1 else ''}\n", 0
    for line in lines:
        if len(text) + len(line) > MAX_TEXT:
            text += f"\n... and {len(lines) - shown} more. Open the web page to see them all."
            break
        text, shown = f"{text}\n{line}", shown + 1
    return text


class Telegram(mailer.Mailer):
    """Collects alerts and sends them like the emails, only in another way."""
    name, switch, also_resolved = "Telegram alert", "telegram_enabled", "telegram_resolved"

    def line(self, event, r):
        # without the details: they can hold more than an address about the inside of the network
        return f"{'RESOLVED' if event == 'resolved' else r['severity'].upper()}  {r['device_name']}: {r['incident_type']}"

    def deliver(self, cfg, batch):
        return send_telegram(cfg, compose(batch))


# ---------------------------------------------------------------- heartbeat
def heartbeat_problem(cfg):
    """What is wrong with the address, or None."""
    url = cfg["heartbeat_url"]
    try:
        parts = urllib.parse.urlsplit(url)
        good = (re.fullmatch(r"[!-~]{1,500}", url) and parts.scheme == "https" and parts.hostname and parts.port != 0
                and parts.username is None and parts.password is None)
    except ValueError:
        good = False
    return None if good else "Enter the whole heartbeat address that your monitoring service shows. It must start with https://."


def call_heartbeat(cfg):
    """One call. Returns a problem as text, or None when the service took it."""
    problem = heartbeat_problem(cfg)
    if problem:
        return problem
    host = urllib.parse.urlsplit(cfg["heartbeat_url"]).hostname
    try:
        status, body = _call(cfg["heartbeat_url"])
    except (OSError, http.client.HTTPException) as e:
        return _why(e, host)
    if status == 404 or b"not found" in body[:200].lower():        # some services say "OK (not found)" with code 200
        return f"{host} does not know this address. Copy it again."
    return None if 200 <= status < 300 else f"{host} did not accept the call (code {status})."


class Heartbeat:
    """alive() says whether monitoring really works: a program that hangs must look the same from outside as a PC that is off."""
    def __init__(self, get_cfg, alive, on_problem, stopping):
        self.get_cfg, self.alive, self.on_problem, self.stopping = get_cfg, alive, on_problem, stopping
        self.next, self.url, self.failed = 0, None, False

    def start(self):
        threading.Thread(target=self._loop, daemon=True, name="heartbeat").start()

    def _loop(self):
        while not self.stopping.wait(5):
            self.look(time.monotonic())

    def look(self, now):
        cfg = self.get_cfg()
        url = cfg["heartbeat_url"] if cfg["heartbeat_enabled"] else None
        if url != self.url:                                         # switched on, or a new address: call it now
            self.url, self.next, self.failed = url, 0, False
        if not url or now < self.next or not self.alive():
            return
        problem = call_heartbeat(cfg)
        self.next = now + (RETRY if problem else EVERY)
        if problem and not self.failed:                             # once, not every minute
            self.on_problem(f"The heartbeat did not arrive: {problem}")
        self.failed = bool(problem)
