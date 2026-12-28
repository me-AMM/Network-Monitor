"""Network Monitor, Project 76 (version 4). Runs on Windows only.

Desktop window:        python app.py              (or start.bat, or the "Network Monitor" desktop shortcut):
                       first-time setup, then the web page and a tray icon
Start in the tray:     python app.py --tray       (the window stays hidden until you open it from the tray icon)
Without a window:      python app.py --headless   (pings, quick scans and the web page only)
Test the email:        python app.py --test-email
Allow scans:           python app.py --headless --allow-scans   (the one-time scan permission, for a server)
Web passwords:         python app.py --set-password admin       (or viewer; handy on a server without a screen)
Lost phone:            python app.py --reset-admin              (new admin password, then connect a new authenticator app)
HTTPS certificate:     python app.py --show-fingerprint         (compare it with the browser's certificate details)
                       python app.py --new-certificate          (after the PC got a new IP address)

Only one copy runs per program folder (a second start shows a message and exits with code 3).

build.bat installs everything (see README.md).
"""
import argparse, ctypes, os, platform, queue, signal, subprocess, sys, time

if platform.system() != "Windows":
    sys.exit("Network Monitor runs on Windows only.")
if "--web-service" in sys.argv[1:]:                 # the web page's own process: it leaves before any part of the engine is loaded
    import web_service
    sys.exit(web_service.host())
if "--icon" in sys.argv[1:]:                        # the icon next to the clock for the services: no engine and no rights either
    import service_icon
    sys.exit(service_icon.main())


def icon_instead(args):
    """The shortcut, while the services run: shows the web page and the icon. That needs no Administrator rights."""
    if args or not getattr(sys, "frozen", False):
        return False
    import service_icon
    if service_icon.state(service_icon.ENGINE) != service_icon.RUNNING:
        return False
    service_icon.show()
    return True


def start_as_admin(args):
    """The program needs Administrator rights (nmap, the private data folder), so it asks Windows for them and starts again.
    Returns the exit code for this copy, or None to go on. The program file itself must not demand the rights (PyInstaller's
    --uac-admin): Windows then refuses to start the web page service, whose account does not have them (error 740)."""
    shell = ctypes.windll.shell32
    if not getattr(sys, "frozen", False) or "--check-build" in args or shell.IsUserAnAdmin():
        return None
    started = shell.ShellExecuteW(None, "runas", sys.executable, subprocess.list2cmdline(args), None, 1) > 32
    return 0 if started else 5                      # 5: the person said No


if __name__ == "__main__":
    if icon_instead(sys.argv[1:]):
        sys.exit(0)
    if (_code := start_as_admin(sys.argv[1:])) is not None:
        sys.exit(_code)
    if sys.argv[1:2] == ["--services"]:             # the menu of that icon: --services stop, or start
        import service_icon
        sys.exit(service_icon.control("stop" if sys.argv[2:] == ["stop"] else "start"))

import data_dir, events, keystore, mailer, monitor, old_files, scanner, settings, shared, store, users      # noqa: E402
from single_instance import AlreadyRunning, SingleInstance                 # noqa: E402


def say(text=""):
    if sys.stdout is not None:
        print(text, flush=True)


def parse_args():
    p = argparse.ArgumentParser(description="Network Monitor, Project 76")
    p.add_argument("--headless", action="store_true", help="no window: ping, scan and serve the web page only")
    p.add_argument("--tray", action="store_true", help="start with the window hidden in the tray")
    p.add_argument("--allow-scans", action="store_true",
                   help="give the one-time permission to scan (only for devices you own or may test)")
    p.add_argument("--test-email", action="store_true", help="send a test email with the saved settings")
    p.add_argument("--set-password", choices=["admin", "viewer"], metavar="admin|viewer",
                   help="set the web page password for admin or viewer, then exit")
    p.add_argument("--reset-admin", action="store_true",
                   help="new admin password, and disconnect the authenticator app (lost phone), then exit")
    p.add_argument("--show-fingerprint", action="store_true", help="print the HTTPS certificate fingerprint, then exit")
    p.add_argument("--new-certificate", action="store_true", help="make a new HTTPS certificate, then exit")
    p.add_argument("--service", action="store_true", help=argparse.SUPPRESS)  # started by Windows only (winservice.py)
    p.add_argument("--check-build", metavar="FILE", help=argparse.SUPPRESS)   # used by build.bat only
    p.add_argument("--prepare-data", metavar="FILE", help=argparse.SUPPRESS)  # used by the setup only
    return p.parse_args()


def files_stay_in_place(bundle, program):
    """The libraries must load from the protected program folder, never from a temporary one."""
    if os.path.commonpath([os.path.abspath(bundle), os.path.abspath(program)]) != os.path.abspath(program):
        raise RuntimeError(f"The program unpacks itself to {bundle}. Build it with --onedir.")


def check_no_admin_needed(program):
    """See start_as_admin(). Reads what the program file tells Windows (its manifest)."""
    import win32api
    file = win32api.LoadLibraryEx(program, 0, 2)    # 2 = as data, nothing runs
    try:
        manifest = win32api.LoadResource(file, 24, 1)
    finally:
        win32api.FreeLibrary(file)
    if b"asInvoker" not in manifest:
        raise RuntimeError("The program file demands Administrator rights, so the web page service cannot start.")


def check_database(path):
    test = store.Database(path)
    try:
        test.put("test", [1])
        assert test.get("test") == [1] and not test.problem()
    finally:
        test.close()


def check_build(out_file):
    """Load every part that only fails inside a packaged exe (native DLLs, hidden imports) and
    write OK or the error to out_file. build.bat runs this on the new exe, so a bundle that is
    missing a DLL fails the build instead of shipping a web page that cannot start."""
    import tempfile, traceback
    steps = [
        ("libraries stay in the program folder", lambda d: files_stay_in_place(monitor.BUNDLE_DIR, data_dir.PROGRAM_DIR)),
        ("starts without Administrator rights", lambda d: check_no_admin_needed(sys.executable)),
        ("HTTPS certificate (cryptography)", lambda d: __import__("tls_cert").ensure_certificate(
            os.path.join(d, "c.pem"), os.path.join(d, "k.pem"))),
        ("TLS for the web pages (cheroot)", lambda d: __import__("cheroot.ssl.builtin")),
        ("database (SQLite)", lambda d: check_database(os.path.join(d, "t.db"))),
        ("web page (Flask)", lambda d: [__import__("web").read_asset(name) for name in (*__import__("web").SCRIPTS, "app.html", "layout.html", "style.css")]),
        ("web page service", lambda d: (__import__("web_service"), __import__("pipe"))),
        ("password store (keyring)", lambda d: __import__("keyring.backends.Windows")),
        ("tray icon (pystray)", lambda d: (__import__("pystray._win32"), __import__("service_icon"), __import__("tray").make_icon(True))),
        ("Windows service (pywin32)", lambda d: (__import__("winservice"), __import__("win32timezone"))),
        ("window (customtkinter)", lambda d: __import__("customtkinter")),
        ("built-in rules", lambda d: __import__("rules").check_built_in()),
    ]
    lines, ok = [], True
    with tempfile.TemporaryDirectory() as d:
        for name, step in steps:
            try:
                step(d)
                lines.append(f"ok    {name}")
            except BaseException:
                ok = False
                lines.append(f"FAIL  {name}\n{traceback.format_exc()}")
    with open(out_file, "w", encoding="utf-8") as f:
        f.write(("OK\n" if ok else "FAILED\n") + "\n".join(lines) + "\n")
    return 0 if ok else 1


_instance_lock = None          # module level: the lock must stay alive for the whole run (NM-SEC-01)


def take_lock():
    """True when this is the only running copy for this program folder."""
    global _instance_lock
    if _instance_lock is None:
        try:
            _instance_lock = SingleInstance(monitor.DATA_DIR).acquire()
        except AlreadyRunning:
            return False
    return True


def service_is_running():
    try:
        import winservice
        return winservice.is_running()
    except ImportError:
        return False


def already_running_message(headless):
    if service_is_running():
        cfg = settings.load()                       # everything is on the web page, so open that instead of the window
        url = f"{'https' if cfg['web_https'] else 'http'}://localhost:{cfg['web_port']}"
        text = f"Network Monitor already runs as a Windows service. Its web page: {url}"
        import service
        if headless or not service.open_path(url):
            say(text) if headless else show_message(text)
    elif headless:
        say("Network Monitor is already running for this folder. Stop that copy first.")
    else:
        show_message("Network Monitor is already running.\nOpen it from the tray icon next to the clock.")


def show_message(text):
    try:
        import tkinter as tk
        from tkinter import messagebox
        root = tk.Tk()
        root.withdraw()
        messagebox.showinfo("Network Monitor", text)
        root.destroy()
    except Exception:
        say(text)


def prepare_for_setup(out_file):
    """The setup runs this as Administrator after copying the program. Writes the result for its message."""
    try:
        moved = data_dir.prepare()
        if not data_dir.is_private(data_dir.DATA_DIR):
            code, text = 1, f"{data_dir.DATA_DIR} could not be protected. Other Windows users may be able to read it."
        elif moved and moved["still_readable"]:
            code, text = 1, ("These old files could not be deleted, so other Windows users can still read them: "
                             + ", ".join(moved["still_readable"]))
        else:
            events.load_key(data_dir.DATA_DIR)          # the service cannot read it from this person's Credential Manager
            if not take_lock():
                raise AlreadyRunning(monitor.DATA_DIR)
            open_data()                                 # here someone sees the problem, in the service nobody would
            store.db.close()
            data_dir.prepare_web()
            code, text = 0, data_dir.ADVICE if moved else ""
    except keystore.KeyMissing as e:
        code, text = 1, str(e)
    except AlreadyRunning:
        code, text = 1, "Network Monitor is still running. Quit it (tray icon > Quit) and run the setup again."
    except OSError as e:
        code, text = 1, f"The data could not be prepared. Nothing was deleted, and the old files are still there. {e}"
    with open(out_file, "w", encoding="ascii", errors="replace") as f:
        f.write(text)
    return code


def set_password(who, reset=False):
    import getpass
    pw = getpass.getpass(f"New web password for {who}: ")
    if len(pw) < users.MIN_PASSWORD:
        say(f"Use at least {users.MIN_PASSWORD} characters. Nothing was changed.")
        return 1
    if getpass.getpass("Type it again: ") != pw:
        say("The two passwords do not match. Nothing was changed.")
        return 1
    users.save(who, pw, who)
    if reset:
        users.disconnect_app(who)
    if take_lock():                     # only when the app is not running: the journal has one writer
        events.init(monitor.DATA_DIR, monitor.get_all_incidents)
        events.audit("ADMIN_SIGN_IN_RESET" if reset else "PASSWORD_CHANGED", f"cli:{getpass.getuser()}", "command line", target=who)
    say(f"The {who} password was saved. Sign in on the web page with the user name {who}.")
    if reset:
        say("The authenticator app was disconnected. Sign in on this PC to connect a new one.")
    return 0


def new_certificate():
    if service_is_running():                # the web page's account can change that folder: see data_dir.prepare_web()
        say("Stop the service \"Network Monitor web page\" in services.msc first, and start it again afterwards.")
        return 1
    import web
    say(f"New certificate made. SHA-256 {web.new_certificate()}")
    say("Restart Network Monitor so the web page uses it.")
    return 0


def report_data_folder(svc):
    """Tells the user, once, that the files of an older version were moved. Warns when the folder is not private."""
    moved = data_dir.news()
    if moved:
        events.audit("DATA_MOVED_TO_PRIVATE_FOLDER", "engine", "engine", **moved)
        svc.events.put(("alert", data_dir.ADVICE))
        if moved["still_readable"]:
            svc.events.put(("alert", "Delete these old files yourself, other Windows users can read them: "
                                     + ", ".join(moved["still_readable"])))
    if data_dir.INSTALLED and not data_dir.is_private(data_dir.DATA_DIR):
        svc.events.put(("alert", f"{data_dir.DATA_DIR} could not be protected. Other Windows users may be able to read it."))


def open_data():
    """Before anything else uses the data, after the lock: repairs a damaged database, or moves the old files into a new one.
    Returns what an admin should know, or "". Raises OSError when the program must not start."""
    text = store.repair()
    moved = old_files.import_old()
    if moved:
        if moved["imported"]:
            text += (f"The data moved into a database: {moved['devices']} devices and {moved['incidents']} incidents, all compared "
                     f"with the old files. The old files are kept in {moved['folder']}. ")
        if moved["damaged"]:
            text += "These old files were damaged and could not be used: " + ", ".join(moved["damaged"]) + ". "
        if moved["left"]:
            text += "These old files are open in another program and move at the next start: " + ", ".join(moved["left"]) + "."
    return text


def open_log():
    """Opens the tamper-evident log (NM-SEC-04), after the lock. Raises KeyMissing."""
    problems = events.init(monitor.DATA_DIR, monitor.get_all_incidents)
    if problems:
        say(f"The tamper-evident log had a problem and a new one was started: {problems[0]}")
        monitor.create_incident("Network Monitor", "127.0.0.1", monitor.now(),
                                f"The log file was damaged and kept aside as evidence. {problems[0]}",
                                "Log integrity problem", "High", found_by="Check")


def run_service(stopping):
    """The engine without a window or a terminal, until stopping is set. Windows runs this (winservice.py)."""
    data_dir.prepare()                      # not prepare_web(): the web page may be running, see there
    if not take_lock():
        raise AlreadyRunning(monitor.DATA_DIR)
    news = open_data()
    cfg = settings.load()
    open_log()
    import service
    svc = service.Service(cfg)

    def on_event(kind, *data):
        if kind == "alert":                 # nobody sees a popup, so it goes to monitor_log.txt
            monitor.log_text(f"{monitor.now()} | service | {data[0]}")

    svc.listeners.append(on_event)
    report_data_folder(svc)
    if news:
        svc.events.put(("alert", news))
    try:
        svc.start(web_page="service")
        while not stopping.wait(0.25):
            svc.pump()
    finally:
        svc.stop()


def run_headless(svc, allow_scans):
    import service
    if allow_scans and not svc.has_consent():
        svc.give_consent("--allow-scans on the command line")
    printed = {}

    def on_event(kind, *data):
        if kind == "status":
            name, ip, before, after = data
            if printed.get(name) != after:
                printed[name] = after
                say(f"{monitor.now()}  {name:<20} {ip:<15} {after}")
        elif kind == "alert":
            say(f"{monitor.now()}  ! {data[0]}")
        elif kind == "new":
            for event, r in data[0]:
                if event == "opened":
                    say(f"{monitor.now()}  INCIDENT {r['device_name']}: {r['incident_type']} ({r['severity']})")
                else:
                    say(f"{monitor.now()}  resolved {r['device_name']}: {r['incident_type']}")
        elif kind == "moves":
            for name, m in svc.pending_moves().items():
                say(f"{monitor.now()}  ? {name} may have moved to {m['new_ip']}. Confirm it on the web page.")

    svc.listeners.append(on_event)
    svc.start()
    yes = lambda ok: "yes" if ok else "no"
    say("Network Monitor is running without a window.")
    say()
    if shared.WEB["port"]:
        say(f"  Web page:       {svc.web_url}   (on this computer: {shared.web_url('localhost')})")
        if shared.WEB["scheme"] == "https":
            import web
            say(f"  Certificate:    SHA-256 {web.certificate_fingerprint()}")
        else:
            say("  HTTPS is off:   the web page is viewer-only for other computers (turn on HTTPS in Settings)")
        if shared.WEB["first_run"]:
            say(f"  First run:      open {shared.web_url('localhost')} ON THIS COMPUTER to set the admin password.")
            say("                  Or set it from this terminal:  python app.py --set-password admin")
    else:
        say(f"  Web page:       not running. {shared.WEB['error']}")
        if shared.WEB.get("busy"):
            svc.stop()
            return 4                      # the web page is the main job of server mode
    say(f"  Devices:        {len(svc.devices)} (edit them on the web page, Edit devices)")
    if not svc.has_consent():
        say("  Scans:          OFF until you allow them. Restart with --allow-scans (only for devices you own or may test).")
    else:
        say("  Scans:          quick scan of each device every 30 minutes, UDP scan once a day (deep scans are started on the web page)")
    if svc.cfg["email_enabled"]:
        problem = mailer.problem_with(svc.cfg)
        say(f"  Email alerts:   to {svc.cfg['mail_to']}" if not problem else f"  Email alerts:   ON, but {problem}")
    else:
        say("  Email alerts:   off (see docs/USER_GUIDE.txt)")
    say(f"  Telegram alerts: {'on' if svc.cfg['telegram_enabled'] else 'off'}   heartbeat: {'on' if svc.cfg['heartbeat_enabled'] else 'off'}")
    if shared.WEB["port"]:
        connected = users.load().get("admin", {}).get("totp")
        say("  Admin sign-in:  password, then a code from the authenticator app"
            + ("" if connected else " (connect it at the first sign-in, on this computer)"))
    say(f"  nmap: {yes(scanner.find_nmap())}   full scan rights (Administrator): {yes(scanner.is_admin())}")
    say(f"  Files are saved in {monitor.DATA_DIR}")
    if events.JOURNAL is not None:
        say(f"  Tamper-evident log: {events.head()}  (checked at start and every hour)")
    say("  Press Ctrl+C to stop.")
    say()

    def on_term(*_):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, on_term)
    try:
        while True:
            svc.pump()
            time.sleep(0.25)
    except KeyboardInterrupt:
        say("\nStopping.")
    finally:
        svc.stop()
    return 0


def main():
    if sys.stderr is None:          # the windowed .exe has no console: give libraries a place to write to
        sys.stderr = open(os.devnull, "w", encoding="utf-8")
    args = parse_args()
    if args.check_build:
        return check_build(args.check_build)
    if args.prepare_data:
        return prepare_for_setup(args.prepare_data)
    if args.service:
        import winservice
        return winservice.host()
    try:                                    # before anything reads or writes a file
        data_dir.prepare()
        if not service_is_running():
            data_dir.prepare_web()
    except AlreadyRunning:
        already_running_message(args.headless)
        return 3
    except OSError as e:
        text = f"Network Monitor could not prepare its data folder, so it did not start. No data was lost.\n\n{e}"
        say(text) if args.headless else show_message(text)
        return 5
    news = ""
    if take_lock():                         # one running copy per folder (NM-SEC-01). It moved the data already when it runs.
        try:
            news = open_data()
        except OSError as e:
            text = f"Network Monitor could not open its database, so it did not start.\n\n{e}"
            say(text) if args.headless else show_message(text)
            return 5
    cfg = settings.load()
    if args.set_password or args.reset_admin:
        return set_password(args.set_password or "admin", args.reset_admin)
    if args.test_email:
        say("Sending a test email ...")
        problem = mailer.send_test(cfg)
        say(f"Could not send it: {problem}" if problem else f"Sent to {cfg['mail_to']}. Check the inbox (and the spam folder).")
        return 1 if problem else 0
    if args.show_fingerprint or args.new_certificate:
        import web
        if args.new_certificate:
            return new_certificate()
        fp = web.certificate_fingerprint()
        say(f"SHA-256 {fp}" if fp else "There is no certificate yet. It is made the first time the web page starts with HTTPS.")
        return 0

    headless = args.headless
    if not take_lock():                     # one running copy per folder (security task NM-SEC-01)
        already_running_message(headless)
        return 3
    try:
        open_log()
    except keystore.KeyMissing as e:
        say(str(e)) if headless else show_message(str(e))
        return 6

    import service
    if not headless:
        try:
            import tkinter
            import gui
        except ImportError as e:
            say(f"The desktop window is not available ({e}). Starting without a window.")
            say("For the window install customtkinter: run build.bat.")
            headless = True
    svc = service.Service(cfg)
    report_data_folder(svc)
    if news:
        svc.events.put(("alert", news))
    if headless:
        return run_headless(svc, args.allow_scans)
    try:                          # its own taskbar button and icon, not grouped under Python
        import ctypes
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("Project76.NetworkMonitor")
    except Exception:
        pass
    if args.allow_scans and not svc.has_consent():
        svc.give_consent("--allow-scans on the command line")
    try:
        window = gui.App(svc, start_hidden=args.tray)
    except tkinter.TclError as e:
        say(f"Could not open the window ({e}). Starting without a window.")
        return run_headless(svc, args.allow_scans)
    window.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
