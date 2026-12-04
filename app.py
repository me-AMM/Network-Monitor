"""Network Monitor, Project 76 (version 4).

Desktop window:        python app.py              (Windows: start.bat, Linux: ./run.sh or the menu launcher)
Start in the tray:     python app.py --tray       (the window stays hidden until you open it from the tray icon)
Server, no screen:     python app.py --headless   (web page only; Linux starts like this when there is no screen)
Test the email:        python app.py --test-email
Allow scans:           python app.py --headless --allow-scans   (the one-time scan permission, for a server)
Web passwords:         python app.py --set-password admin       (or viewer; handy on a server without a screen)
HTTPS certificate:     python app.py --show-fingerprint         (compare it with the browser's certificate details)
                       python app.py --new-certificate          (after the PC got a new IP address)

Only one copy runs per program folder (a second start shows a message and exits with code 3).

Windows: build.bat installs everything. Linux (Ubuntu, Kali, Debian): ./install.sh  (see README.txt).
"""
import argparse, os, platform, queue, signal, sys, time

import events, mailer, monitor, scanner, settings, shared
from single_instance import AlreadyRunning, SingleInstance

SYSTEM = platform.system()


def say(text=""):
    if sys.stdout is not None:
        print(text, flush=True)


def parse_args():
    p = argparse.ArgumentParser(description="Network Monitor, Project 76")
    p.add_argument("--headless", action="store_true", help="no window: ping, scan and serve the web page only")
    p.add_argument("--tray", action="store_true", help="start with the window hidden in the tray")
    p.add_argument("--allow-scans", action="store_true",
                   help="give the one-time permission to scan (only for devices you own or may test)")
    p.add_argument("--test-email", action="store_true", help="send a test email with the settings in settings.json")
    p.add_argument("--set-password", choices=["admin", "viewer"], metavar="admin|viewer",
                   help="set the web page password for admin or viewer, then exit")
    p.add_argument("--show-fingerprint", action="store_true", help="print the HTTPS certificate fingerprint, then exit")
    p.add_argument("--new-certificate", action="store_true", help="make a new HTTPS certificate, then exit")
    return p.parse_args()


_instance_lock = None          # module level: the lock must stay alive for the whole run (NM-SEC-01)


def take_lock():
    """True when this is the only running copy for this program folder."""
    global _instance_lock
    if _instance_lock is None:
        try:
            _instance_lock = SingleInstance(monitor.BASE_DIR).acquire()
        except AlreadyRunning:
            return False
    return True


def already_running_message(headless):
    text = "Network Monitor is already running.\nOpen it from the tray icon next to the clock."
    if headless:
        say("Network Monitor is already running for this folder. Stop that copy first.")
        return
    try:
        import tkinter as tk
        from tkinter import messagebox
        root = tk.Tk()
        root.withdraw()
        messagebox.showinfo("Network Monitor", text)
        root.destroy()
    except Exception:
        say(text)


def set_password(who):
    import getpass
    try:
        import web
    except Exception as e:
        say(f"The web page is not available ({e}). Run install.sh or build.bat first.")
        return 1
    pw = getpass.getpass(f"New web password for {who}: ")
    if len(pw) < web.MIN_PASSWORD:
        say(f"Use at least {web.MIN_PASSWORD} characters. Nothing was changed.")
        return 1
    if getpass.getpass("Type it again: ") != pw:
        say("The two passwords do not match. Nothing was changed.")
        return 1
    web.save_user(who, pw, who)
    if take_lock():                     # only when the app is not running: the journal has one writer
        events.init(monitor.BASE_DIR, monitor.get_all_incidents)
        events.audit("PASSWORD_CHANGED", f"cli:{getpass.getuser()}", "command line", target=who)
    say(f"The {who} password was saved. Sign in on the web page with the user name {who}.")
    return 0


def has_display():
    if SYSTEM != "Linux":
        return True
    return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))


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
                say(f"{monitor.now()}  ? {name} may have moved to {m['new_ip']}. Confirm it on the web page (Devices tab).")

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
            say("  HTTPS is off:   the web page is viewer-only for other computers (turn on web_https in settings.json)")
        if shared.WEB["first_run"]:
            say(f"  First run:      open {shared.web_url('localhost')} ON THIS COMPUTER to set the admin password.")
            say("                  Or set it from this terminal:  ./run.sh --set-password admin")
    else:
        say(f"  Web page:       not running. {shared.WEB['error']}")
        if shared.WEB.get("busy"):
            svc.stop()
            return 4                      # the web page is the main job of server mode
    say(f"  Devices:        {len(svc.devices)} (edit them on the web page, Edit devices)")
    if not svc.has_consent():
        say("  Scans:          OFF until you allow them. Restart with --allow-scans (only for devices you own or may test).")
    else:
        say("  Scans:          quick scan of each device every 30 minutes (deep scans are started from the desktop window)")
    if svc.cfg["email_enabled"]:
        problem = mailer.problem_with(svc.cfg)
        say(f"  Email alerts:   to {svc.cfg['mail_to']}" if not problem else f"  Email alerts:   ON, but {problem}")
    else:
        say("  Email alerts:   off (see README: settings.json)")
    say(f"  nmap: {yes(scanner.find_nmap())}   full scan rights (root or setcap): {yes(scanner.is_admin())}")
    say(f"  Files are saved in {monitor.BASE_DIR}")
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
    cfg = settings.load()
    if args.set_password:
        return set_password(args.set_password)
    if args.test_email:
        say("Sending a test email ...")
        problem = mailer.send_test(cfg)
        say(f"Could not send it: {problem}" if problem else f"Sent to {cfg['mail_to']}. Check the inbox (and the spam folder).")
        return 1 if problem else 0
    if args.show_fingerprint or args.new_certificate:
        import web
        if args.new_certificate:
            say(f"New certificate made. SHA-256 {web.new_certificate()}")
            say("Restart Network Monitor so the web page uses it.")
        else:
            fp = web.certificate_fingerprint()
            say(f"SHA-256 {fp}" if fp else "There is no certificate yet. It is made the first time the web page starts with HTTPS.")
        return 0

    headless = args.headless or not has_display()
    if not take_lock():                     # one running copy per folder (security task NM-SEC-01)
        already_running_message(headless)
        return 3
    integrity_problems = events.init(monitor.BASE_DIR, monitor.get_all_incidents)   # NM-SEC-04, after the lock
    if integrity_problems:
        say(f"The tamper-evident log had a problem and a new one was started: {integrity_problems[0]}")
        monitor.create_incident("Network Monitor", "127.0.0.1", monitor.now(),
                                f"The log file was damaged and kept aside as evidence. {integrity_problems[0]}",
                                "Log integrity problem", "High", found_by="Check")

    import service
    if not headless:
        try:
            import tkinter
            import gui
        except ImportError as e:
            say(f"The desktop window is not available ({e}). Starting without a window.")
            say("For the window install customtkinter (and python3-tk on Linux): run install.sh or build.bat.")
            headless = True
    svc = service.Service(cfg)
    if headless:
        return run_headless(svc, args.allow_scans)
    if SYSTEM == "Windows":       # its own taskbar button and icon, not grouped under Python
        try:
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
