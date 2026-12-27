"""The private folder for everything the program writes: settings, passwords, keys, incidents, scans, mailbox.

    <program folder>\\          everyone may read and run it (Windows needs that to start the program)
    <program folder>\\data\\     only Administrators and SYSTEM may open it

Version 4.2.0 and older kept these files next to the program, where every Windows user could read them.
prepare() moves them once. app.py calls it at every start, and the setup calls it with --prepare-data.

Why not C:\\ProgramData? A normal user may create folders there, so someone could make ours first and own it.
"""
import hashlib, json, os, re, shutil, stat, subprocess, sys, tempfile, time

from single_instance import SingleInstance

INSTALLED = bool(getattr(sys, "frozen", False))        # True in NetworkMonitor.exe, False when run from source
PROGRAM_DIR = os.path.dirname(sys.executable if INSTALLED else os.path.abspath(__file__))
DATA_DIR = os.path.join(PROGRAM_DIR, "data")
OWN_FOLDER = not INSTALLED and bool(os.environ.get("NETMON_DATA_DIR"))      # for the tests; the installed program ignores it
if OWN_FOLDER:
    DATA_DIR = os.environ["NETMON_DATA_DIR"]

# What versions up to 4.2.0 wrote next to the program.
FILES = ("settings.json", "users.json", "mailbox_password.json", "devices.csv", "incident_reports.csv", "incident_archive.csv",
         "admin_actions.log", "scan_consent.txt", "monitor_log.txt", "monitor_log.csv")
TABLES = ("rules.csv", "device_types.csv")             # may be edited by the user; from source they belong to the program
FOLDERS = ("journal", "logs", "scans", "mailbox", "backups")
OLD_KEYS = ("secret.key", "web_key.pem", "web_cert.pem")     # may have been read: deleted, the program makes new ones

ADMINS, SYSTEM = "*S-1-5-32-544", "*S-1-5-18"          # numbers instead of names: works on Windows in every language


# ---------------------------------------------------------------- permissions

def _icacls(*args):
    exe = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "icacls.exe")
    return subprocess.run([exe, *args], capture_output=True, stdin=subprocess.DEVNULL,
                          creationflags=subprocess.CREATE_NO_WINDOW).returncode == 0


def _only_admins(sddl):
    """Reads Windows' text form of a permission list, for example D:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY).
    True when nothing is inherited (P) and every entry is for Administrators (BA) or SYSTEM (SY)."""
    m = re.match(r"D:([A-Z]*)((?:\([^)]*\))+)", sddl)
    if not m or "P" not in m.group(1):
        return False
    return {entry.split(";")[-1] for entry in re.findall(r"\(([^)]*)\)", m.group(2))} == {"BA", "SY"}


def is_private(path):
    """True when only Administrators and SYSTEM may open this folder. Changes nothing."""
    with tempfile.TemporaryDirectory() as tmp:
        out = os.path.join(tmp, "acl.txt")
        if not _icacls(path, "/save", out):
            return False
        with open(out, encoding="utf-16-le") as f:     # line 1 = the folder's name, line 2 = its permissions
            lines = f.read().lstrip("\ufeff").splitlines()
    return len(lines) > 1 and _only_admins(lines[1])


def protect(path):
    """Administrators own everything in it, and only they and SYSTEM may open it. True when that worked."""
    def lock():
        _icacls(path, "/inheritance:r", "/grant:r", ADMINS + ":(OI)(CI)F", SYSTEM + ":(OI)(CI)F", "/Q")
        return is_private(path)
    _icacls(path, "/setowner", ADMINS, "/T", "/C", "/Q")
    ok = lock()
    if not ok:                                         # someone else was given access by name: clear the list first
        _icacls(path, "/reset", "/Q")
        ok = lock()
    if os.listdir(path):
        _icacls(os.path.join(path, "*"), "/reset", "/T", "/C", "/Q")      # the files inside follow the folder
    return ok


def _is_link(path):
    return bool(os.lstat(path).st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)


# ---------------------------------------------------------------- moving the files of older versions

def _old_files(program, installed):
    """Relative paths of the files an older version left next to the program."""
    found = [n for n in FILES + (TABLES if installed else ()) if os.path.isfile(os.path.join(program, n))]
    for folder in FOLDERS:
        for base, _, names in os.walk(os.path.join(program, folder)):
            found += [os.path.relpath(os.path.join(base, n), program) for n in names]
    return found


def _sha256(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def _place(source, target):
    os.makedirs(os.path.dirname(target), exist_ok=True)
    os.replace(source, target)


def _migrate(program, data, files, keys):
    """Copy everything, check every copy, and only then delete the originals. (Moving would be quicker, but a moved
    file keeps its old permissions.) When a step fails, the originals are still there and the next start repeats it."""
    staging = os.path.join(data, "_migrating")
    shutil.rmtree(staging, ignore_errors=True)
    try:
        for rel in files:
            source, copy = os.path.join(program, rel), os.path.join(staging, rel)
            os.makedirs(os.path.dirname(copy), exist_ok=True)
            shutil.copy2(source, copy)
            if _sha256(source) != _sha256(copy):
                raise OSError(f"The copy of {rel} is not the same as the original.")
        kept = []
        for rel in files:
            copy, target = os.path.join(staging, rel), os.path.join(data, rel)
            if not os.path.exists(target):
                _place(copy, target)
            elif _sha256(copy) != _sha256(target):     # an older version ran again: keep both, never overwrite
                other = os.path.join("older_files", time.strftime("%Y-%m-%d_%H%M%S"), rel)
                _place(copy, os.path.join(data, other))
                kept.append(other)
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    left = []
    for rel in list(files) + list(keys):
        try:
            os.remove(os.path.join(program, rel))
        except OSError:
            left.append(rel)
    for folder in FOLDERS:
        for base, _, _ in os.walk(os.path.join(program, folder), topdown=False):
            try:
                os.rmdir(base)                         # only works on an empty folder
            except OSError:
                pass
    return {"files": len(files), "keys_replaced": len(keys), "kept_separately": kept, "still_readable": left}


def prepare(program=None, data=DATA_DIR, installed=INSTALLED):
    """Makes the data folder, makes it private and moves older files into it. Returns what was moved, or None.
    Raises AlreadyRunning while another copy runs, and OSError when it could not be done (nothing is lost then)."""
    os.makedirs(data, exist_ok=True)
    if _is_link(data):
        raise OSError(f"{data} is a link to another place. Delete the link and start again.")
    if installed and not is_private(data):
        protect(data)                                  # before anything is written into it
    if program is None:
        if OWN_FOLDER:                                 # a test: the files next to the program are not its files
            return None
        program = PROGRAM_DIR
    files = _old_files(program, installed)
    keys = [n for n in OLD_KEYS if os.path.isfile(os.path.join(program, n))]
    if not files and not keys:
        return None
    locks = []
    try:
        for folder in (program, data):                 # an older version locks the program folder
            locks.append(SingleInstance(folder).acquire())
        report = _migrate(program, data, files, keys)
        with open(os.path.join(data, "migration.json"), "w", encoding="utf-8") as f:
            json.dump(dict(report, when=time.strftime("%Y-%m-%d %H:%M:%S"), told=False), f, indent=1)
    finally:
        for lock in locks:
            lock.release()
    try:
        os.remove(os.path.join(program, "networkmonitor.lock"))
    except OSError:
        pass
    return report


ADVICE = ("Your data moved to a private folder and the web page has a new key and certificate, because every Windows user of "
          "this PC could read the old files. Please set new passwords: admin, viewer, mailbox, and the email account if "
          "its password was saved here.")


def news(data=DATA_DIR):
    """The migration report, once: the first time the program itself runs after the move. Otherwise None."""
    path = os.path.join(data, "migration.json")
    try:
        with open(path, encoding="utf-8") as f:
            report = json.load(f)
        if report.pop("told"):
            return None
        with open(path, "w", encoding="utf-8") as f:
            json.dump(dict(report, told=True), f, indent=1)
        return report
    except (OSError, ValueError, KeyError):
        return None
