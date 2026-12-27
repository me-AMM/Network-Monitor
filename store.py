"""The database: one file, data\\netmon.db, made with SQLite (part of Python). It replaces the CSV and JSON files of 4.3.0.

    incidents    one row per incident, archived = 1 for old resolved ones
    devices      the device list, in its order
    documents    everything else as JSON under a name: settings, users, device_ids, baseline/<id>/quick, latest/<id>/deep ...

change() writes everything or nothing, also when the PC loses power halfway. Every problem is raised as StoreError, which is an
OSError, so the rest of the program treats it like any other disk problem.

Not in the database: the tamper-evident journal (evidence must not be in the file it watches), my_rules.csv (made to be edited by
hand) and the text logs."""
import contextlib, glob, json, os, sqlite3, threading, time

import data_dir

FIELDS = ("incident_id", "device_name", "ip_address", "incident_type", "severity", "status",
          "detected_at", "resolved_at",      # resolved_at is empty while the incident is still open
          "details",
          "found_by")                        # Ping, Quick, Deep or UDP (a Quick scan never closes what a Deep scan found)
TABLES = ("CREATE TABLE IF NOT EXISTS incidents (" + ", ".join(f"{f} TEXT NOT NULL" for f in FIELDS)
          + ", archived INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (incident_id))",
          "CREATE TABLE IF NOT EXISTS devices (position INTEGER PRIMARY KEY, name TEXT NOT NULL, ip TEXT NOT NULL)",
          "CREATE TABLE IF NOT EXISTS documents (name TEXT PRIMARY KEY, body TEXT NOT NULL)")
KEEP_BACKUPS = 7
OLD_FILES = ("devices.csv", "incident_reports.csv", "incident_archive.csv", "incident_pending.json", "settings.json", "users.json")


class StoreError(OSError):
    """The database cannot be read or written now."""


class Database:
    def __init__(self, path):
        self.path = path
        self.lock = threading.RLock()           # one connection for all threads, one at a time
        self._con = None

    def _open(self):
        if self._con is None:
            folder = os.path.dirname(self.path)
            if self is db and not os.path.exists(self.path) and any(os.path.exists(os.path.join(folder, n)) for n in OLD_FILES):
                raise StoreError("The files of the older version must move into the database first (old_files.py).")
            con = sqlite3.connect(self.path, timeout=5, check_same_thread=False, isolation_level=None)
            try:
                con.execute("PRAGMA synchronous = FULL")
                for table in TABLES:
                    con.execute(table)
            except sqlite3.Error:
                con.close()
                raise
            self._con = con
        return self._con

    def close(self):
        with self.lock:
            if self._con is not None:
                self._con.close()
                self._con = None

    def read(self, sql, *values):
        with self.lock:
            try:
                return self._open().execute(sql, values).fetchall()
            except sqlite3.Error as e:
                raise StoreError(f"The database could not be read ({e}).") from e

    @contextlib.contextmanager
    def change(self):
        """with db.change() as con: ...   Everything inside is saved together, or not at all."""
        with self.lock:
            try:
                con = self._open()
                con.execute("BEGIN IMMEDIATE")
                try:
                    yield con
                    con.execute("COMMIT")
                except BaseException:
                    with contextlib.suppress(sqlite3.Error):
                        con.execute("ROLLBACK")
                    raise
            except sqlite3.Error as e:
                raise StoreError(f"The database could not be written ({e}). Check the free disk space.") from e

    def version(self):
        """Changes when another program changed the file."""
        return self.read("PRAGMA data_version")[0][0]

    # ---- documents
    def get(self, name, default=None):
        found = self.read("SELECT body FROM documents WHERE name = ?", name)
        return json.loads(found[0][0]) if found else default

    def put(self, name, value):
        with self.change() as con:
            con.execute("INSERT OR REPLACE INTO documents VALUES (?, ?)", (name, json.dumps(value)))

    def delete(self, *names):
        with self.change() as con:
            con.executemany("DELETE FROM documents WHERE name = ?", [(n,) for n in names])

    # ---- devices and incidents
    def devices(self):
        return [tuple(r) for r in self.read("SELECT name, ip FROM devices ORDER BY position")]

    def save_devices(self, devices):
        with self.change() as con:
            con.execute("DELETE FROM devices")
            con.executemany("INSERT INTO devices (name, ip) VALUES (?, ?)", list(devices))

    def incidents(self, archived):
        return [dict(zip(FIELDS, r)) for r in
                self.read(f"SELECT {', '.join(FIELDS)} FROM incidents WHERE archived = ? ORDER BY rowid", int(archived))]

    # ---- damage and backups
    def problem(self):
        """What SQLite's own check says, or '' when the file is healthy."""
        try:
            answer = self.read("PRAGMA quick_check")[0][0]
        except StoreError as e:
            return str(e)
        return "" if answer == "ok" else answer

    def copy_to(self, path):
        """A complete copy, also while the program is working. A half-written copy never gets the real name."""
        with self.lock:
            try:
                target = sqlite3.connect(path + ".new")
                try:
                    self._open().backup(target)
                finally:
                    target.close()
            except sqlite3.Error as e:
                raise StoreError(f"The database could not be copied ({e}).") from e
            os.replace(path + ".new", path)


db = Database(os.path.join(data_dir.DATA_DIR, "netmon.db"))


def add_incidents(con, rows, archived=0):
    con.executemany(f"INSERT OR REPLACE INTO incidents VALUES ({', '.join('?' * len(FIELDS))}, ?)",
                    [[r[f] for f in FIELDS] + [archived] for r in rows])


def _backups(folder):
    return sorted(glob.glob(os.path.join(folder, "netmon_*.db")), reverse=True)            # newest first


def backup_folder():
    return os.path.join(os.path.dirname(db.path), "backups", "database")


def backup_today():
    """One copy per day, the newest 7 are kept. A damaged database is never copied over the good copies."""
    folder = backup_folder()
    target = os.path.join(folder, f"netmon_{time.strftime('%Y-%m-%d')}.db")
    if os.path.exists(target):
        return
    problem = db.problem()
    if problem:
        raise StoreError(f"The database is damaged ({problem}). Restart Network Monitor: it then uses the newest good copy.")
    os.makedirs(folder, exist_ok=True)
    db.copy_to(target)
    for old in _backups(folder)[KEEP_BACKUPS:]:
        os.remove(old)


def repair():
    """At the start: puts the newest good copy in place of a damaged database. Returns what happened as text, or ''.
    The damaged file is kept. Raises StoreError when there is no good copy."""
    if not os.path.exists(db.path) or not db.problem():
        return ""
    good = next((p for p in _backups(backup_folder()) if not _problem_of(p)), None)
    if good is None:
        raise StoreError(f"{db.path} is damaged and there is no good copy in {backup_folder()}. Nothing was changed.")
    db.close()
    damaged = f"{db.path}.damaged-{time.strftime('%Y%m%d-%H%M%S')}"
    os.replace(db.path, damaged)
    source = Database(good)
    try:
        source.copy_to(db.path)
    finally:
        source.close()
    return (f"The database was damaged, so the copy {os.path.basename(good)} was restored. Newer changes are missing. "
            f"The damaged file was kept as {os.path.basename(damaged)}.")


def _problem_of(path):
    copy = Database(path)
    try:
        return copy.problem()
    finally:
        copy.close()
