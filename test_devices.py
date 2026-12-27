"""Upload device list and Empty device list (desktop window actions). No network, no nmap and no window needed."""
import os

import devices_io, service, settings, shared, store
from testenv import TMP as tmp


def write(name, text):
    path = os.path.join(tmp, name)
    with open(path, "w", encoding="utf-8", newline="") as f:
        f.write(text)
    return path

def current():
    return store.db.devices()


def test_reading_an_upload(check):
    good = write("good.csv", "device_name,ip_address\nrouter,192.168.1.1\ncam 1,192.168.1.20\n\n")
    check("a good file is read", devices_io.read_upload(good) == ([("router", "192.168.1.1"), ("cam 1", "192.168.1.20")], []))
    excel = write("excel.csv", "﻿Device Name,IP Address,notes\npc,10.0.0.2,office\n")
    check("Excel header names and a BOM are accepted", devices_io.read_upload(excel)[0] == [("pc", "10.0.0.2")])
    check("a wrong header is refused", devices_io.read_upload(write("h.csv", "host,addr\na,10.0.0.1\n"))[1])
    bad = devices_io.read_upload(write("bad.csv", "device_name,ip_address\na,10.0.0.300\nb,10.0.0.2\nB,10.0.0.3\n"))
    check("every bad line is reported at once", bad[0] == [] and len(bad[1]) == 2
          and bad[1][0].startswith("Line 2") and bad[1][1].startswith("Line 4"))
    check("a formula cell is refused", devices_io.read_upload(write("f.csv", "device_name,ip_address\n=cmd(),10.0.0.1\n"))[1])
    check("an empty file is refused", devices_io.read_upload(write("e.csv", "\n\n"))[1])
    check("a header with no devices is refused", devices_io.read_upload(write("n.csv", "device_name,ip_address\n"))[1])
    many = "device_name,ip_address\n" + "".join(f"d{i},10.0.1.{i}\n" for i in range(1, shared.MAX_DEVICES + 2))
    check(f"more than {shared.MAX_DEVICES} devices is refused", devices_io.read_upload(write("m.csv", many))[1])
    full = [(f"device number {i}", f"10.0.1.{i}") for i in range(1, 101)]
    text = "device_name,ip_address\n" + "".join(f"{n},{ip}\n" for n, ip in full)
    check("100 devices are accepted, typed in or as a file",
          shared.validate_devices(full) == (full, "") and devices_io.read_upload(write("full.csv", text)) == (full, []))
    check("101 devices are refused", shared.validate_devices(full + [("one more", "10.0.2.1")])[0] is None)
    big = write("big.csv", "device_name,ip_address\n" + "x" * (devices_io.MAX_FILE_BYTES + 1))
    check("a very large file is refused", devices_io.read_upload(big)[1])


def test_upload_and_empty(check):
    good = write("good.csv", "device_name,ip_address\nrouter,192.168.1.1\ncam 1,192.168.1.20\n\n")
    service.write_devices([("old1", "10.9.9.1"), ("old2", "10.9.9.2")])
    svc = service.Service(settings.load())
    problems, saved = svc.upload_devices(good)
    check("upload replaces the list (old devices are gone)", problems == [] and current() == [("router", "192.168.1.1"), ("cam 1", "192.168.1.20")])
    check("the service uses the new list", svc.devices == [("router", "192.168.1.1"), ("cam 1", "192.168.1.20")])
    with open(saved, newline="", encoding="utf-8-sig") as f:
        check("the old list was backed up first", "old1" in f.read())
    before = current()
    problems, saved = svc.upload_devices(write("bad2.csv", "device_name,ip_address\nx,not-an-ip\n"))
    check("a bad upload changes nothing and makes no backup", problems and saved is None and current() == before)

    problem, saved = svc.empty_devices()
    check("empty leaves no device", problem is None and current() == [] and svc.devices == [])
    with open(saved, newline="", encoding="utf-8-sig") as f:
        check("the list was backed up before emptying", "router" in f.read())
    check("the emptied list reloads as empty", service.load_devices() == ([], None))


def test_backups(check):
    service.write_devices([("pc", "10.0.0.2")])
    for _ in range(devices_io.KEEP_BACKUPS + 3):
        devices_io.backup()
    check(f"only the newest {devices_io.KEEP_BACKUPS} backups are kept",
          len(os.listdir(devices_io.BACKUP_DIR)) == devices_io.KEEP_BACKUPS)
