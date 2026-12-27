"""python test_device_ids.py  - every device has its own baseline and scan files (Phase 1, bug 4).
No network and no nmap needed: the scans are made up."""
import testenv                                                      # first: keeps the tests away from real data
import json, os, unittest
from unittest import mock

import monitor, old_files, parser, scan_incidents, scanflow, scanner, scheduler, service, settings, shared, store

testenv.use_temp_files()
service.CONSENT_FILE = os.path.join(testenv.TMP, "scan_consent.txt")
QUICK = "Quick"


def scan_of(ip, ports=(80,), mac="AA:AA:AA:AA:AA:01", kind=QUICK):
    scan = parser.empty_scan(ip)
    scan.update(scan_type=kind, scanned_ports="1-65535", mac=mac,
                ports=[{"port": p, "protocol": "tcp", "service": "http", "product": "", "version": ""} for p in ports])
    return scan


def run(name, ip, **kw):
    with mock.patch.object(scanner, "scan_device", lambda *_: scan_of(ip, **kw)):
        return scanflow.run_scan(name, ip, QUICK)


def types(name):
    return sorted(r["incident_type"] for r in monitor.open_incidents(name))


def new_service(devices=None):
    """A start of the program (without its background threads)."""
    if devices is not None:
        service.write_devices(devices)
    return service.Service(dict(settings.DEFAULTS))


def upgrade(devices, **files):
    """The files of version 4.2.0, then the first start of this version."""
    os.makedirs(os.path.join(testenv.TMP, "scans"), exist_ok=True)
    for name, data in files.items():
        with open(os.path.join(testenv.TMP, "scans", name + "_quick.json"), "w", encoding="utf-8") as f:
            json.dump(data, f)
    with open(os.path.join(testenv.TMP, "devices.csv"), "w", encoding="utf-8") as f:
        f.write("device_name,ip_address\n" + "".join(f"{n},{ip}\n" for n, ip in devices))
    old_files.import_old()
    return new_service()


class DeviceIds(unittest.TestCase):
    def setUp(self):
        testenv.clean()
        for key in ("scans", "moves", "snaps"):
            shared.STATE[key] = {}

    def test_similar_names_do_not_share_files(self):
        new_service([("cam 1", "10.0.0.1"), ("cam_1", "10.0.0.2")])
        run("cam 1", "10.0.0.1", ports=(80,), mac="AA:AA:AA:AA:AA:01")
        run("cam_1", "10.0.0.2", ports=(80, 8000), mac="AA:AA:AA:AA:AA:02")
        self.assertEqual((types("cam 1"), types("cam_1")), ([], []))
        again = scanflow.load_latest_all()
        self.assertEqual(again["cam 1"][QUICK]["scan"]["mac"], "AA:AA:AA:AA:AA:01")
        self.assertEqual(again["cam_1"][QUICK]["scan"]["mac"], "AA:AA:AA:AA:AA:02")

    def test_manual_ip_change_resets_the_baseline(self):
        svc = new_service([("cam", "10.0.0.1")])
        run("cam", "10.0.0.1")
        svc.save_devices([("cam", "10.0.0.9")])
        self.assertEqual(scanflow.known_mac("cam"), "")
        run("cam", "10.0.0.9", ports=(80, 8000), mac="AA:AA:AA:AA:AA:02")
        self.assertEqual(types("cam"), [])

    def test_ip_changed_in_the_file_while_the_app_was_closed(self):
        new_service([("cam", "10.0.0.1")])
        run("cam", "10.0.0.1")
        new_service([("cam", "10.0.0.9")])
        run("cam", "10.0.0.9", ports=(80, 8000), mac="AA:AA:AA:AA:AA:02")
        self.assertEqual(types("cam"), [])

    def test_confirmed_move_keeps_the_baseline(self):
        svc = new_service([("cam", "10.0.0.1")])
        run("cam", "10.0.0.1")
        shared.STATE["moves"]["cam"] = {"old_ip": "10.0.0.1", "new_ip": "10.0.0.9", "mac": "AA:AA:AA:AA:AA:01", "found_at": ""}
        svc.answer_move(True, "cam", "10.0.0.9")
        new_service()                                               # also after a restart
        run("cam", "10.0.0.9", ports=(80, 8000))
        self.assertEqual(types("cam"), ["New open port (port 8000)"])

    def test_other_changes_keep_the_baseline(self):
        svc = new_service([("cam", "10.0.0.1")])
        run("cam", "10.0.0.1")
        svc.save_devices([("new", "10.0.0.5"), ("cam", "10.0.0.1")])
        svc.save_devices([])                                        # emptied by mistake ...
        svc.save_devices([("cam", "10.0.0.1")])                     # ... and uploaded again
        run("cam", "10.0.0.1", ports=(80, 8000))
        self.assertEqual(types("cam"), ["New open port (port 8000)"])

    def _change_during_scan(self, new_list):
        svc = new_service([("cam", "10.0.0.1")])
        sched = scheduler.ScanScheduler(on_result=lambda n, r: None)
        sched.set_devices([("cam", "10.0.0.1")])
        svc.scans = sched

        def slow_scan(ip, kind):
            if ip == "10.0.0.1":
                svc.save_devices(new_list)
            return scan_of(ip, ports=(23,))
        with mock.patch.object(scanner, "scan_device", slow_scan):
            sched._job("cam", "10.0.0.1", QUICK)
        sched.stop()
        return sched

    def test_late_scan_of_the_old_address_is_thrown_away(self):
        sched = self._change_during_scan([("cam", "10.0.0.9")])
        self.assertEqual(types("cam"), [])
        self.assertIsNone(scan_incidents.load_baseline("cam", QUICK))
        self.assertLessEqual(sched.due["cam"], sched.clock())       # the new address is scanned next, not in 30 minutes
        run("cam", "10.0.0.9", ports=(8000,), mac="AA:AA:AA:AA:AA:02")
        self.assertEqual(types("cam"), [])

    def test_late_scan_of_a_removed_device_opens_nothing(self):
        self._change_during_scan([])
        self.assertEqual(types("cam"), [])

    # ---- disk problems (device_ids.py is new, so these cannot run on 4.2.0)

    def test_id_file_that_could_not_be_written_is_retried(self):
        import device_ids
        svc = new_service([("cam", "10.0.0.1")])
        with mock.patch.object(device_ids, "_save", side_effect=OSError(28, "No space left on device")):
            svc.save_devices([("cam", "10.0.0.9")])
        svc._handle(("round", 1, monitor.now()))
        run("cam", "10.0.0.9")
        self.assertIsNotNone(scan_incidents.load_baseline("cam", QUICK))

    def test_unreadable_id_file_does_not_hand_out_new_ids(self):
        import device_ids
        new_service([("cam", "10.0.0.1")])
        run("cam", "10.0.0.1")
        with mock.patch.object(store.Database, "read", side_effect=store.StoreError("locked")):
            new_service()                                           # must not raise
        new_service([("cam", "10.0.0.1")])
        run("cam", "10.0.0.1", ports=(80, 8000))
        self.assertEqual(types("cam"), ["New open port (port 8000)"])
        entries = device_ids.load()
        with mock.patch.object(store.Database, "read", side_effect=store.StoreError("locked")):
            self.assertRaises(OSError, device_ids.sync, [("cam", "10.0.0.1")])
        self.assertEqual(device_ids.load(), entries)

    # ---- files of version 4.2.0, which were named after the device name

    def test_upgrade_keeps_a_matching_baseline(self):
        upgrade([("cam", "10.0.0.1")], baseline_cam=scan_of("10.0.0.1"))
        run("cam", "10.0.0.1", ports=(80, 8000))
        self.assertEqual(types("cam"), ["New open port (port 8000)"])

    def test_upgrade_gives_a_shared_baseline_to_its_owner_only(self):
        upgrade([("cam 1", "10.0.0.1"), ("cam_1", "10.0.0.2")], baseline_cam_1=scan_of("10.0.0.2"))
        run("cam 1", "10.0.0.1", ports=(8000,), mac="AA:AA:AA:AA:AA:03")
        run("cam_1", "10.0.0.2", ports=(80, 8000))
        self.assertEqual((types("cam 1"), types("cam_1")), ([], ["New open port (port 8000)"]))

    def test_upgrade_after_a_confirmed_move(self):
        """The old baseline still has the old address, but the newest scan proves it is the same device (MAC)."""
        upgrade([("cam", "10.0.0.9")], baseline_cam=scan_of("10.0.0.1"),
                latest_cam={"name": "cam", "ip": "10.0.0.9", "scan": scan_of("10.0.0.9"), "scan_type": QUICK, "findings": []})
        run("cam", "10.0.0.9", ports=(80, 8000))
        self.assertEqual(types("cam"), ["New open port (port 8000)"])

    def test_upgrade_drops_a_baseline_of_another_device(self):
        upgrade([("cam", "10.0.0.9")], baseline_cam=scan_of("10.0.0.1"))
        run("cam", "10.0.0.9", ports=(80, 8000), mac="AA:AA:AA:AA:AA:02")
        self.assertEqual(types("cam"), [])


if __name__ == "__main__":
    unittest.main()
