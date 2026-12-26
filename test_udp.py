"""python test_udp.py  - the separate UDP scan (Phase 2, step 4).
UDP has no "hello": a silent port may be open or blocked. nmap calls that open|filtered. It counts as unknown here.
The last test runs nmap against this PC only (127.0.0.1); it is skipped when nmap is not installed."""
import testenv                                                      # first: keeps the tests away from real data
import os, socket, threading, unittest
from unittest import mock

import explain, monitor, parser, rules, scan_incidents, scanflow, scanner, scheduler, shared

testenv.use_temp_files()
SAMPLE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "samples", "udp_device.xml")
NMAP = scanner.find_nmap()


def scan(open_ports, judged, kind="UDP"):
    s = parser.empty_scan("192.168.1.30")
    s.update(scan_type=kind, scanned_ports=judged,
             ports=[{"port": n, "protocol": "udp" if kind == "UDP" else "tcp", "service": "", "product": "", "version": "",
                     "method": "table", "tunnel": ""} for n in open_ports])
    return s


def process(s):
    scan_incidents.process_scan("dev", s, rules.evaluate(s))
    return sorted(r["incident_type"] for r in monitor.open_incidents("dev"))


class Reading(unittest.TestCase):
    def setUp(self):
        self.scan = parser.parse_xml(SAMPLE)

    def test_only_an_answer_counts_as_open(self):
        self.assertEqual([p["port"] for p in self.scan["ports"]], [161])

    def test_silent_ports_are_unknown(self):
        self.assertEqual(self.scan["unknown_ports"], "69,623")

    def test_only_open_and_closed_ports_were_judged(self):
        self.assertEqual(self.scan["scanned_ports"], "123,161,20000-20002")

    def test_the_default_snmp_password_is_named(self):
        self.assertIn("default password", rules.evaluate(self.scan)[0]["sure"])


class Incidents(unittest.TestCase):
    def setUp(self):
        testenv.clean()

    def test_open_snmp_opens_one(self):
        self.assertEqual(process(scan([161], "69,161")), ["Risky service open (UDP port 161)"])
        self.assertEqual(monitor.open_incidents("dev")[0]["found_by"], "UDP")

    def test_silence_neither_opens_nor_closes(self):
        process(scan([161], "69,161"))
        self.assertEqual(process(scan([], "69")), ["Risky service open (UDP port 161)"])

    def test_a_closed_port_closes_it(self):
        process(scan([161], "69,161"))
        self.assertEqual(process(scan([], "69,161")), [])

    def test_tcp_and_udp_do_not_touch_each_other(self):
        process(scan([161], "161"))
        process(scan([161], "161", "Quick"))
        both = ["Risky service open (UDP port 161)", "Risky service open (port 161)"]
        self.assertEqual(process(scan([161], "161", "Deep")), both)
        self.assertEqual(process(scan([], "161", "Quick")), both[:1])
        self.assertEqual(process(scan([], "161", "Deep")), both[:1])

    def test_a_port_that_was_silent_first_is_not_new(self):
        process(scan([], "9"))
        self.assertEqual(process(scan([5060], "9,5060")), [])

    def test_a_tcp_only_rule_says_nothing_about_udp(self):
        self.assertEqual(process(scan([23], "23")), [])


class Screens(unittest.TestCase):
    def test_the_device_risk_includes_udp(self):
        low, high = {"risk": "Low", "scan": {"scanned_at": "2"}}, {"risk": "High", "scan": {"scanned_at": "1"}}
        failed = {"risk": "Scan failed", "scan": {"scanned_at": "3"}}
        self.assertEqual(scanflow.device_risk({"Quick": low, "Deep": None, "UDP": high}), "High")
        self.assertEqual(scanflow.device_risk({"Quick": low, "Deep": None, "UDP": failed}), "Low")
        self.assertEqual(scanflow.device_risk({"Quick": None, "Deep": None, "UDP": None}), "")
        self.assertIs(scanflow.shown({"Quick": low, "Deep": None, "UDP": high}), low)

    def test_the_summary_mentions_unknown_ports(self):
        s = parser.parse_xml(SAMPLE)
        s["scan_type"] = "UDP"
        self.assertIn("2 ports gave no answer", explain.summary(s, rules.evaluate(s)))

    def test_the_result_survives_a_restart(self):
        testenv.clean()
        import device_ids
        device_ids.sync(scanflow.SCAN_DIR, [("dev", "192.168.1.30")])
        scanflow._save(scanflow.build_result("dev", "192.168.1.30", scan([161], "161")))
        self.assertTrue(scanflow.load_latest_all()["dev"]["UDP"]["findings"])


class Timetable(unittest.TestCase):
    def run_hours(self, hours, status="ok", names=3):
        started, clock = [], {"t": 1_800_000.0}

        def fake(name, ip, kind):
            started.append((clock["t"], name, kind))
            return {"name": name, "ip": ip, "scan_type": kind, "opened": [], "scan": {"status": status}}
        s = scheduler.ScanScheduler(on_result=lambda n, r: None, clock=lambda: clock["t"], workers=1)
        self.addCleanup(s.stop)
        with mock.patch.object(scanflow, "run_scan", fake), mock.patch.object(s.pool, "submit", lambda job, *a: job(*a)):
            s.set_devices([(f"d{i}", f"10.0.0.{i}") for i in range(names)])
            for _ in range(int(hours * 360)):
                clock["t"] += 10
                s.start_due(clock["t"])
        return started

    def test_once_a_day_per_device_and_quick_scans_go_on(self):
        started = self.run_hours(47)
        for name in ("d0", "d1", "d2"):
            self.assertEqual(sum(1 for _, n, k in started if (n, k) == (name, "UDP")), 2)
            self.assertGreaterEqual(sum(1 for _, n, k in started if (n, k) == (name, "Quick")), 90)

    def test_a_device_that_was_off_is_tried_again_in_an_hour(self):
        self.assertIn(sum(1 for _, n, k in self.run_hours(5, "host_down", 1) if k == "UDP"), (4, 5))

    def test_only_two_at_the_same_time(self):
        s = scheduler.ScanScheduler(on_result=lambda n, r: None, clock=lambda: 9e9, workers=1)
        self.addCleanup(s.stop)
        s.set_devices([(f"d{i}", f"10.0.0.{i}") for i in range(9)])
        s.due = {n: float("inf") for n in s.due}
        s.udp_due = {n: 0 for n in s.udp_due}
        with mock.patch.object(s.pool, "submit"):
            s.start_due(9e9)
        self.assertEqual(sorted(s.busy.values()), ["UDP", "UDP"])


@unittest.skipUnless(NMAP, "nmap is not installed")
class RealNmap(unittest.TestCase):
    def test_every_udp_rule_port_is_in_the_scan(self):
        want = {n for n, r in rules.load_rules().items() if "udp" in r["protocol"]}
        cmd = scanner.build_command(NMAP, "127.0.0.1", scanner.UDP, "x.xml", False)
        self.assertEqual(parser.port_set(cmd[cmd.index("-p") + 1]), want)
        self.assertIn(161, want)

    def test_a_made_up_snmp_device_and_a_silent_port(self):
        servers = []
        for port in (161, 623):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.addCleanup(s.close)
            try:
                s.bind(("127.0.0.1", port))
            except OSError:
                self.skipTest(f"port {port} is in use")
            servers.append(s)

        def answer():
            while True:
                try:
                    data, who = servers[0].recvfrom(2000)
                except ConnectionError:
                    continue
                except OSError:
                    return
                i = data.find(b"\xa0")                               # GetRequest -> GetResponse
                if i > 0:
                    servers[0].sendto(data[:i] + b"\xa2" + data[i + 1:], who)
        threading.Thread(target=answer, daemon=True).start()
        got = scanner.scan_device("127.0.0.1", scanner.UDP)
        self.assertEqual(got["status"], "ok", got["error"])
        f = next(f for f in rules.evaluate(got) if f["port"] == 161)
        self.assertEqual((f["risk"], f["confidence"]), ("Medium", "Confirmed"))
        self.assertIn(623, parser.port_set(got["unknown_ports"]))


if __name__ == "__main__":
    unittest.main()
