"""python test_ports.py  - every port that has a rule is scanned, and old baselines cope with that (Phase 2, step 2).
The last test runs nmap against this PC only (127.0.0.1); it is skipped when nmap is not installed."""
import testenv                                                      # first: keeps the tests away from real data
import os, socket, tempfile, unittest

import monitor, parser, rules, scan_incidents, scanner

testenv.use_temp_files()
NMAP = scanner.find_nmap()


def scan(ports, looked_at, kind="Quick"):
    s = parser.empty_scan("192.168.1.30")
    s.update(scan_type=kind, scanned_ports=looked_at,
             ports=[{"port": n, "protocol": "tcp", "service": "x", "product": "", "version": ""} for n in ports])
    return s


def process(s):
    scan_incidents.process_scan("dev", s, rules.evaluate(s))
    return sorted(r["incident_type"] for r in monitor.open_incidents("dev"))


class PortLists(unittest.TestCase):
    def ports(self, kind, nmap=NMAP or "nmap"):
        cmd = scanner.build_command(nmap, "127.0.0.1", kind, "out.xml", False)
        self.assertIn("-p", cmd, "the scan only looks at common ports")
        return parser.port_set(cmd[cmd.index("-p") + 1])

    def test_every_rule_port_is_scanned(self):
        for kind in (scanner.QUICK, scanner.DEEP):
            self.assertEqual(set(rules.load_rules()) - self.ports(kind), set(), kind)

    def test_a_deep_scan_looks_at_every_port_of_a_quick_scan(self):
        self.assertEqual(self.ports(scanner.QUICK) - self.ports(scanner.DEEP), set())

    def test_common_ports_come_from_nmap(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "nmap-services"), "w") as f:
                f.write("# comment\nssh\t22/tcp\t0.18\nrare\t50001/tcp\t0.0001\nsnmp\t50002/udp\t0.9\nweb\t50000/tcp\t0.4\n")
            self.assertEqual(scanner.common_ports(os.path.join(d, "nmap.exe"), 2), {22, 50000})

    def test_without_nmaps_list_the_low_ports_are_scanned(self):
        got = self.ports(scanner.QUICK, r"C:\nowhere\nmap.exe")
        self.assertTrue(set(range(1, 1025)) <= got and set(rules.load_rules()) <= got)

    def test_port_list_text(self):
        for ports, text in (({1, 2, 3, 80}, "1-3,80"), ({5}, "5"), (set(), "")):
            self.assertEqual(parser.port_text(ports), text)
        self.assertEqual(parser.port_set(parser.port_text({7, 9, 10, 11, 65535})), {7, 9, 10, 11, 65535})


class OldBaselines(unittest.TestCase):
    """The first scan with version 4.2.0 looked at ports 1-100. The new scan looks at 1-9000."""
    def setUp(self):
        testenv.clean()
        self.assertEqual(process(scan([80], "1-100")), [])

    def test_ports_looked_at_for_the_first_time_are_not_new(self):
        self.assertEqual(process(scan([80, 8123, 8443], "1-9000")), [])

    def test_a_risky_service_there_still_opens_an_incident(self):
        self.assertEqual(process(scan([80, 6379, 8123], "1-9000")), ["Risky service open (port 6379)"])

    def test_a_port_opened_later_is_new(self):
        """Without learning the added ports, nothing on them would ever be reported."""
        process(scan([80, 8123], "1-9000"))
        self.assertEqual(process(scan([80, 8123, 8443], "1-9000")), ["New open port (port 8443)"])

    def test_a_new_port_inside_the_old_list_is_still_reported(self):
        self.assertEqual(process(scan([80, 81, 8123], "1-9000")), ["New open port (port 81)"])
        self.assertEqual(process(scan([80, 81, 8123], "1-9000")), ["New open port (port 81)"], "learned by mistake")

    def test_a_baseline_without_a_port_list_causes_no_flood(self):
        scan_incidents.save_baseline("dev", scan([80], ""), "Quick")
        self.assertEqual(process(scan([80, 8123, 8443], "1-9000")), [])
        self.assertEqual(process(scan([80, 8123, 8443, 9000], "1-9000")), ["New open port (port 9000)"])


@unittest.skipUnless(NMAP, "nmap is not installed")
class RealNmap(unittest.TestCase):
    def test_a_rare_rule_port_is_found_by_the_automatic_scan(self):
        for port in (37777, 34567, 9042, 8728):                      # not in nmap's 1,000 common ports
            s = socket.socket()
            try:
                s.bind(("127.0.0.1", port))
                break
            except OSError:
                s.close()
        else:
            self.skipTest("no free port")
        s.listen(20)
        self.addCleanup(s.close)
        real, scanner.QUICK_ARGS = scanner.QUICK_ARGS, [a for a in scanner.QUICK_ARGS if a not in ("-sV", "--version-light")]
        self.addCleanup(setattr, scanner, "QUICK_ARGS", real)        # only the port list matters here
        got = scanner.scan_device("127.0.0.1", scanner.QUICK)
        self.assertEqual(got["status"], "ok", got["error"])
        self.assertIn(port, [p["port"] for p in got["ports"]])


if __name__ == "__main__":
    unittest.main()
