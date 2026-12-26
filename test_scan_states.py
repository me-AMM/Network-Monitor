"""python test_scan_states.py  - "up with no open ports", "down" and "timed out" are three different things (Phase 1, bug 2).
The last test runs nmap against this PC only (127.0.0.1); it is skipped when nmap is not installed."""
import testenv                                                      # first: keeps the tests away from real data
import os, socket, unittest

import explain, monitor, parser, rules, scan_incidents, scanner

testenv.use_temp_files()
SAMPLES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "samples")


def sample(name):
    scan = parser.parse_xml(os.path.join(SAMPLES, name))
    scan["scan_type"] = "Quick"
    return scan


def process(scan):
    return scan_incidents.process_scan("dev", scan, rules.evaluate(scan) if scan["status"] == "ok" else [])


class ScanStates(unittest.TestCase):
    def setUp(self):
        testenv.clean()

    def test_up_with_no_open_ports_is_a_good_scan(self):
        scan = sample("no_open_ports.xml")
        self.assertEqual((scan["status"], scan["ports"]), ("ok", []))
        self.assertIn("No open ports were found", explain.summary(scan, []))

    def test_a_result_without_details_is_incomplete_not_down(self):
        """nmap says "1 host up" but gives no details (what --open did). It could be clean or timed out."""
        self.assertEqual(sample("no_open_ports_v420.xml")["status"], "error")

    def test_the_app_never_uses_open_option(self):
        self.assertNotIn("--open", scanner.QUICK_ARGS + scanner.DEEP_ARGS)

    def test_a_device_that_did_not_answer_is_still_down(self):
        self.assertEqual(sample("host_down.xml")["status"], "host_down")

    def test_a_timed_out_scan_is_not_a_clean_scan(self):
        self.assertEqual(sample("timed_out.xml")["status"], "timeout")

    def _telnet_open(self):
        scan = parser.empty_scan("192.168.1.30")
        scan.update(scan_type="Quick", scanned_ports="1-65535",
                    ports=[{"port": 23, "protocol": "tcp", "service": "telnet", "product": "", "version": ""}])
        process(scan)
        self.assertEqual(len(monitor.open_incidents("dev")), 1)

    def test_closing_the_last_port_closes_its_incident(self):
        self._telnet_open()
        scan = sample("no_open_ports.xml")
        scan["scanned_ports"] = "1-65535"
        process(scan)
        self.assertEqual(monitor.open_incidents("dev"), [])

    def test_down_or_timed_out_closes_nothing(self):
        self._telnet_open()
        process(sample("host_down.xml"))
        process(sample("timed_out.xml"))
        self.assertEqual(len(monitor.open_incidents("dev")), 1)

    @unittest.skipUnless(scanner.find_nmap(), "nmap is not installed")
    def test_real_nmap_on_this_pc(self):
        with socket.socket() as s:                    # a port that is certainly closed a moment later
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        os.makedirs(scanner.SCAN_DIR, exist_ok=True)
        for kind in (scanner.QUICK, scanner.DEEP):
            out = os.path.join(scanner.SCAN_DIR, f"real_{kind}.xml")
            cmd = scanner.build_command(scanner.find_nmap(), "127.0.0.1", kind, out, admin=False)
            for option in ("-p", "--top-ports"):      # the app's own options, but only this one port
                if option in cmd:
                    i = cmd.index(option)
                    del cmd[i:i + 2]
            cmd[1:1] = ["-p", str(port)]
            scanner.run_nmap(cmd, 60)
            scan = parser.parse_xml(out)
            self.assertEqual((scan["status"], scan["ports"]), ("ok", []), kind)


if __name__ == "__main__":
    unittest.main()
