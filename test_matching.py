"""python test_matching.py  - a rule follows the service that answered, not only the port number (Phase 2, step 3).
The port entries look like what nmap really wrote for test servers on 127.0.0.1 (nmap 7.993)."""
import testenv                                                      # first: keeps the tests away from real data
import csv, os, re, socket, threading, unittest

import explain, matching, monitor, parser, rules, scan_incidents, scanflow, scanner, shared

testenv.use_temp_files()
NMAP = scanner.find_nmap()


def port(number, service="", product="", method="table", version="", tunnel="", protocol="tcp"):
    return {"port": number, "protocol": protocol, "service": service, "product": product, "version": version,
            "method": method, "tunnel": tunnel}


def judge(*ports):
    return rules.evaluate({"status": "ok", "ports": list(ports)})[0]


def scan(*ports, kind="Quick", when=None):
    s = parser.empty_scan("192.168.1.30")
    s.update(scan_type=kind, scanned_ports="1-65535", ports=list(ports))
    s["scanned_at"] = when or s["scanned_at"]
    return s


class Matching(unittest.TestCase):
    def test_telnet_on_an_unusual_port_is_flagged(self):
        f = judge(port(8023, "telnet", "Linux telnetd", "probed"))
        self.assertEqual((f["risk"], f["opens_incident"], f["confidence"]), ("High", True, "Confirmed"))
        self.assertIn("Telnet", f["title"])

    def test_a_web_page_on_23_is_not_telnet(self):
        f = judge(port(23, "http", "nginx", "probed"))
        self.assertNotIn("Telnet", f["title"])
        self.assertEqual((f["risk"], f["opens_incident"]), ("Low", False))

    def test_a_guess_from_the_port_table_is_not_trusted(self):
        f = judge(port(8023, "telnet"))                              # the name only comes from a table
        self.assertEqual((f["risk"], f["opens_incident"]), ("Unverified", False))

    def test_an_open_risky_port_that_says_nothing_still_opens_an_incident(self):
        f = judge(port(23, "telnet"))
        self.assertEqual((f["risk"], f["opens_incident"], f["confidence"]), ("High", True, "Not confirmed"))
        self.assertIn("not confirmed", f["title"])

    def test_a_product_name_without_probed_is_likely(self):
        """nmap 7.993 does this for a Telnet server that shows a login prompt."""
        f = judge(port(8023, "telnet", "Linux telnetd", "table"))
        self.assertEqual((f["risk"], f["opens_incident"], f["confidence"]), ("High", True, "Likely"))

    def test_a_different_service_on_a_rule_port_is_named(self):
        f = judge(port(6379, "gopher", "some gopher", "probed"))
        self.assertEqual((f["risk"], f["known"]), ("Unverified", False))
        self.assertIn("gopher", f["title"])

    def test_a_web_page_only_fits_an_admin_page_rule(self):
        self.assertEqual(judge(port(9200, "http", "nginx", "probed"))["confidence"], "Not confirmed")
        f = judge(port(9200, "http", "Elasticsearch REST API", "probed"))
        self.assertEqual((f["title"], f["confidence"]), ("Elasticsearch database", "Confirmed"))

    def test_a_product_is_recognised_on_any_port(self):
        f = judge(port(8080, "http", "Elasticsearch REST API", "probed"))
        self.assertEqual((f["risk"], f["title"]), ("High", "Elasticsearch database on port 8080"))

    def test_encrypted_services(self):
        self.assertIn("(encrypted)", judge(port(8444, "http", "nginx", "probed", tunnel="ssl"))["title"])
        self.assertIn("IMAPS", judge(port(993, "imap", "Dovecot imapd", "probed", tunnel="ssl"))["title"])
        self.assertEqual(judge(port(3307, "mysql", "MySQL", "probed", tunnel="ssl"))["risk"], "High")

    def test_ports_that_are_a_warning_by_themselves(self):
        self.assertEqual(judge(port(4444, "http", "nginx", "probed"))["risk"], "High")
        self.assertEqual(judge(port(31337, "bindshell", "Metasploitable root shell", "probed"))["risk"], "High")

    def test_your_own_rule_counts_for_the_port(self):
        path = os.path.join(testenv.TMP, "mine.csv")
        with open(path, "w", encoding="utf-8") as f:
            f.write("port,service,title,meaning,risk,opens_incident,action\n7788,X,Our secret tool,Text.,High,yes,Stop it.\n")
        self.addCleanup(rules.forget)
        self.addCleanup(testenv.clean)
        self.assertTrue(rules.merge_file(path)["ok"])
        self.assertEqual(judge(port(7788, "http", "nginx", "probed"))["title"], "Our secret tool")

    def test_every_finding_answers_the_four_questions(self):
        for p in (port(8023, "telnet", "Linux telnetd", "probed"), port(23), port(12345, "x"), port(80, "http", "nginx", "probed"),
                  port(6379, "gopher", "g", "probed"), port(4444)):
            f = judge(p)
            for key in ("title", "meaning", "action", "sure"):
                self.assertTrue(f[key].strip(), (p, key))
            self.assertIn(f["confidence"], ("Confirmed", "Likely", "Not confirmed"))

    def test_the_incident_text_has_them_too(self):
        testenv.clean()
        scanflow.build_result("dev", "192.168.1.30", scan(port(8023, "telnet", "Linux telnetd", "probed")))
        text = monitor.open_incidents("dev")[0]["details"]
        for part in ("Telnet", "without protection", "How to fix it: Turn Telnet off", "How sure: Confirmed"):
            self.assertIn(part, text)

    def test_old_scan_results_have_no_method(self):
        self.assertEqual(judge({"port": 23, "protocol": "tcp", "service": "telnet", "product": "", "version": ""})["risk"], "High")

    @unittest.skipUnless(NMAP, "nmap is not installed")
    def test_every_service_name_in_the_rules_exists_in_nmap(self):
        with open(os.path.join(os.path.dirname(NMAP), "nmap-service-probes"), encoding="latin-1") as f:
            text = f.read()
        names = {n.lower() for n in re.findall(r"^(?:soft)?match (?:ssl/)?(\S+)", text, re.M)}
        unknown = []
        for number, r in rules.load_rules().items():
            for word in r["matches"].split(";"):
                if word.startswith("~"):
                    if word[1:] not in text.lower():
                        unknown.append((number, word))
                elif word != "*" and not word.endswith("?") and word not in names and word.removesuffix("s") not in names:
                    unknown.append((number, word))
        self.assertEqual(unknown, [])


class BrokerText(unittest.TestCase):
    """nmap's script mqtt-subscribe replaces the service name with the text the broker sends about itself. Found in the
    lab: the Deep scan then missed MQTT and closed the correct incident of the Quick scan."""
    def setUp(self):
        testenv.clean()
        shared.STATE["scans"].clear()

    def scan(self, kind, name):
        path = os.path.join(testenv.TMP, "mqtt.xml")
        with open(path, "w", encoding="utf-8") as f:
            f.write(f'''<nmaprun args="nmap 192.168.1.30"><scaninfo type="syn" protocol="tcp" services="1883"/>
<host><status state="up"/><address addr="192.168.1.30" addrtype="ipv4"/><ports><port protocol="tcp" portid="1883">
<state state="open"/><service name="{name}" method="probed" conf="10"/></port></ports></host>
<runstats><finished exit="success"/><hosts up="1" down="0" total="1"/></runstats></nmaprun>''')
        return dict(parser.parse_xml(path), scan_type=kind)

    def test_the_text_of_the_broker_is_the_product_not_the_service(self):
        for text in ("mosquitto version 2.1.4", "2.1.4", "HiveMQ 4.9"):
            port = self.scan("Deep", text)["ports"][0]
            self.assertEqual((port["service"], port["product"]), ("mqtt", text))
            rule, sure = matching.find_rule(port, rules.load_rules())
            self.assertEqual((rule and rule["service"], sure), ("MQTT", "Confirmed"), text)

    def test_ordinary_names_stay_as_they_are(self):
        for name in ("mqtt", "http", "iso-tsap", "3com-tsmux", "EtherNet-IP-2"):
            port = self.scan("Deep", name)["ports"][0]
            self.assertEqual((port["service"], port["product"]), (name, ""))

    def test_a_deep_scan_keeps_the_incident_of_the_quick_scan(self):
        for kind, name in (("Quick", "mqtt"), ("Deep", "mosquitto version 2.1.4"), ("Quick", "mqtt")):
            s = self.scan(kind, name)
            scan_incidents.process_scan("iot", s, rules.evaluate(s))
            self.assertEqual([r["incident_type"] for r in monitor.open_incidents("iot")], ["Risky service open (port 1883)"], kind)
        self.assertEqual(len(monitor.get_incident_reports()), 1)


class Remembering(unittest.TestCase):
    """nmap does not recognise the same service in every scan. An incident must not open and close each time."""
    def setUp(self):
        testenv.clean()
        shared.STATE["scans"].clear()

    def result(self, s):
        r = scanflow.build_result("dev", "192.168.1.30", s)
        scanflow.remember(r)
        return r

    def test_a_service_recognised_earlier_today_is_remembered(self):
        self.result(scan(port(23, "http", "nginx", "probed"), when="2026-01-01 10:00:00"))
        r = self.result(scan(port(23, "telnet"), when="2026-01-01 10:30:00"))
        self.assertEqual(monitor.open_incidents("dev"), [])
        self.assertIn("2026-01-01 10:00:00", r["findings"][0]["sure"])

    def test_not_for_longer_than_a_day(self):
        self.result(scan(port(23, "http", "nginx", "probed"), when="2026-01-01 10:00:00"))
        self.result(scan(port(23, "telnet"), when="2026-01-01 22:00:00"))
        self.result(scan(port(23, "telnet"), when="2026-01-02 10:30:00"))
        self.assertEqual(len(monitor.open_incidents("dev")), 1)

    def test_a_port_that_was_closed_in_between_is_not_remembered(self):
        self.result(scan(port(23, "http", "nginx", "probed"), when="2026-01-01 10:00:00"))
        self.result(scan(when="2026-01-01 10:30:00"))
        self.result(scan(port(23, "telnet"), when="2026-01-01 11:00:00"))
        self.assertEqual(len(monitor.open_incidents("dev")), 1)


@unittest.skipUnless(NMAP, "nmap is not installed")
class RealNmap(unittest.TestCase):
    def test_telnet_and_a_web_page_on_unusual_ports(self):
        def serve(greeting, answer):
            s = socket.socket()
            s.bind(("127.0.0.1", 0))
            s.listen(20)
            self.addCleanup(s.close)

            def one(c):
                with c:
                    try:
                        c.settimeout(8)
                        c.sendall(greeting)
                        while c.recv(500):
                            if answer:
                                c.sendall(answer)
                                return
                    except OSError:
                        pass

            def run():
                while True:
                    try:
                        threading.Thread(target=one, args=(s.accept()[0],), daemon=True).start()
                    except OSError:
                        return
            threading.Thread(target=run, daemon=True).start()
            return s.getsockname()[1]
        telnet = serve(b"\xff\xfd\x18\xff\xfd\x20\xff\xfd\x23\xff\xfd\x27\r\nlogin: ", b"")
        web = serve(b"", b"HTTP/1.0 200 OK\r\nServer: nginx/1.18.0\r\nContent-Type: text/html\r\n\r\n<html>x</html>")
        out = os.path.join(testenv.TMP, "real.xml")
        scanner.run_nmap([NMAP] + scanner.QUICK_ARGS + ["-p", f"{telnet},{web}", "-oX", out, "127.0.0.1"], 60)
        found = {f["port"]: f for f in rules.evaluate(parser.parse_xml(out))}
        self.assertIn("Telnet", found[telnet]["title"])
        self.assertTrue(found[telnet]["opens_incident"])
        self.assertIn("Web page", found[web]["title"])


if __name__ == "__main__":
    unittest.main()
