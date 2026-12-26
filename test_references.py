"""python test_references.py  - ATT&CK and CVE references are shown only where they apply (Phase 2, step 6)."""
import testenv                                                      # first: keeps the tests away from real data
import re, unittest

import explain, references, rules

testenv.use_temp_files()


def judge(number, service, product="", version="", method="probed", extra=""):
    return rules.evaluate({"ports": [{"port": number, "protocol": "tcp", "service": service, "product": product,
                                      "version": version, "method": method, "tunnel": "", "extra": extra}]})[0]


def cves(*args, **kw):
    return [r["id"] for r in judge(*args, **kw)["references"] if r["id"].startswith("CVE")]


class Attack(unittest.TestCase):
    def test_every_id_in_the_rules_was_checked(self):
        for number, r in rules.load_rules().items():
            for tid in filter(None, r["attack"].upper().split(";")):
                self.assertIn(tid, references.ATTACK, number)

    def test_it_is_shown_with_its_name_and_official_page(self):
        r = judge(3389, "ms-wbt-server")["references"][0]
        self.assertEqual((r["id"], r["url"]), ("T1021.001", "https://attack.mitre.org/techniques/T1021/001/"))
        self.assertIn("Remote Desktop", r["text"])

    def test_no_reference_is_better_than_a_wrong_one(self):
        self.assertEqual(judge(4899, "radmin")["references"], [])
        self.assertEqual(judge(12345, "")["references"], [])

    def test_an_unconfirmed_service_gets_none(self):
        self.assertEqual(judge(23, "telnet", method="table")["references"], [])

    def test_a_web_page_on_23_gets_no_telnet_reference(self):
        self.assertEqual(judge(23, "http", "nginx")["references"], [])


class Cve(unittest.TestCase):
    def test_product_and_version_must_match(self):
        self.assertEqual(cves(21, "ftp", "vsftpd", "2.3.4"), ["CVE-2011-2523"])
        self.assertEqual(cves(80, "http", "Apache httpd", "2.4.49"), ["CVE-2021-41773", "CVE-2021-42013"])
        self.assertEqual(cves(80, "http", "Apache httpd", "2.4.50"), ["CVE-2021-42013"])
        self.assertEqual(cves(2222, "ssh", "OpenSSH", "8.9p1 Ubuntu 3ubuntu0.1"), ["CVE-2024-6387"])
        self.assertEqual(cves(61616, "apachemq", "ActiveMQ OpenWire transport", "5.17.5"), ["CVE-2023-46604"])
        self.assertEqual(cves(10000, "http", "MiniServ", "1.890", extra="Webmin httpd"), ["CVE-2019-15107"])

    def test_other_versions_and_products_do_not(self):
        for args in ((21, "ftp", "vsftpd", "3.0.5"), (21, "ftp", "vsftpd", "2.3.40"), (21, "ftp", "vsftpd", ""),
                     (21, "ftp", "ProFTPD", "1.3.5a"), (80, "http", "Apache httpd", "2.4.51"), (80, "http", "nginx", "2.4.49"),
                     (22, "ssh", "OpenSSH", "9.8p1"), (22, "ssh", "OpenSSH", "8.4p1"), (22, "ssh", "OpenSSH", "for_Windows_8.6"),
                     (61616, "apachemq", "ActiveMQ OpenWire transport", "5.17.6"),
                     (61616, "apachemq", "ActiveMQ OpenWire transport", "5.16.4 or later"),
                     (10000, "http", "MiniServ", "1.930")):
            self.assertEqual(cves(*args), [], args)

    def test_only_when_nmap_was_certain(self):
        self.assertEqual(cves(21, "ftp", "vsftpd", "2.3.4", method="table"), [])

    def test_the_text_does_not_claim_more_than_a_version_can_show(self):
        text = judge(22, "ssh", "OpenSSH", "8.9p1")["references"][0]["text"]
        self.assertIn("may already be repaired", text)

    def test_the_summary_mentions_it_even_when_the_risk_is_low(self):
        f = judge(80, "http", "Apache httpd", "2.4.49")
        text = explain.summary({"status": "ok", "ports": []}, [f])
        self.assertIn("1 service has a version with a possible known weakness", text)
        self.assertNotIn("No risky services", text)

    def test_every_entry_is_complete(self):
        for c in references.CVES:
            self.assertRegex(c[0], r"^CVE-\d{4}-\d{4,}$")
            self.assertTrue(references.version_number(c[2]) and references.version_number(c[3]) and c[5])


class Webmin(unittest.TestCase):
    def test_webmin_is_recognised_by_nmaps_extra_text(self):
        f = judge(10001, "http", "MiniServ", "2.000", extra="Webmin httpd")
        self.assertEqual((f["title"], f["confidence"]), ("Webmin admin page on port 10001", "Confirmed"))


if __name__ == "__main__":
    unittest.main()
