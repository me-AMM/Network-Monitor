"""ATT&CK techniques and CVE numbers shown with a finding.

Every entry was read at the official source on 2026-12-26: attack.mitre.org, and the CVE Program's own records
(cveawg.mitre.org/api/cve/...). Nothing here comes from memory. Do the same before you add one.
When no official page clearly fits, the rule has no reference. That is on purpose.

ATT&CK: the "attack" column of a rule holds technique IDs separated by ; . They say how attackers use such a service.
CVE:    shown only when nmap was certain about the product AND its version is in the affected range.
"""
import re

ATTACK = {
    "T1021": "Remote Services",
    "T1021.001": "Remote Services: Remote Desktop Protocol",
    "T1021.002": "Remote Services: SMB/Windows Admin Shares",
    "T1021.005": "Remote Services: VNC",
    "T1021.006": "Remote Services: Windows Remote Management",
    "T1040": "Network Sniffing",
    "T1213.006": "Data from Information Repositories: Databases",
    "T1219": "Remote Access Tools",
    "T1498.002": "Network Denial of Service: Reflection Amplification",
    "T1602.001": "Data from Configuration Repository: SNMP (MIB Dump)",
    "T1602.002": "Data from Configuration Repository: Network Device Configuration Dump",
    "T1609": "Container Administration Command",
    "T1610": "Deploy Container",
}

# (CVE, words in nmap's product text, first affected version, last or first repaired version, is that one affected?, text)
CVES = [
    ("CVE-2011-2523", "vsftpd", "2.3.4", "2.3.4", True,
     "copies of vsftpd 2.3.4 downloaded from 30 June to 3 July 2011 contain a backdoor"),
    ("CVE-2015-3306", "proftpd", "1.3.5", "1.3.5", True,
     "with the mod_copy module, anyone can read and write files"),
    ("CVE-2021-41773", "apache httpd", "2.4.49", "2.4.49", True,
     "files outside the website can be read, and with CGI switched on commands can be run"),
    ("CVE-2021-42013", "apache httpd", "2.4.49", "2.4.50", True,
     "files outside the website can be read, and with CGI switched on commands can be run"),
    ("CVE-2024-6387", "openssh", "8.5p1", "9.7p1", True,
     "a timing error in the login may be used by someone without a password"),
    ("CVE-2023-46604", "activemq openwire", "0", "5.15.16", False, "anyone who can reach it can run commands"),
    ("CVE-2023-46604", "activemq openwire", "5.16.0", "5.16.7", False, "anyone who can reach it can run commands"),
    ("CVE-2023-46604", "activemq openwire", "5.17.0", "5.17.6", False, "anyone who can reach it can run commands"),
    ("CVE-2023-46604", "activemq openwire", "5.18.0", "5.18.3", False, "anyone who can reach it can run commands"),
    ("CVE-2019-15107", "miniserv webmin", "0", "1.920", True, "the page for changing a password can be used to run commands"),
]
CAUTION = ("The version number fits, which is not proof: it may already be repaired, because some systems repair a program "
           "without changing its version.")


def version_number(text):
    """'2.4.49' -> (2, 4, 49), '8.9p1 Ubuntu' -> (8, 9, 1). None when it is not one exact version."""
    m = re.match(r"(\d+(?:\.\d+)*)(?:p(\d+))?(?:$|\s(?!or ))", text or "")
    return tuple(int(n) for n in m.group(1).split(".") + ([m.group(2)] if m.group(2) else [])) if m else None


def for_finding(port, rule, sure):
    """[{id, text, url}] for one open port. rule = the matching rule or None, sure = see matching.py."""
    out = [{"id": t, "text": f"MITRE ATT&CK {t}, {ATTACK.get(t, 'technique')}",
            "url": f"https://attack.mitre.org/techniques/{t.replace('.', '/')}/"}
           for t in (rule or {}).get("attack", "").upper().split(";") if t and sure != "Not confirmed"]
    version = version_number(port.get("version"))
    if sure == "Confirmed" and version:
        product = f"{port.get('product', '')} {port.get('extra', '')}".lower()
        for cve, words, first, last, last_too, text in CVES:
            low, high = version_number(first), version_number(last)
            if all(w in product for w in words.split()) and low <= version and (version < high or (last_too and version == high)):
                out.append({"id": cve, "text": f"Possible known weakness {cve}: {text}. {CAUTION}",
                            "url": f"https://www.cve.org/CVERecord?id={cve}"})
    return out
