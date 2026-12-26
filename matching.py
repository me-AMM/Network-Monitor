"""Decides which rule fits an open port: by the service that answered first, by the port number second.

How sure we are:
    Confirmed      nmap spoke with the service and recognised it (method="probed")
    Likely         nmap named the product, but was not certain. Its port table has no product names,
                   so a product name means that the service did answer
    Not confirmed  the port is open, but nothing proves which service it is. A name without a product is only
                   a guess from nmap's port table, and is never used

The "matches" column of a rule holds words separated by ; :
    telnet     nmap's name for the service. It proves this rule, on any port
    http?      fits this rule on its own port, but proves nothing (many admin pages are just "http")
    ~webmin    a word in the product text of a web page. It proves this rule, on any port
    *          the port number itself is the warning, whatever answers
A rule without words is one of your own rules and counts for its port, like *.
"""
import re

ORDER = {"High": 0, "Medium": 1, "Unverified": 2, "Low": 3}
SAYS_NOTHING = ("", "unknown", "ssl", "tcpwrapped")       # names nmap uses when it did not learn what runs there
WEB = ("http", "https", "http-proxy")


def confidence(port):
    """'Confirmed' or 'Likely' when nmap recognised the service, otherwise 'Not confirmed'."""
    if (port.get("service") or "").lower() not in SAYS_NOTHING:
        if port.get("method") == "probed":
            return "Confirmed"
        if port.get("product"):
            return "Likely"
    return "Not confirmed"


def names(port):
    """The service name to look for. Inside TLS, 'imap' is first tried as 'imaps'."""
    name = (port.get("service") or "").lower()
    return [name + "s", name] if port.get("tunnel") == "ssl" else [name]


def _words(rule):
    return [w.strip().lower() for w in (rule.get("matches") or "").split(";") if w.strip()]


def port_is_the_warning(rule):
    return not _words(rule) or "*" in _words(rule)


def _protocol_fits(rule, port):
    return (port.get("protocol") or "tcp") in (rule.get("protocol") or "tcp").split("+")


def _product_fits(rule, port):
    text = f"{port.get('product') or ''} {port.get('extra') or ''}".lower()
    return names(port)[-1] in WEB and any(re.search(r"\b" + re.escape(w[1:]), text) for w in _words(rule) if w[0] == "~")


def find_rule(port, table):
    """Returns (rule or None, how sure). table = {port number: rule}."""
    here = table.get(port["port"])
    if here and not _protocol_fits(here, port):
        here = None
    sure = confidence(port)
    if sure == "Not confirmed":
        return here, sure

    rules = [r for _, r in sorted(table.items()) if _protocol_fits(r, port)]
    if here:
        rules.insert(0, here)                                  # the rule of this port goes first
    by_product = next((r for r in rules if _product_fits(r, port)), None)
    by_name = next((r for n in names(port) for r in rules if n in _words(r)), None)
    found = by_product or by_name
    if here and found is not here:
        if port_is_the_warning(here):                          # keep the higher risk of the two
            if not found or ORDER[here["risk"]] < ORDER[found["risk"]]:
                return here, "Not confirmed"
        elif not by_product and any(n + "?" in _words(here) for n in names(port)):
            return here, "Not confirmed"
    return found, sure
