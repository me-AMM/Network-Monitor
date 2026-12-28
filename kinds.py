"""What sort of device is it: a camera, a computer, a printer ...? The map on the web page puts the devices in groups by this.

The scans give a guess (explain.device_type). An admin can choose another kind, and that choice always wins. Only the choices are
saved, in the document "device_kinds":   {"cam 1": "camera", ...}

A choice belongs to the name of the device. It stays when the address changes, and also when the device is removed: putting back a
saved list then brings the kinds back too.
"""
import store

KINDS = ("camera", "network", "phone", "computer", "server", "printer", "other")
# the first line that fits decides, so "network storage" is a server and not a network device
WORDS = (("camera", ("camera",)), ("printer", ("printer",)), ("server", ("storage", "server", "virtual machine")),
         ("network", ("router", "network device", "access point", "firewall")), ("phone", ("phone", "android", "media device")),
         ("computer", ("windows computer", "raspberry pi")))


def guess(entry):
    """The kind for the scans of one device ({"Quick": result or None, "Deep": ...}). "other" when nobody can tell.
    A Deep scan sees more than a Quick one, so its answer comes first."""
    for kind in ("Deep", "Quick"):
        result = (entry or {}).get(kind)
        if not result:
            continue
        if "windows server" in (result["scan"].get("os_guess") or "").lower():
            return "server"
        found = of_type(result.get("device_type"))
        if found != "other":
            return found
    return "other"


def of_type(device_type):
    """'Likely IP camera' -> 'camera'"""
    text = (device_type or "").lower()
    return next((kind for kind, words in WORDS if any(w in text for w in words)), "other")


def chosen():
    """{device name: kind} for the devices where an admin made a choice."""
    return store.db.get("device_kinds", {})


def choose(name, kind, old_name=""):
    """kind = one of KINDS, or "" to go back to the guess. old_name = the device had this name until now."""
    if kind and kind not in KINDS:
        raise ValueError(kind)
    before = chosen()
    after = {n: k for n, k in before.items() if n not in (name, old_name)}
    if kind:
        after[name] = kind
    if after != before:
        store.db.put("device_kinds", after)
