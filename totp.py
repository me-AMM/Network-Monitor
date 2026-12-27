"""The 6-digit codes of an authenticator app (TOTP, RFC 6238), and the recovery codes for when the phone is lost.

The phone and this PC share one secret key. Both calculate a code from the key and the current time, so nothing is sent, and a code
is only good for about 30 seconds. We also accept the code just before and just after, because clocks are never exactly the same."""
import base64, hashlib, hmac, secrets, struct, time

STEP = 30                       # seconds that one code lasts
RECOVERY_CODES = 10
LETTERS = "abcdefghjkmnpqrstuvwxyz23456789"          # without i, l, o, 0 and 1, which look alike


def new_key():
    return base64.b32encode(secrets.token_bytes(20)).decode()          # 160 bits, as RFC 4226 recommends


def code(key, counter, digits=6):
    """RFC 4226: HMAC-SHA1 of the counter, then 31 bits from a place that the last byte points to."""
    digest = hmac.new(base64.b32decode(key), struct.pack(">Q", counter), hashlib.sha1).digest()
    at = digest[-1] & 15
    number = struct.unpack(">I", digest[at:at + 4])[0] & 0x7FFFFFFF
    return str(number % 10 ** digits).zfill(digits)


def find(key, typed, used=0, now=None):
    """The counter this code belongs to, or None when it is wrong or too old. Counters up to `used` do not work any more."""
    current, found = int((time.time() if now is None else now) // STEP), None
    for counter in (current - 1, current, current + 1):
        if hmac.compare_digest(code(key, counter).encode(), clean(typed).encode()) and counter > used:
            found = counter
    return found


def clean(typed):
    return "".join(c for c in str(typed)[:40].lower() if c not in " -\t")


def new_recovery_codes():
    return ["-".join("".join(secrets.choice(LETTERS) for _ in range(5)) for _ in range(2)) for _ in range(RECOVERY_CODES)]


def digest(recovery_code):
    """Recovery codes are random (about 50 bits), so a plain hash is enough; they are never stored themselves."""
    return hashlib.sha256(clean(recovery_code).encode()).hexdigest()
