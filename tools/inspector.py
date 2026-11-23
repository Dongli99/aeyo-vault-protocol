#!/usr/bin/env python3
"""The vault inspector: reads a HAR capture and checks what reached the vault service against SPEC.md.

    python3 tools/inspector.py capture.har [--origin HOST[:PORT]] [--strict] [--all]

It is step 5 of CHECK.md. It is written from SPEC.md (sections 3, 4.1, 4.4, 5, 6, 7 and 13) alone, never from the crate,
and uses nothing but the Python standard library (3.9 or later). It judges only the requests to the vault origin, and
lists each other host it skipped, with its count. It reads HTTP/1.1 and HTTP/2 or HTTP/3 captures: a request that lists no
host and no :authority (mitmproxy's HTTP/2 export) is judged by the host in its URL, and on HTTP/2 and HTTP/3 a
Content-Length is optional, and checked against the body where present.

WHAT IT CHECKS, each as `checked N, violations M, unchecked K`
  clear-fields    every request's path, query and body parse by SPEC.md 5, 6.2, 7 and 13.3 into exactly the fields
                  section 3 lists: no extra field, no byte left over, every field that must be zero is zero
  headers         exactly the headers 13.1 fixes, each with its fixed value, an empty Accept-Language, no cookie
  x25519-keys     every encapsulated key (a slot's, a pairing message's) and every HPKE key in an entry is a valid
                  X25519 public key (4.4): top bit 0, below p, not of low order
  randomness      each ciphertext's bytes are statistically indistinguishable from random (below)
  size-class      each envelope's length is a size class (5.4)
  by-value        ids against the log (a device id is derived from its P-256 key, a vault id from its code key and a
                  mailbox id from its HPKE key, SPEC 4.1, 6.2 and 7, so each is checked against the key the capture
                  holds), the envelope's author against the request's authoriser, numbers and counts against their
                  fields, the log's chain, generations and slot labels, and the heads and numbers the service answers,
                  against the log. What a request names is tied to what the capture shows (SPEC 13.3, "What a device
                  names in a read"): an author's batch numbers run from 1 without a gap, refused uploads and refused
                  entries included; a cursor is 0 or one a response gave; a lookup's n is at most the highest received;
                  a pairing message is exactly its entry's length plus 116

WHAT IT DOES NOT CHECK. A signature, a code proof, an `r`, a commitment and an encapsulated key's bytes are random
by construction: it checks their place and length only. It verifies no signature (the standard library has no
ECDSA). It reads a response for the log's entries, for a head, an index or a sequence, and for each envelope a batch
read returns, which must be the bytes accepted at its (d, n); it judges no other response byte.

WHAT IT CANNOT CHECK, IT SAYS SO. A check it could not run on an item counts as `unchecked`, with its reason, and
never as passed. A capture that starts after the log's first entry cannot check device ids against the log; a
ciphertext too short for a test is not tested by it; a mailbox id no entry in the capture derives, a cursor or a first
batch number from before the capture, an entry with no headers, and an entry whose URL does not parse, are each
counted. `--strict` makes any unchecked item a failure.

THE RANDOMNESS TEST. Each ciphertext is tested on its own, with n bytes: an envelope's, a pairing message's, and
each slot's, sealed previous secret's and sealed name's in a log entry.
  1. bit balance (n >= 32): the count of one-bits against a fair coin; its p-value is Hoeffding's bound,
     2 exp(-2 t^2 / N) for N = 8n bits and t the distance from N/2, which never understates a p-value;
  2. byte frequency (n >= 1280, so every byte value is expected 5 times or more): Pearson's chi-square on the 256
     byte counts, 255 degrees of freedom, two-sided (too uneven and too flat both fail);
  3. compression (n >= 32): zlib at level 9 may not save 8 bytes. Fewer than 2^-55 of all strings compress that
     far (counting argument), so this test adds no false alarm worth stating.
A ciphertext under 32 bytes is not tested, and counts as unchecked. A short ciphertext is tested with little power:
a 48-byte slot passes unless it is grossly structured (zeros, text), which is what a leaked plaintext would be.
THE FALSE-ALARM RATE is set per capture, not per ciphertext: with M p-value tests run, each uses the threshold
ALPHA / M (Bonferroni), so an honest capture of any size raises a false alarm with probability at most ALPHA, as
long as the p-values are valid. ALPHA defaults to 0.001 (--alpha): one honest capture in a thousand. At 1,000
envelopes M is 2,000 and each test fails below 5e-7. The chi-square p-value is the asymptotic one, so for it the
stated rate is a design target; CHECK.md gives the measured calibration.

EXIT STATUS  0 no violation; 1 a violation; 2 the check did not run (no request to the vault origin, none to an
authenticated vault endpoint, so only GET /v1/time and the mailbox, or an unreadable capture); 3 with --strict, no
violation but an unchecked item.
"""

import argparse
import base64
import collections
import hashlib
import json
import math
import re
import struct
import sys
import zlib
from urllib.parse import urlsplit

DEFAULT_ALPHA = 1e-3
MIN_BYTES = 32            # the shortest ciphertext the bit-balance and compression tests are run on
MIN_CHI_BYTES = 1280      # 256 byte values at 5 expected each

# ----------------------------------------------------------------------------------------------------------------------
# The standard's constants, written from the standards and the SPEC, never from the crate.

P25519 = 2 ** 255 - 19
# The two points of order 8 that libsodium's has_small_order lists (SPEC 4.4), as RFC 7748 `u` values.
X25519_ORDER8 = (
    325606250916557431795983626356110631294008115727848805560023387167927233504,
    39382357235489614581723060781553021112529911719440698176882885853963445705823,
)
P256_P = 2 ** 256 - 2 ** 224 + 2 ** 192 + 2 ** 96 - 1
P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B

ENVELOPE_HEADER = 78
TAG = 16
FORMAT_BLOCK = 4096                  # SPEC 5.4's F
ZERO16 = bytes(16)
ZERO32 = bytes(32)
ENTRY_KINDS = {1: "genesis", 2: "change", 3: "erase"}
MAX_MEMBERS = 15
WAIT_SECONDS = 30                    # SPEC 13.3: `wait` is 30 or absent
PAIRING_OVERHEAD = 116               # SPEC 7: 32 (encapsulated key) + 1 + 2 + 1 + 64 + 16 (tag) around the change entry
PAIRING_MAX = 4096

CHECKS = [
    "clear-fields", "headers", "x25519-keys", "randomness", "size-class",
    "by-value: vault id", "by-value: device id", "by-value: mailbox id", "by-value: envelope author",
    "by-value: numbers and counts", "by-value: log", "by-value: responses",
]


# ----------------------------------------------------------------------------------------------------------------------
# The report: one place that counts, so that nothing is ever silently zero.

class Report:
    def __init__(self):
        self.n = {c: [0, 0, 0] for c in CHECKS}                      # checked, violations, unchecked
        self.violations = collections.OrderedDict((c, []) for c in CHECKS)
        self.unchecked_why = collections.OrderedDict((c, collections.Counter()) for c in CHECKS)
        self.notes = []

    def ok(self, check, k=1):
        self.n[check][0] += k

    def bad(self, check, ref, message):
        self.n[check][1] += 1
        self.violations[check].append("%s: %s" % (ref, message))

    def skip(self, check, why, k=1):
        self.n[check][2] += k
        self.unchecked_why[check][why] += k

    def judge(self, check, ref, ok, message):
        if ok:
            self.ok(check)
        else:
            self.bad(check, ref, message)
        return ok

    def totals(self):
        return (sum(v[0] for v in self.n.values()), sum(v[1] for v in self.n.values()),
                sum(v[2] for v in self.n.values()))


# ----------------------------------------------------------------------------------------------------------------------
# base64url, strictly: SPEC 13.1 says unpadded, so a padded or non-canonical string is not the encoding.

B64URL = re.compile(r"^[A-Za-z0-9_-]*$")


def b64u_decode(s):
    """The bytes of an unpadded, canonical base64url string, or None."""
    if not B64URL.match(s) or len(s) % 4 == 1:
        return None
    try:
        b = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    except Exception:
        return None
    return b if b64u_encode(b) == s else None


def b64u_encode(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def sha256(b):
    return hashlib.sha256(b).digest()


# The three ids SPEC 4.1, 6.2 and 7 derive from a key: the first 16 bytes of H(label || key).
def device_id(p256):
    return sha256(b"aeyo-vault/1 device id" + p256)[:16]


def vault_id(r):
    return sha256(b"aeyo-vault/1 vault id" + r)[:16]


def mailbox_id(hpke):
    return sha256(b"aeyo-vault/1 mailbox" + hpke)[:16]


# ----------------------------------------------------------------------------------------------------------------------
# HAR 1.2 -> requests. A HAR is text, so a binary body arrives as one of three things, and the inspector accepts one
# only when it can show the bytes are exact: the body's recorded size must equal the byte count it recovers.

class Req:
    def __init__(self, idx):
        self.idx = idx
        self.method = ""
        self.url = ""
        self.headers = []          # [(name, value)], in the order sent
        self.body = b""            # bytes, or None when the HAR cannot give them exactly
        self.body_problem = ""
        self.status = 0
        self.resp_body = b""       # bytes, or None
        self.resp_problem = ""
        self.origin = ""
        self.target = ""           # path and query, as sent
        self.ep = None             # the endpoint, once matched
        self.no_headers = False    # the HAR lists no headers for this request
        self.url_problem = ""      # why the URL could not be read, or ""
        self.h2 = False            # HTTP/2 or HTTP/3: lower-case names, :authority, an optional Content-Length

    def ref(self):
        return "#%d %s %s" % (self.idx, self.method, self.target or self.url)


def _text_to_bytes(obj, size):
    """(bytes, "") or (None, why). `obj` is a HAR postData or content object; `size` the size the HAR records."""
    if not obj:
        return (b"", "") if size in (None, -1, 0) else (None, "the HAR holds no body, but records %s bytes" % size)
    text = obj.get("text")
    if not text:
        return (b"", "") if size in (None, -1, 0) else (None, "the HAR holds no body text, but records %s bytes" % size)
    if obj.get("encoding") == "base64":
        try:
            b = base64.b64decode(text, validate=True)
        except Exception:
            return None, "the body's base64 does not decode"
        if size not in (None, -1) and len(b) != size:
            return None, "the body decodes to %d bytes, but the HAR records %s" % (len(b), size)
        return b, ""
    if "�" in text:
        return None, "the body holds U+FFFD, so the exporter lost bytes"
    if size in (None, -1):
        return None, "the HAR gives no size to check the body's bytes against"
    # mitmproxy writes a binary body as latin-1 text, one character a byte; a browser writes it as UTF-8. Of the
    # two readings, the one whose length equals the recorded size is the bytes. When both fit, the text is ASCII.
    fits = []
    for enc in ("latin-1", "utf-8"):
        try:
            b = text.encode(enc)
        except UnicodeEncodeError:
            continue
        if len(b) == size:
            fits.append(b)
    if fits and all(f == fits[0] for f in fits):
        return fits[0], ""
    return None, "no reading of the body's text has the %d bytes the HAR records" % size


def load_har(path):
    with open(path, "rb") as f:
        return reqs_from_har(json.loads(f.read().decode("utf-8-sig")))


def _http_is_h2_or_h3(version):
    """Whether a HAR's httpVersion names HTTP/2 or HTTP/3 ("h2", "HTTP/2.0", "h3-29", "http/3"). An absent, empty or
    unknown version is not HTTP/1.x either, and a request of it may list its authority only in the URL."""
    v = (version or "").strip().lower()
    return not v.startswith("http/1") and not v.startswith("http/0")


def reqs_from_har(har):
    entries = har["log"]["entries"]
    reqs = []
    for i, e in enumerate(entries):
        r = Req(i)
        reqs.append(r)
        q = e.get("request") if isinstance(e, dict) else None
        if not isinstance(q, dict):
            r.url_problem = "the entry holds no request"
            continue
        p = e.get("response") or {}
        r.method = q.get("method", "") if isinstance(q.get("method", ""), str) else ""
        url = q.get("url", "")
        r.url = url if isinstance(url, str) else ""
        r.h2 = _http_is_h2_or_h3(q.get("httpVersion"))
        hs = q.get("headers")
        if not isinstance(hs, list):
            r.no_headers = True
            hs = []
        has_host = False
        authority = None
        for h in hs:
            if not isinstance(h, dict):
                continue
            name = h.get("name", "")
            if not isinstance(name, str):
                continue
            if name.startswith(":"):                    # HTTP/2 pseudo-headers
                if name == ":authority":
                    authority = h.get("value", "")
                continue
            if name.lower() == "host":
                has_host = True
            r.headers.append((name, h.get("value", "")))
        if authority is not None and not has_host:
            r.headers.append(("Host", authority))
        size = q.get("bodySize")
        if size in (None, -1):
            cl = [v for n, v in r.headers if n.lower() == "content-length"]
            size = int(cl[0]) if len(cl) == 1 and cl[0].isdigit() else (0 if not q.get("postData") else None)
        r.body, r.body_problem = _text_to_bytes(q.get("postData"), size)
        r.status = p.get("status", 0) or 0
        c = p.get("content") or {}
        r.resp_body, r.resp_problem = _text_to_bytes(c, c.get("size"))
        try:
            sp = urlsplit(r.url)
            if not r.url or not sp.scheme or not sp.netloc:
                raise ValueError("it has no scheme or no host")
            sp.port                                     # raises ValueError for a port that is not a number in range
            r.origin = sp.netloc.lower()
        except ValueError as ex:
            r.url_problem = "the URL %r does not parse: %s" % (r.url[:60], ex)
            r.origin = ""
            continue
        if sp.scheme == "http" and ":" not in r.origin:
            r.origin += ":80"
        if sp.scheme == "https" and ":" not in r.origin:
            r.origin += ":443"
        r.target = r.url[len(sp.scheme) + 3 + len(sp.netloc):]
        if not r.h2 or authority is not None or has_host:
            continue
        r.headers.append(("Host", sp.netloc))           # an HTTP/2 or HTTP/3 request that lists no authority: the URL's
    return reqs


def normalise_origin(s):
    s = s.strip().lower()
    if "://" in s:
        sp = urlsplit(s)
        host = sp.netloc
        if ":" not in host:
            host += ":443" if sp.scheme == "https" else ":80"
        return host
    return s if ":" in s else s + ":443"


# ----------------------------------------------------------------------------------------------------------------------
# The endpoints (SPEC 13.3), and what each request may carry.

SEG_V = r"([A-Za-z0-9_-]{22})"
ENDPOINTS = [
    # name, method, path regex, authorisers allowed (None: unauthenticated), body expected, query names (required, optional)
    ("create",       "POST", r"/v1/vaults",                              {2},    True,  ((), ())),
    ("log-read",     "GET",  r"/v1/vaults/%s/log" % SEG_V,               {1, 2}, False, (("from",), ())),
    ("log-write",    "POST", r"/v1/vaults/%s/log" % SEG_V,               {1, 2}, True,  ((), ())),
    ("batch-write",  "POST", r"/v1/vaults/%s/batches" % SEG_V,           {1},    True,  ((), ())),
    ("batch-read",   "GET",  r"/v1/vaults/%s/batches" % SEG_V,           {1, 2}, False, (("after",), ("wait",))),
    ("lookup",       "POST", r"/v1/vaults/%s/batches/lookup" % SEG_V,    {1, 2}, True,  ((), ())),
    ("recovery",     "GET",  r"/v1/recovery/([A-Za-z0-9_-]{43})",        {2},    False, ((), ())),
    ("mailbox-put",  "PUT",  r"/v1/mailbox/%s" % SEG_V,                  None,   True,  ((), ())),
    ("mailbox-get",  "GET",  r"/v1/mailbox/%s" % SEG_V,                  None,   False, ((), ())),
    ("time",         "GET",  r"/v1/time",                                None,   False, ((), ())),
]
ENDPOINTS = [(n, m, re.compile("^" + p + "$"), a, b, q) for (n, m, p, a, b, q) in ENDPOINTS]
ENDPOINT_TEXT = {
    "create": "POST /v1/vaults", "log-read": "GET /v1/vaults/{v}/log", "log-write": "POST /v1/vaults/{v}/log",
    "batch-write": "POST /v1/vaults/{v}/batches", "batch-read": "GET /v1/vaults/{v}/batches",
    "lookup": "POST /v1/vaults/{v}/batches/lookup", "recovery": "GET /v1/recovery/{R}",
    "mailbox-put": "PUT /v1/mailbox/{m}", "mailbox-get": "GET /v1/mailbox/{m}", "time": "GET /v1/time",
}


def parse_decimal(v):
    """A query parameter (SPEC 13.1): decimal ASCII digits, no sign, no leading zeros, below 2^64. -> int or None."""
    return int(v) if re.match(r"^(0|[1-9][0-9]*)$", v) and int(v) < 2 ** 64 else None


class Ep:
    def __init__(self, name, auth, has_body, ident):
        self.name, self.auth, self.has_body = name, auth, has_body
        self.ident = ident          # the path parameter's bytes (vault id, mailbox id, or R), or None
        self.query = {}             # name -> int


def match_endpoint(r, rep):
    """Match the request to an endpoint, or record why it is none. Parses path parameters and the query."""
    ref = r.ref()
    if "#" in r.target:
        rep.bad("clear-fields", ref, "a fragment in the request target")
        return None
    if "%" in r.target:
        rep.bad("clear-fields", ref, "a '%' in the request target: SPEC 13.1 sends every character as itself, and the "
                                     "service refuses a target with one")
        return None
    path, qmark, query = r.target.partition("?")
    hit = None
    methods = []
    for name, method, rx, auth, has_body, qnames in ENDPOINTS:
        m = rx.match(path)
        if m:
            methods.append(method)
            if method == r.method:
                hit = (name, method, m, auth, has_body, qnames)
    if hit is None:
        rep.bad("clear-fields", ref, "the path is no endpoint of SPEC 13.3" if not methods else
                "the method is %r, and SPEC 13.3 has %s for this path" % (r.method, " or ".join(methods)))
        return None
    name, method, m, auth, has_body, (required, optional) = hit
    ident = None
    if m.groups():
        ident = b64u_decode(m.group(1))
        want = 32 if name == "recovery" else 16
        if ident is None or len(ident) != want:
            rep.bad("clear-fields", ref, "the path parameter %r is not canonical unpadded base64url of %d bytes"
                    % (m.group(1), want))
            return None
    ep = Ep(name, auth, has_body, ident)
    # The query: decimal ASCII, no sign, no leading zeros, only the names this endpoint takes, each once.
    pairs = query.split("&") if qmark and query else []
    if qmark and not query:
        rep.bad("clear-fields", ref, "an empty query after '?'")
        return None
    seen = {}
    ok = True
    for p in pairs:
        k, eq, v = p.partition("=")
        if not eq or k not in required + optional:
            rep.bad("clear-fields", ref, "query parameter %r is not one SPEC 13.3 gives this endpoint" % p)
            ok = False
        elif k in seen:
            rep.bad("clear-fields", ref, "query parameter %r twice" % k)
            ok = False
        elif parse_decimal(v) is None:
            rep.bad("clear-fields", ref, "query parameter %s=%r is not a decimal integer without sign or leading zeros"
                    % (k, v))
            ok = False
        else:
            seen[k] = int(v)
    for k in required:
        if k not in seen and ok:
            rep.bad("clear-fields", ref, "the query lacks %r" % k)
            ok = False
    if not ok:
        return None
    ep.query = seen
    if "wait" in seen:
        rep.judge("by-value: numbers and counts", ref, seen["wait"] == WAIT_SECONDS,
                  "wait=%d: SPEC 13.3 takes wait=%d or no wait" % (seen["wait"], WAIT_SECONDS))
    return ep


# ----------------------------------------------------------------------------------------------------------------------
# Check 2: headers (SPEC 13.1).

FIXED = [("User-Agent", "aeyo-vault/1"), ("Accept", "*/*"), ("Accept-Language", ""), ("Accept-Encoding", "identity")]


def parse_auth(text):
    """Aeyo-Auth (SPEC 13.2): unpadded base64url of authoriser u8, device id 16, signature 64. -> (u8, id, sig) or None."""
    a = b64u_decode(text)
    if a is None or len(a) != 81 or a[0] not in (1, 2) or (a[0] == 2 and a[1:17] != ZERO16):
        return None
    return a[0], a[1:17], a[17:]


def check_headers(r, ep, rep, auth_out):
    ref = r.ref()
    if r.no_headers:
        rep.skip("headers", "the HAR lists no headers for this request, so none were judged")
        return {}
    names = [n.lower() for n, _ in r.headers]
    ok = True

    def bad(msg):
        nonlocal ok
        ok = False
        rep.bad("headers", ref, msg)

    for n in set(names):
        if names.count(n) > 1:
            bad("header %r twice" % n)
    h = {}
    for n, v in r.headers:
        h.setdefault(n.lower(), v)
    allowed = {"host", "user-agent", "accept", "accept-language", "accept-encoding", "connection"}
    if ep.auth:
        allowed.add("aeyo-auth")
    if ep.has_body:
        allowed |= {"content-type", "content-length"}
    for n in sorted(set(names)):
        if n == "cookie":
            bad("a cookie")
        elif n not in allowed:
            bad("a header SPEC 13.1 does not give this request: %r" % n)
    for n in ("host", "user-agent", "accept", "accept-language", "accept-encoding"):
        if n not in h:
            bad("the header %r is missing" % n)
    for n, v in FIXED:
        if n.lower() in h and h[n.lower()] != v:
            bad("%s is %r, SPEC 13.1 fixes %r" % (n, h[n.lower()], v))
    if "connection" in h and h["connection"].lower() not in ("keep-alive", "close"):
        bad("Connection is %r" % h["connection"])
    if ep.auth and "aeyo-auth" not in h:
        bad("an authenticated request lacks Aeyo-Auth")
    if ep.has_body:
        if h.get("content-type") != "application/octet-stream":
            bad("Content-Type is %r, SPEC 13.1 fixes application/octet-stream" % h.get("content-type"))
        if "content-length" not in h:
            if not r.h2:
                bad("a request with a body lacks Content-Length")
        elif r.body is not None and h["content-length"] != str(len(r.body)):
            bad("Content-Length %r, but the body is %d bytes" % (h["content-length"], len(r.body)))
    if "aeyo-auth" in h and ep.auth:
        a = parse_auth(h["aeyo-auth"])
        if a is None:
            bad("Aeyo-Auth is not unpadded base64url of an authoriser 1 or 2, a device id (zeros for the code) and a signature")
        else:
            who, dev = a[0], a[1]
            if who not in ep.auth:
                bad("authoriser %d, which SPEC 13.3 does not allow on this endpoint" % who)
            elif who == 2 and dev != ZERO16:
                bad("the code's device id is not 16 zero bytes")
            else:
                auth_out[r.idx] = (who, dev)
    if ok:
        rep.ok("headers")
    return h


# ----------------------------------------------------------------------------------------------------------------------
# Check 3: X25519 keys (SPEC 4.4).

def x25519_problem(k):
    if len(k) != 32:
        return "%d bytes, not 32" % len(k)
    if k[31] & 0x80:
        return "the top bit is set"
    u = int.from_bytes(k, "little")
    if u >= P25519:
        return "u is not below p"
    if u in (0, 1, P25519 - 1) or u in X25519_ORDER8:
        return "u is of low order"
    return None


def p256_problem(k):
    if len(k) != 65 or k[0] != 4:
        return "not SEC1 uncompressed (65 bytes, first 0x04)"
    x, y = int.from_bytes(k[1:33], "big"), int.from_bytes(k[33:], "big")
    if x >= P256_P or y >= P256_P:
        return "a coordinate is not below p"
    if (y * y - (x * x * x - 3 * x + P256_B)) % P256_P:
        return "the point is not on the curve"
    return None


def check_key(rep, ref, what, k):
    p = x25519_problem(k)
    rep.judge("x25519-keys", ref, p is None, "%s is not a valid X25519 key: %s" % (what, p))


# ----------------------------------------------------------------------------------------------------------------------
# Check 5: size classes (SPEC 5.4).

def padme(n):
    e = n.bit_length() - 1
    s = e.bit_length()           # floor(log2 e) + 1 for e >= 1
    z = e - s
    m = (1 << z) - 1
    return (n + m) & ~m


def size_class(n):
    return FORMAT_BLOCK if n <= FORMAT_BLOCK else padme(n)


def is_size_class(t):
    """An envelope length t is one when some unpadded length L (at least 196) has class(L) = t. Padme is idempotent, so
    that is exactly: t is 4096, or t is above 4096 and Padme(t) = t."""
    return t == FORMAT_BLOCK or (t > FORMAT_BLOCK and padme(t) == t)


# ----------------------------------------------------------------------------------------------------------------------
# The bodies: an envelope (5.1), an entry (6.2), a pairing message (7), a lookup (13.3), heads and lists.

class Cur:
    """A cursor over bytes that reports a shortfall instead of raising."""

    def __init__(self, b):
        self.b, self.o = b, 0

    def take(self, n):
        if self.o + n > len(self.b):
            raise EOFError
        v = self.b[self.o:self.o + n]
        self.o += n
        return v

    def u8(self):
        return self.take(1)[0]

    def u16(self):
        return struct.unpack(">H", self.take(2))[0]

    def u32(self):
        return struct.unpack(">I", self.take(4))[0]

    def u64(self):
        return struct.unpack(">Q", self.take(8))[0]

    def left(self):
        return len(self.b) - self.o


class Entry:
    pass


def parse_entry(b):
    """-> (Entry or None, [(check, message)]). The layout of SPEC 6.2, to the last byte."""
    errs = []
    e = Entry()
    e.raw = b
    c = Cur(b)
    try:
        e.version = c.u8()
        e.kind = c.u8()
        e.vault = c.take(16)
        e.index = c.u64()
        e.prev = c.take(32)
        e.gen = c.u32()
        e.actor_t = c.u8()
        e.actor_id = c.take(16)
        e.new_sign = c.take(32)
        e.new_hpke = c.take(32)
        e.commit = c.take(32)
        e.added_count = c.u8()
        e.added = None
        if e.added_count == 1:
            p256, hpke = c.take(65), c.take(32)
            e.added = (device_id(p256), p256, hpke)          # SPEC 4.1: the id is derived, and the entry does not carry it
        elif e.added_count != 0:
            errs.append(("clear-fields", "the added count is %d, not 0 or 1" % e.added_count))
            return None, errs
        e.removed_count = c.u8()
        e.removed = [c.take(16) for _ in range(e.removed_count)]
        e.slot_count = c.u8()
        e.slots = [(c.take(16), c.take(32), c.take(48)) for _ in range(e.slot_count)]
        e.prev_secret = c.take(48) if e.kind == 2 else None
        e.name = c.take(81) if e.added_count == 1 else None
        e.has_proof = e.kind == 2 and (e.new_sign != ZERO32 or e.new_hpke != ZERO32)
        e.proof = c.take(64) if e.has_proof else None
        e.sig = c.take(64)
    except EOFError:
        errs.append(("by-value: numbers and counts", "the entry's counts imply more bytes than its %d" % len(b)))
        return None, errs
    if c.left():
        errs.append(("clear-fields", "the entry's counts imply %d bytes, and %d more follow: a clear field SPEC 6.2 does not "
                                     "list" % (c.o, c.left())))
        return None, errs
    if e.version != 1:
        errs.append(("clear-fields", "format version %d, not 1" % e.version))
    if e.kind not in ENTRY_KINDS:
        errs.append(("clear-fields", "entry kind %d, not 1, 2 or 3" % e.kind))
        return None, errs
    if e.actor_t not in (1, 2):
        errs.append(("clear-fields", "actor type %d, not 1 or 2" % e.actor_t))
    elif e.actor_t == 2 and e.actor_id != ZERO16:
        errs.append(("clear-fields", "the code's actor id is not 16 zero bytes"))
    kind = ENTRY_KINDS[e.kind]
    if kind == "genesis":
        for ok, msg in (
            (e.index == 0, "genesis index is not 0"), (e.prev == ZERO32, "genesis prev is not zeros"),
            (e.gen == 1, "genesis generation is not 1"), (e.actor_t == 2, "genesis is not by the code"),
            (e.new_sign != ZERO32 and e.new_hpke != ZERO32, "genesis sets no code keys"),
            (e.added_count == 1, "genesis does not add the first device"), (e.removed_count == 0, "genesis removes devices"),
            (e.slot_count == 2, "genesis has %d slots, not 2" % e.slot_count),
        ):
            if not ok:
                errs.append(("clear-fields", msg))
    elif kind == "change":
        if e.index == 0:
            errs.append(("clear-fields", "a change at index 0"))
        if (e.new_sign == ZERO32) != (e.new_hpke == ZERO32):
            errs.append(("clear-fields", "a change sets one code key and not the other"))
        if e.has_proof and e.actor_t != 2:
            errs.append(("clear-fields", "a device's entry sets new code keys"))
        if e.slot_count < 1:
            errs.append(("clear-fields", "a change has no slot for the code"))
    else:
        for ok, msg in (
            (e.index > 0, "an erase at index 0"), (e.added_count == 0, "an erase adds a device"),
            (e.removed_count == 0, "an erase removes devices"), (e.slot_count == 0, "an erase has slots"),
            (e.commit == ZERO32, "an erase's commitment is not zeros"),
            (e.new_sign == ZERO32 and e.new_hpke == ZERO32, "an erase sets code keys"),
        ):
            if not ok:
                errs.append(("clear-fields", msg))
    if kind != "erase" and e.commit == ZERO32:
        errs.append(("clear-fields", "the commitment is zeros"))
    if e.removed != sorted(set(e.removed)):
        errs.append(("clear-fields", "removed devices are not in strictly ascending order"))
    labels = [s[0] for s in e.slots]
    if labels != sorted(set(labels)):
        errs.append(("clear-fields", "slot labels are not in strictly ascending order"))
    if kind == "genesis" and e.new_sign != ZERO32 and e.vault != vault_id(e.new_sign):
        errs.append(("by-value: vault id", "the genesis's vault id is not the first 16 bytes of H(\"aeyo-vault/1 vault id\" || R) "
                                           "for the code key R it sets (SPEC 6.2)"))
    if e.added is not None:
        p = p256_problem(e.added[1])
        if p:
            errs.append(("clear-fields", "the added device's P-256 key: %s" % p))
    return e, errs


def parse_envelope(b):
    """-> (dict or None, [(check, message)]). SPEC 5.1's clear header, and the ciphertext after it."""
    errs = []
    if len(b) < ENVELOPE_HEADER + TAG:
        return None, [("clear-fields", "%d bytes: shorter than a header and a tag" % len(b))]
    c = Cur(b)
    d = {"version": c.u8(), "kind": c.u8(), "vault": c.take(16), "gen": c.u32(), "d": c.take(16), "n": c.u64(),
         "r": c.take(32)}
    d["ct"] = b[ENVELOPE_HEADER:]
    if d["version"] != 1:
        errs.append(("clear-fields", "format version %d, not 1" % d["version"]))
    if d["kind"] != 1:
        errs.append(("clear-fields", "object kind %d, not 1" % d["kind"]))
    if d["gen"] == 0:
        errs.append(("clear-fields", "generation 0"))
    if d["n"] == 0:
        errs.append(("clear-fields", "batch number 0"))
    return d, errs


def parse_entries(b):
    """The body of a log read: u32 count, then each as u32 length and the entry. -> ([bytes], problem or '')."""
    c = Cur(b)
    try:
        count = c.u32()
        out = []
        for _ in range(count):
            out.append(c.take(c.u32()))
    except EOFError:
        return None, "the count and lengths of the entries overrun the body"
    if c.left():
        return None, "%d bytes after the last entry" % c.left()
    return out, ""


def parse_lookup(b):
    """A batch lookup (SPEC 13.3): u8 count, 1 to 64, then that many of d 16 and u64 n. -> ([(d, n)], problem)."""
    if not b:
        return None, "an empty body"
    count = b[0]
    if not 1 <= count <= 64:
        return None, "a count of %d, SPEC 13.3 allows 1 to 64" % count
    if len(b) != 1 + 24 * count:
        return None, "the count %d implies %d bytes, and the body has %d" % (count, 1 + 24 * count, len(b))
    pairs = [(b[1 + 24 * i:17 + 24 * i], struct.unpack(">Q", b[17 + 24 * i:25 + 24 * i])[0]) for i in range(count)]
    if any(pairs[i] >= pairs[i + 1] for i in range(count - 1)):
        return None, "the items are not strictly ascending by d, then n (SPEC 13.3)"
    return pairs, ""


def parse_head(b):
    """SPEC 13.3's head: u64 index, then the 32-byte hash of that entry. -> ((index, hash), problem)."""
    if len(b) != 40:
        return None, "a head is 40 bytes, this is %d" % len(b)
    return (struct.unpack(">Q", b[:8])[0], b[8:]), ""


def parse_number(b):
    """A 201's u64: an index or an arrival sequence. -> (int, problem)."""
    if len(b) != 8:
        return None, "a number is 8 bytes, this is %d" % len(b)
    return struct.unpack(">Q", b)[0], ""


def parse_page(b):
    """SPEC 13.3's page: head, u16 count, then each u64 sequence, u32 length, envelope; sequences ascend.
    -> ((head, [(seq, envelope)]), problem)."""
    c = Cur(b)
    try:
        head, why = parse_head(c.take(40))
        count = c.u16()
        out = []
        for _ in range(count):
            seq = c.u64()
            out.append((seq, c.take(c.u32())))
    except EOFError:
        return None, "the head, count and lengths overrun the body"
    if c.left():
        return None, "%d bytes after the last batch" % c.left()
    if [s for s, _ in out] != sorted(set(s for s, _ in out)):
        return None, "arrival sequences do not strictly ascend"
    return (head, out), ""


def parse_conflict(b):
    """A batch's 409: u8 reason, then, for reason 1, the head. -> ((reason, head or None), problem)."""
    if not b:
        return None, "an empty 409 body"
    if b[0] == 1:
        head, why = parse_head(b[1:])
        return ((1, head), "") if head else (None, "reason 1 then " + why)
    if b[0] == 2:
        return ((2, None), "") if len(b) == 1 else (None, "reason 2 has %d bytes after it" % (len(b) - 1))
    return None, "reason %d, which SPEC 13.3 does not give" % b[0]


# ----------------------------------------------------------------------------------------------------------------------
# Check 4: randomness. Written for the SPEC, with every p-value computed here from the standard library.

def _gamma_p_series(a, x):
    ap, s = a, 1.0 / a
    d = s
    for _ in range(100000):
        ap += 1
        d *= x / ap
        s += d
        if abs(d) < abs(s) * 1e-16:
            break
    return s * math.exp(-x + a * math.log(x) - math.lgamma(a))


def _gamma_q_cf(a, x):
    tiny = 1e-300
    b = x + 1.0 - a
    c = 1.0 / tiny
    d = 1.0 / b
    h = d
    for i in range(1, 100000):
        an = -i * (i - a)
        b += 2.0
        d = an * d + b
        if abs(d) < tiny:
            d = tiny
        c = b + an / c
        if abs(c) < tiny:
            c = tiny
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < 1e-16:
            break
    return math.exp(-x + a * math.log(x) - math.lgamma(a)) * h


def gamma_pq(a, x):
    """The regularised incomplete gamma function: (P(a, x), Q(a, x))."""
    if x <= 0:
        return 0.0, 1.0
    if x < a + 1:
        p = min(1.0, _gamma_p_series(a, x))
        return p, 1.0 - p
    q = min(1.0, _gamma_q_cf(a, x))
    return 1.0 - q, q


def chi_square_p(counts, n):
    """Two-sided p-value of Pearson's chi-square on 256 byte counts."""
    e = n / 256.0
    x = sum((counts.get(v, 0) - e) ** 2 for v in range(256)) / e
    p, q = gamma_pq(127.5, x / 2.0)
    return min(1.0, 2.0 * min(p, q)), x


POP = [bin(v).count("1") for v in range(256)]


def bit_balance_p(counts, n):
    """Hoeffding's bound on the probability of a deviation this large in the count of one-bits of n random bytes."""
    ones = sum(POP[v] * c for v, c in counts.items())
    nbits = 8 * n
    t = abs(ones - nbits / 2.0)
    return min(1.0, 2.0 * math.exp(-2.0 * t * t / nbits)), ones


def randomness_tests(x):
    """-> a dict of what was measured; p-values, and the compression saving. `x` has at least MIN_BYTES bytes."""
    n = len(x)
    counts = collections.Counter(x)
    out = {"n": n}
    out["p_bits"], out["ones"] = bit_balance_p(counts, n)
    if n >= MIN_CHI_BYTES:
        out["p_chi"], out["chi"] = chi_square_p(counts, n)
    out["saved"] = n - len(zlib.compress(x, 9))
    return out


# ----------------------------------------------------------------------------------------------------------------------
# The log, as the capture shows it: entries from POST bodies that landed (201) and from log reads (200).

class VaultLog:
    def __init__(self, vault):
        self.vault = vault
        self.entries = {}            # index -> Entry
        self.where = {}              # index -> a reference to where it was seen
        self.written = set()         # indexes whose landing (a 201) the capture shows: a log read shows only that it was there
        self.gen_after = {}          # index -> the generation current after that entry, where the log is held from 0 to it

    def contiguous_from_zero(self):
        i = 0
        while i in self.entries:
            i += 1
        return i                      # the number of entries 0..i-1 held without a gap

    def complete_to(self, i):
        return all(k in self.entries for k in range(i + 1))

    def ever_added(self):
        return {e.added[0] for e in self.entries.values() if e.added}

    def installed_codes(self):
        return {e.new_sign for e in self.entries.values() if e.new_sign != ZERO32}

    def max_generation(self):
        g = 0
        for e in self.entries.values():
            g = max(g, 1 if e.kind == 1 else e.gen + 1 if e.kind == 2 else e.gen)
        return g


def check_log(rep, log):
    """Chain, indices, generations, and the membership rules, wherever the capture's log lets them be checked."""
    vault_ref = "the log of vault %s" % b64u_encode(log.vault)
    held = log.contiguous_from_zero()
    members = None
    gen = None
    ended = False
    for i in sorted(log.entries):
        e = log.entries[i]
        ref = "%s, entry %d (%s)" % (vault_ref, i, log.where[i])
        rep.judge("by-value: log", ref, e.vault == log.vault, "the entry's vault id is another vault's")
        rep.judge("by-value: log", ref, e.index == i, "the entry holds index %d" % e.index)
        if i == 0:
            rep.judge("by-value: log", ref, e.prev == ZERO32, "the first entry's prev is not zeros")
        elif i - 1 in log.entries:
            rep.judge("by-value: log", ref, e.prev == sha256(log.entries[i - 1].raw),
                      "prev is not the hash of entry %d" % (i - 1))
        else:
            rep.skip("by-value: log", "the entry before it is not in the capture (chain)")
        if i < held:                  # membership and generation are known up to here
            if i == 0:
                members, gen = set(), 0
            if ended:
                rep.bad("by-value: log", ref, "an entry after an erase")
            actor = e.actor_id
            if e.actor_t == 1:
                rep.judge("by-value: log", ref, actor in members, "its actor is not a member")
            if e.kind == 1:
                rep.judge("by-value: log", ref, i == 0, "a genesis past index 0")
                members = {e.added[0]} if e.added else set()
                gen = 1
            elif e.kind == 2:
                rep.judge("by-value: log", ref, e.gen == gen, "it closes generation %d, the log is at %d" % (e.gen, gen))
                rep.judge("by-value: log", ref, all(r in members for r in e.removed), "it removes a device that is no member")
                if e.added:
                    rep.judge("by-value: log", ref, e.added[0] not in log_ever_before(log, i),
                              "the added device's id was listed before")
                members = (members - set(e.removed)) | ({e.added[0]} if e.added else set())
                rep.judge("by-value: log", ref, len(members) <= MAX_MEMBERS, "%d members, at most %d" % (len(members), MAX_MEMBERS))
                gen = e.gen + 1
            else:
                rep.judge("by-value: log", ref, e.gen == gen, "an erase names generation %d, the log is at %d" % (e.gen, gen))
                ended = True
            log.gen_after[i] = gen
            if e.kind in (1, 2):
                want = sorted(members | {ZERO16})
                rep.judge("by-value: log", ref, [s[0] for s in e.slots] == want,
                          "the slot labels are not the members after it, and the code")
        else:
            rep.skip("by-value: log", "the log's first entry (or one between) is not in the capture, so membership "
                                      "and generation cannot be followed")


def log_ever_before(log, i):
    return {e.added[0] for k, e in log.entries.items() if k < i and e.added}


# ----------------------------------------------------------------------------------------------------------------------
# The inspection.

class Inspection:
    def __init__(self, reqs, origin, alpha=DEFAULT_ALPHA):
        self.reqs = reqs
        self.origin = origin
        self.alpha = alpha
        self.rep = Report()
        self.logs = {}                # vault id -> VaultLog
        self.auth = {}                # request idx -> (authoriser, device id)
        self.judged = []
        self.skipped = collections.Counter()
        self.coverage = collections.Counter()
        self.samples = []             # (ref, kind, bytes, request) each ciphertext the randomness test will run on
        self.entry_errs = {}          # entry bytes -> its parse, so that a resent or re-read entry is judged once
        self.envelopes = {}           # (vault, d, n) -> envelope bytes of a 201
        self.consts = {}              # header name -> first value, for the same-on-every-request check
        self.written = set()          # (vault, index) of each entry whose landing, a 201, the capture shows
        self.unreadable = []          # indexes of entries whose request or URL could not be read
        self.authenticated = 0        # requests to an authenticated endpoint
        self.mailboxes = {}           # mailbox id -> the entry that adds the device whose HPKE key derives it

    # -- phase 1: each request on its own ----------------------------------------------------------------------
    def run_all(self):
        for r in self.reqs:
            if r.url_problem:
                self.unreadable.append(r.idx)
                self.rep.skip("clear-fields", "a HAR entry with no request, or a URL that does not parse, so its host is "
                                              "unknown and nothing of it was judged")
                continue
            if r.origin != self.origin:
                self.skipped[r.origin] += 1
                continue
            self.judged.append(r)
        for r in self.judged:
            self.one(r)
        self.build_logs()
        self.mailboxes = {mailbox_id(e.added[2]): e for log in self.logs.values() for e in log.entries.values() if e.added}
        for r in self.judged:
            self.by_value(r)
        self.ties()
        self.randomness()
        self.authenticated = sum(1 for r in self.judged if r.ep is not None and r.ep.auth is not None)
        return self.rep

    def one(self, r):
        rep, ref = self.rep, r.ref()
        ep = match_endpoint(r, rep)
        r.ep = ep
        if ep is None:
            self.coverage["(no endpoint)"] += 1
            rep.skip("headers", "the request matched no endpoint, so its headers were not judged")
            return
        self.coverage[ENDPOINT_TEXT[ep.name]] += 1
        h = check_headers(r, ep, rep, self.auth)
        if "host" in h:
            first = self.consts.setdefault("host", (h["host"], ref))
            rep.judge("headers", ref, h["host"] == first[0],
                      "Host %r, but %s had %r: a fixed header must be the same on every request" % (h["host"], first[1], first[0]))
        body = r.body
        if ep.has_body and body is None:
            rep.skip("clear-fields", "the HAR cannot give the body's bytes exactly: %s" % r.body_problem)
            rep.skip("size-class", "body bytes unavailable")
            rep.skip("randomness", "body bytes unavailable")
            rep.skip("x25519-keys", "body bytes unavailable")
            return
        if ep.has_body:
            rep.judge("clear-fields", ref, len(body) > 0, "a request that should carry a body has none")
        elif body:
            rep.bad("clear-fields", ref, "%d body bytes on a request that carries none" % len(body))
        else:
            rep.ok("clear-fields")
        handler = {"create": self.entry_request, "log-write": self.entry_request, "batch-write": self.envelope_request,
                   "lookup": self.lookup_request, "mailbox-put": self.pairing_request}.get(ep.name)
        if handler and body:
            handler(r, ep, body)

    def entry_request(self, r, ep, body):
        e = self.entry(r, body, "sent by #%d" % r.idx)
        if e is None:
            return
        if ep.name == "log-write":
            self.rep.judge("by-value: vault id", r.ref(), e.vault == ep.ident, "the entry's vault id is not the path's")
        if ep.name == "create":
            self.rep.judge("by-value: numbers and counts", r.ref(), e.kind == 1, "POST /v1/vaults carries a %s, not a genesis"
                           % ENTRY_KINDS[e.kind])
        who = self.auth.get(r.idx)
        if who and e.actor_t:
            self.rep.judge("by-value: device id", r.ref(), who[0] == e.actor_t and who[1] == e.actor_id,
                           "the entry's actor is not the request's authoriser")

    def entry(self, r, raw, where):
        """Parse and judge one entry once, however often it is sent or read."""
        rep, ref = self.rep, r.ref()
        if raw in self.entry_errs:
            return self.entry_errs[raw]
        e, errs = parse_entry(raw)
        self.entry_errs[raw] = e
        ok = not errs
        for check, msg in errs:
            rep.bad(check, "%s (%s)" % (ref, where), msg)
        if e is None:
            return None
        if ok:
            rep.ok("clear-fields")
            rep.ok("by-value: numbers and counts")
        if e.kind == 1 and e.new_sign != ZERO32 and not any(c == "by-value: vault id" for c, _ in errs):
            rep.ok("by-value: vault id")
        # X25519 keys: every slot's encapsulated key, the added device's HPKE key and the new code's.
        for label, enc, _ in e.slots:
            check_key(rep, "%s (%s)" % (ref, where), "the slot of %s: encapsulated key" % label.hex(), enc)
        if e.added:
            check_key(rep, "%s (%s)" % (ref, where), "the added device's HPKE key", e.added[2])
        if e.new_hpke != ZERO32:
            check_key(rep, "%s (%s)" % (ref, where), "the new code's HPKE key", e.new_hpke)
        if where.startswith("sent"):
            for label, _, ct in e.slots:
                self.samples.append(("%s (%s)" % (ref, where), "slot ciphertext", ct, r))
            if e.prev_secret:
                self.samples.append(("%s (%s)" % (ref, where), "sealed previous secret", e.prev_secret, r))
            if e.name:
                self.samples.append(("%s (%s)" % (ref, where), "sealed name", e.name, r))
        return e

    def envelope_request(self, r, ep, body):
        rep, ref = self.rep, r.ref()
        d, errs = parse_envelope(body)
        for check, msg in errs:
            rep.bad(check, ref, msg)
        rep.judge("size-class", ref, is_size_class(len(body)),
                  "the envelope is %d bytes, which is no size class (SPEC 5.4)" % len(body))
        if d is None:
            return
        if not errs:
            rep.ok("clear-fields")
        rep.judge("by-value: vault id", ref, d["vault"] == ep.ident, "the envelope's vault id is not the path's")
        who = self.auth.get(r.idx)
        if who:
            rep.judge("by-value: envelope author", ref, who[0] == 1 and who[1] == d["d"],
                      "the envelope's d is not the device that authorised the request")
        else:
            rep.skip("by-value: envelope author", "the request's Aeyo-Auth did not parse")
        self.samples.append((ref, "envelope ciphertext", d["ct"], r))
        r.env = d
        if r.status == 201:
            key = (d["vault"], d["d"], d["n"])
            prior = self.envelopes.setdefault(key, (body, ref))
            rep.judge("by-value: numbers and counts", ref, prior[0] == body,
                      "(d, n) = (%s, %d) was accepted twice with different bytes (first at %s)" % (d["d"].hex(), d["n"], prior[1]))

    def lookup_request(self, r, ep, body):
        rep, ref = self.rep, r.ref()
        pairs, why = parse_lookup(body)
        if pairs is None:
            rep.bad("by-value: numbers and counts", ref, "the lookup: " + why)
            return
        rep.ok("by-value: numbers and counts")
        rep.ok("clear-fields")
        r.pairs = pairs
        for d, n in pairs:
            rep.judge("by-value: numbers and counts", ref, n >= 1, "a lookup of batch number 0")

    def pairing_request(self, r, ep, body):
        rep, ref = self.rep, r.ref()
        # 32 bytes of encapsulated key, then the sealed message. Its exact length is the add entry's plus 116 (SPEC 7), which
        # needs that entry, so it is judged by value, in phase 3; here only the bound SPEC 13.3 gives a PUT.
        rep.judge("clear-fields", ref, 32 + TAG < len(body) <= PAIRING_MAX,
                  "the pairing message is %d bytes, SPEC 7 and 13.3 give an encapsulated key, a tag and at most %d" % (len(body), PAIRING_MAX))
        check_key(rep, ref, "the pairing message's encapsulated key", body[:32])
        if len(body) > 32:
            self.samples.append((ref, "pairing message ciphertext", body[32:], r))

    # -- phase 2: the log -------------------------------------------------------------------------------------------
    def build_logs(self):
        rep = self.rep
        for r in self.judged:
            if r.ep is None:
                continue
            landed = []
            if r.ep.name in ("create", "log-write") and r.status == 201 and r.body:
                e = self.entry_errs.get(r.body)
                if e:
                    landed.append((e, "sent by #%d" % r.idx))
                    self.written.add((e.vault, e.index))
                if r.ep.name == "log-write" and e and r.resp_body is not None and len(r.resp_body) == 8:
                    rep.judge("by-value: numbers and counts", r.ref(), struct.unpack(">Q", r.resp_body)[0] == e.index,
                              "the 201 answers index %d, the entry holds %d" % (struct.unpack(">Q", r.resp_body)[0], e.index))
            if r.ep.name == "log-read" and r.status == 200:
                if r.resp_body is None:
                    rep.skip("by-value: log", "a log read's response bytes are unavailable: %s" % r.resp_problem)
                    continue
                raws, problem = parse_entries(r.resp_body)
                if raws is None:
                    rep.bad("clear-fields", r.ref(), "the response: " + problem)
                    continue
                rep.ok("clear-fields")
                for raw in raws:
                    e = self.entry(r, raw, "read by #%d" % r.idx)
                    if e:
                        landed.append((e, "read by #%d" % r.idx))
            for e, where in landed:
                log = self.logs.setdefault(e.vault, VaultLog(e.vault))
                if e.index in log.entries and log.entries[e.index].raw != e.raw:
                    rep.bad("by-value: log", "vault %s index %d" % (b64u_encode(e.vault), e.index),
                            "two different entries at one index: %s and %s" % (log.where[e.index], where))
                else:
                    log.entries[e.index] = e
                    log.where.setdefault(e.index, where)
        for log in self.logs.values():
            check_log(rep, log)

    # -- phase 3: by-value checks against the log -----------------------------------------------------------------
    def by_value(self, r):
        rep, ref, ep = self.rep, r.ref(), r.ep
        if ep is None:
            return
        vault = ep.ident if ep.name in ("log-read", "log-write", "batch-write", "batch-read", "lookup") else None
        if ep.name == "create" and r.body:
            e = self.entry_errs.get(r.body)
            vault = e.vault if e else None
        log = self.logs.get(vault) if vault is not None else None
        if vault is not None:
            if log is None:
                rep.skip("by-value: vault id", "no log entry of this vault is in the capture")
            else:
                rep.ok("by-value: vault id")
        who = self.auth.get(r.idx)
        if who and who[0] == 1:
            if log is None:
                rep.skip("by-value: device id", "no log of this vault is in the capture")
            elif who[1] in log.ever_added():
                rep.ok("by-value: device id")
            elif log.contiguous_from_zero() > 0 and log.complete_to(max(log.entries)):
                rep.bad("by-value: device id", ref, "device %s is in no entry of the log" % who[1].hex())
            else:
                rep.skip("by-value: device id", "the capture does not hold the log from its first entry, so a device "
                                                "missing from it may have been added before the capture")
        if ep.name == "lookup" and hasattr(r, "pairs"):
            for d, _ in r.pairs:
                if log is None:
                    rep.skip("by-value: device id", "no log of this vault is in the capture")
                elif d in log.ever_added():
                    rep.ok("by-value: device id")
                elif log.complete_to(max(log.entries)):
                    rep.bad("by-value: device id", ref, "the lookup names device %s, which is in no entry of the log" % d.hex())
                else:
                    rep.skip("by-value: device id", "the capture does not hold the log from its first entry")
        env = getattr(r, "env", None)
        if env is not None:
            if log is None:
                rep.skip("by-value: numbers and counts", "no log of this vault is in the capture (generation)")
            else:
                g = log.max_generation()
                rep.judge("by-value: numbers and counts", ref, env["gen"] <= g,
                          "the envelope names generation %d; the log reaches %d" % (env["gen"], g))
        if ep.name in ("mailbox-put", "mailbox-get"):
            owner = self.mailboxes.get(ep.ident)
            if owner is None:
                why = ("no entry in the capture adds a device whose HPKE key derives this mailbox id: the capture may start "
                       "after that entry, or the pairing was never completed")
                rep.skip("by-value: mailbox id", why)
                if ep.name == "mailbox-put" and r.body:
                    rep.skip("clear-fields", "the pairing message's exact length needs the entry that adds the device, which "
                                             "the capture does not hold")
            else:
                rep.ok("by-value: mailbox id")
                if ep.name == "mailbox-put" and r.body:
                    want = len(owner.raw) + PAIRING_OVERHEAD
                    rep.judge("clear-fields", ref, len(r.body) == want,
                              "the pairing message is %d bytes; the entry that adds the device is %d, so SPEC 7 makes it exactly %d"
                              % (len(r.body), len(owner.raw), want))
        if ep.name == "recovery":
            codes = {k: l for l in self.logs.values() for k in l.installed_codes()}
            if ep.ident in codes:
                rep.ok("by-value: vault id")
                if r.status == 200 and r.resp_body is not None:
                    rep.judge("by-value: vault id", ref, r.resp_body == codes[ep.ident].vault,
                              "the lookup answers a vault id the log does not hold for this code")
            else:
                rep.skip("by-value: vault id", "a recovery lookup whose code no entry in the capture installs (status %d): a "
                                               "mistyped code looks the same, and the entry that installed it may precede the "
                                               "capture" % r.status)
        self.heads(r, log)

    def start_known(self, vault, who):
        """Whether the capture shows this requester joining its vault, so that every number it names must have come
        from a response the capture holds: a device whose adding entry landed in the capture (a 201, not a log read of
        an old entry), or the code, when the vault's genesis did."""
        if who is None:
            return False
        if who[0] == 1:
            log = self.logs.get(vault)
            return log is not None and any((vault, i) in self.written and e.added and e.added[0] == who[1]
                                           for i, e in log.entries.items())
        return (vault, 0) in self.written

    def ties(self):
        """Phase 4: what a request names, tied to what the capture shows (SPEC 13.3, "What a device names in a read"; 5.1;
        6.4). A number a device names is judged against the responses it was given; where the capture starts too late
        to hold them, the check is unchecked, never passed."""
        rep = self.rep
        N = "by-value: numbers and counts"
        # What the capture shows the vault's devices were given, kept per vault and not per device: the capture holds one
        # phone's traffic, so it cannot tell a cursor the device was given from one its sibling was; and a cursor one
        # of the vault's own responses gave is a number the service chose, not one the client did.
        given = collections.defaultdict(set)         # vault -> arrival sequences a response gave
        held = collections.defaultdict(set)          # vault -> log indexes a response or a landed write gave
        received = collections.defaultdict(dict)     # vault -> {author d: highest n a page gave}
        sent = collections.defaultdict(set)          # (vault, author d) -> every n an upload names, whatever its answer
        for r in self.judged:
            ep = r.ep
            if ep is None:
                continue
            ref = r.ref()
            entry = self.entry_errs.get(r.body) if ep.name in ("create", "log-write") and r.body else None
            vault = entry.vault if ep.name == "create" and entry else ep.ident if ep.name in (
                "log-read", "log-write", "batch-write", "batch-read", "lookup") else None
            who = self.auth.get(r.idx)
            key = vault if who and vault is not None else None
            known = self.start_known(vault, who)
            if ep.name == "batch-write" and hasattr(r, "env"):
                sent[(r.env["vault"], r.env["d"])].add(r.env["n"])
                if key and r.status == 201 and r.resp_body is not None and len(r.resp_body) == 8:
                    given[key].add(struct.unpack(">Q", r.resp_body)[0])
            if ep.name == "batch-read" and key and "after" in ep.query:
                k = ep.query["after"]
                if k == 0 or k in given[key]:
                    rep.ok(N)
                elif known:
                    rep.bad(N, ref, "after=%d is not 0 or an arrival sequence a response gave this device (SPEC 13.3)" % k)
                else:
                    rep.skip(N, "a cursor (after) no response in the capture gave: the capture starts after the device "
                                "joined, so what it held is unknown")
            if ep.name == "log-read" and key and "from" in ep.query:
                k = ep.query["from"]
                if k == 0 or k - 1 in held[key]:
                    rep.ok(N)
                elif known:
                    rep.bad(N, ref, "from=%d is not 0 or one past a log index this device holds (SPEC 13.3)" % k)
                else:
                    rep.skip(N, "a cursor (from) one past no log index the capture shows the device holding: the capture "
                                "starts after the device joined, so what it held is unknown")
            if ep.name == "lookup" and key and hasattr(r, "pairs"):
                for d, n in r.pairs:
                    top = max(received[key].get(d, 0), max(sent[(vault, d)] or {0}))
                    if n <= top:
                        rep.ok(N)
                    elif known:
                        rep.bad(N, ref, "the lookup names n=%d of %s, above the highest n=%d this device has received from it "
                                        "(SPEC 13.3)" % (n, d.hex(), top))
                    else:
                        rep.skip(N, "a lookup's n above any the capture shows the device receiving: the capture starts after "
                                    "the device joined")
            # what the response gives the requester
            if not key or r.resp_body is None:
                continue
            if ep.name in ("batch-read", "lookup") and r.status == 200:
                got, _ = parse_page(r.resp_body)
                if got:
                    for seq, env in got[1]:
                        given[key].add(seq)
                        if len(env) >= ENVELOPE_HEADER:
                            a, n = env[22:38], struct.unpack(">Q", env[38:46])[0]
                            received[key][a] = max(received[key].get(a, 0), n)
            if ep.name == "log-read" and r.status == 200:
                raws, _ = parse_entries(r.resp_body)
                for raw in raws or []:
                    e = self.entry_errs.get(raw)
                    if e:
                        held[key].add(e.index)
            if ep.name in ("log-write", "create") and r.status == 201 and entry:
                held[key].add(entry.index)
        self.author_numbers(sent)
        self.refused_entries()

    def author_numbers(self, sent):
        """An author's batch numbers run from 1 without a gap (SPEC 1.1, 5.1), every upload counted, a refused one too.
        Numbers it sends are checked from the first it sends: a gap is a violation; a start above 1 is one only where the
        capture shows the author joining."""
        rep = self.rep
        N = "by-value: numbers and counts"
        for (vault, d), ns in sorted(sent.items()):
            seq = sorted(ns)
            ref = "the uploads of device %s in vault %s" % (d.hex(), b64u_encode(vault))
            gaps = [(a + 1, b - 1) for a, b in zip(seq, seq[1:]) if b != a + 1]
            if gaps:
                rep.bad(N, ref, "batch numbers skip %s: an author numbers from 1 and uploads n only after n - 1 is answered "
                                "(SPEC 5.1, 5.3)" % ", ".join("%d" % a if a == b else "%d to %d" % (a, b) for a, b in gaps[:5]))
            if seq[0] == 1:
                if not gaps:
                    rep.ok(N)
            elif self.start_known(vault, (1, d)):
                rep.bad(N, ref, "the first batch sent is n=%d, though the capture shows the device joining: its numbers "
                                "start at 1 (SPEC 5.1)" % seq[0])
            else:
                rep.skip(N, "an author whose first batch the capture does not show (it starts above n=1): the capture "
                            "starts too late to know its numbers had no gap before")

    def refused_entries(self):
        """An entry the service refused is judged by the rules of one it took, so far as they need no state it did not
        take: its `prev` is the hash of the entry the capture holds at index - 1 (and no other held entry), and a change or
        an erase names the generation current there."""
        rep = self.rep
        for r in self.judged:
            ep = r.ep
            if ep is None or ep.name not in ("create", "log-write") or r.status == 201 or not r.body:
                continue
            e = self.entry_errs.get(r.body)
            if e is None:
                continue
            ref, log = r.ref(), self.logs.get(e.vault)
            if log is not None and any(x.raw == e.raw for x in log.entries.values()):
                continue                                   # it did land (a 201 lost, then a resend): the log judged it
            by_hash = {sha256(x.raw): i for i, x in log.entries.items()} if log else {}
            if e.prev in by_hash:
                rep.judge("by-value: log", ref, by_hash[e.prev] == e.index - 1,
                          "a refused entry at index %d whose prev is the hash of the held entry %d" % (e.index, by_hash[e.prev]))
            elif e.index == 0:
                rep.judge("by-value: log", ref, e.prev == ZERO32, "a refused entry at index 0 whose prev is not zeros")
            elif log is not None and e.index - 1 in log.entries:
                rep.bad("by-value: log", ref, "a refused entry at index %d whose prev is not the hash of entry %d, which the "
                                              "capture holds" % (e.index, e.index - 1))
            else:
                rep.skip("by-value: log", "a refused entry whose predecessor is not in the capture (chain)")
            if e.kind in (2, 3) and log is not None and e.index - 1 in log.gen_after:
                rep.judge("by-value: log", ref, e.gen == log.gen_after[e.index - 1],
                          "a refused %s names generation %d; the log holds %d after entry %d"
                          % (ENTRY_KINDS[e.kind], e.gen, log.gen_after[e.index - 1], e.index - 1))

    def heads(self, r, log):
        """The response bodies SPEC 13.3 names, and every head, index and sequence in them against the log."""
        rep, ref, ep = self.rep, r.ref(), r.ep
        if r.resp_body is None:
            if r.status in (200, 201, 409, 410):
                rep.skip("by-value: responses", "the response bytes are unavailable: %s" % r.resp_problem)
            return
        b = r.resp_body
        head = None
        if ep.name in ("log-write", "batch-write", "create") and r.status == 201:
            if ep.name == "create":
                rep.judge("by-value: responses", ref, not b, "a 201 for POST /v1/vaults carries %d bytes" % len(b))
            else:
                num, why = parse_number(b)
                rep.judge("by-value: responses", ref, num is not None, "the 201 body: " + why)
        elif ep.name == "log-write" and r.status == 409:
            head, why = parse_head(b)
            if not head:
                rep.bad("by-value: responses", ref, "the 409 body: " + why)
        elif ep.name == "batch-write" and r.status == 409:
            got, why = parse_conflict(b)
            if got is None:
                rep.bad("by-value: responses", ref, "the 409 body: " + why)
            else:
                head = got[1]
        elif ep.name in ("batch-read", "lookup") and r.status == 200:
            got, why = parse_page(b)
            if got is None:
                rep.bad("by-value: responses", ref, "the page: " + why)
            else:
                head = got[0]
                rep.ok("by-value: responses")
                for _, env in got[1]:
                    self.page_envelope(r, env)
        if head is None:
            return
        index, digest = head
        if log is None or index not in log.entries:
            rep.skip("by-value: responses", "the head's entry %d is not in the capture" % index)
        else:
            rep.judge("by-value: responses", ref, digest == sha256(log.entries[index].raw),
                      "the head's hash is not the hash of entry %d" % index)

    def page_envelope(self, r, env):
        """An envelope read back must be the bytes that were accepted at its (vault, d, n): the one place where the
        capture holds a body twice, so the one place it can notice a body it did not carry exactly."""
        if len(env) < ENVELOPE_HEADER:
            self.rep.bad("by-value: responses", r.ref(), "a page's envelope of %d bytes is shorter than a header" % len(env))
            return
        key = (env[2:18], env[22:38], struct.unpack(">Q", env[38:46])[0])
        sent = self.envelopes.get(key)
        if sent is None:
            return
        self.rep.judge("by-value: responses", r.ref(), sent[0] == env,
                       "the envelope read at (d, n) = (%s, %d) differs from the one accepted at %s: sha256 %s against %s"
                       % (key[1].hex(), key[2], sent[1], sha256(env).hex()[:16], sha256(sent[0]).hex()[:16]))

    # -- phase 4: randomness ---------------------------------------------------------------------------------------
    def randomness(self):
        rep = self.rep
        items = []
        seen = set()
        for ref, kind, data, r in self.samples:
            h = sha256(data)
            if h in seen:
                continue                       # a resend, byte for byte: the same ciphertext, tested once
            seen.add(h)
            items.append((ref, kind, bytes(data)))
        results = []
        m = 0
        for ref, kind, data in items:
            if len(data) < MIN_BYTES:
                rep.skip("randomness", "a %s of %d bytes, under the %d the tests need" % (kind, len(data), MIN_BYTES))
                continue
            t = randomness_tests(data)
            m += 1 + ("p_chi" in t)
            results.append((ref, kind, t))
        self.n_tests = m
        self.threshold = self.alpha / m if m else None
        for ref, kind, t in results:
            why = []
            if t["p_bits"] < self.threshold:
                why.append("bit balance: %d one-bits of %d, p <= %.3g" % (t["ones"], 8 * t["n"], t["p_bits"]))
            if "p_chi" in t and t["p_chi"] < self.threshold:
                why.append("byte frequency: chi-square %.1f on 255 degrees of freedom, p = %.3g" % (t["chi"], t["p_chi"]))
            if t["saved"] >= 8:
                why.append("it compresses: zlib saves %d of %d bytes" % (t["saved"], t["n"]))
            if why:
                rep.bad("randomness", ref, "the %s is not random: %s (threshold %.3g)" % (kind, "; ".join(why), self.threshold))
            else:
                rep.ok("randomness")


# ----------------------------------------------------------------------------------------------------------------------
# The command line.

def infer_origin(reqs):
    """The host that received requests for an endpoint of SPEC 13.3, when exactly one did."""
    hosts = collections.Counter()
    for r in reqs:
        path = r.target.partition("?")[0]
        if any(rx.match(path) for _, _, rx, _, _, _ in ENDPOINTS):
            hosts[r.origin] += 1
    return hosts


def format_report(insp, path, origin_how, show_all):
    rep = insp.rep
    out = []
    total = len(insp.reqs)
    out.append("capture: %s, %d requests" % (path, total))
    out.append("vault origin: %s (%s); judged %d, skipped %d" % (
        insp.origin, origin_how, len(insp.judged), sum(insp.skipped.values())))
    for host, k in insp.skipped.most_common():
        out.append("  skipped, to another host: %s x%d" % (host, k))
    if insp.unreadable:
        out.append("  unreadable entries, neither judged nor skipped to a host: %d (#%s%s)" % (
            len(insp.unreadable), ", #".join(str(i) for i in insp.unreadable[:10]), ", ..." if len(insp.unreadable) > 10 else ""))
    out.append("endpoints reached: " + (", ".join("%s x%d" % kv for kv in sorted(insp.coverage.items())) or "none"))
    if insp.n_tests:
        out.append("randomness: %d p-value tests, each fails below %.3g (false-alarm rate %.3g per capture)" % (
            insp.n_tests, insp.threshold, insp.alpha))
    out.append("")
    for c in CHECKS:
        k, v, u = rep.n[c]
        line = "%-30s checked %d, violations %d, unchecked %d" % (c, k, v, u)
        if k == 0 and v == 0 and u == 0:
            line += "   (nothing in this capture to check)"
        out.append(line)
    out.append("")
    nviol = 0
    for c in CHECKS:
        vs = rep.violations[c]
        for msg in (vs if show_all else vs[:20]):
            out.append("VIOLATION [%s] %s" % (c, msg))
        if not show_all and len(vs) > 20:
            out.append("... and %d more violations of %s (--all lists them)" % (len(vs) - 20, c))
        nviol += len(vs)
    for c in CHECKS:
        for why, k in rep.unchecked_why[c].most_common():
            out.append("UNCHECKED [%s] %d: %s" % (c, k, why))
    checked, viol, unchecked = rep.totals()
    out.append("")
    out.append("total: checked %d, violations %d, unchecked %d" % (checked, viol, unchecked))
    return "\n".join(out), viol, unchecked


def main(argv=None):
    ap = argparse.ArgumentParser(prog="inspector.py", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("har", help="a HAR 1.2 capture, such as mitmproxy's, Proxyman's or Charles's export")
    ap.add_argument("--origin", help="the vault service's origin, host[:port] or a URL; inferred when only one host "
                                     "received requests for a vault endpoint")
    ap.add_argument("--alpha", type=float, default=DEFAULT_ALPHA, help="the randomness test's false-alarm rate per capture")
    ap.add_argument("--strict", action="store_true", help="exit 3 when nothing is wrong but something went unchecked")
    ap.add_argument("--all", action="store_true", help="list every violation, not the first 20 of each check")
    args = ap.parse_args(argv)
    try:
        reqs = load_har(args.har)
    except Exception as ex:
        print("inspector: cannot read %s as a HAR: %s" % (args.har, ex), file=sys.stderr)
        return 2
    if args.origin:
        origin, how = normalise_origin(args.origin), "given"
    else:
        hosts = infer_origin(reqs)
        if len(hosts) != 1:
            print("inspector: %s; pass --origin HOST[:PORT]." % (
                "no request is to an endpoint of SPEC 13.3, so the check has not run" if not hosts else
                "several hosts received vault-shaped requests (%s)" % ", ".join("%s x%d" % kv for kv in hosts.items())),
                file=sys.stderr)
            return 2
        origin, how = next(iter(hosts)), "inferred: the only host with vault-shaped requests"
    insp = Inspection(reqs, origin, args.alpha)
    insp.run_all()
    if not insp.judged:
        print("inspector: the capture holds no request to %s, so the check has not run." % origin, file=sys.stderr)
        return 2
    text, viol, unchecked = format_report(insp, args.har, how, args.all)
    print(text)
    if viol:
        print("RESULT: FAIL, %d violation(s)" % viol)
        return 1
    if not insp.authenticated:
        print("RESULT: the check has not run: the capture holds no request to an authenticated vault endpoint (a log, a "
              "batch, a lookup, a recovery or a vault's creation), only GET /v1/time and the mailbox, which carry no vault "
              "data", file=sys.stderr)
        return 2
    if unchecked and args.strict:
        print("RESULT: INCOMPLETE under --strict: %d item(s) could not be checked" % unchecked)
        return 3
    print("RESULT: no violations" + ("; %d item(s) could not be checked, listed above" % unchecked if unchecked else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
