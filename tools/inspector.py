#!/usr/bin/env python3
"""The vault inspector: reads a HAR capture and checks what reached the vault service against SPEC.md.

    python3 tools/inspector.py capture.har [--origin HOST[:PORT]] [--marker STRING ...] [--strict] [--all]

It is step 5 of CHECK.md. It is written from SPEC.md (sections 3, 4.1, 4.4, 4.5, 5, 6, 7 and 13) and the standards it names,
never from the crate, and uses nothing but the Python standard library (3.9 or later). It judges only the requests to the
vault origin, and lists each other host it skipped, with its count. It reads HTTP/1.1 and HTTP/2 or HTTP/3 captures: a
request that lists no host and no :authority (mitmproxy's HTTP/2 export) is judged by the host in its URL, and on HTTP/2
and HTTP/3 a Content-Length is optional, and checked against the body where present.

WHAT IT CHECKS, each as `checked N, violations M, unchecked K`
  clear-fields    every request's path, query and body parse by SPEC.md 5, 6.2, 7 and 13.3 into exactly the fields
                  section 3 lists: no extra field, no byte left over, every field that must be zero is zero; the
                  query in the order 13.3 writes it
  headers         exactly the headers 13.1 fixes, each with its fixed value, an empty Accept-Language, no cookie, one
                  Connection value (or none) on every request of one HTTP version, and who may sign each endpoint
                  (13.3: a batch read and a lookup are a current device's, never R's)
  x25519-keys     every encapsulated key (a slot's, a pairing message's) and every HPKE key in an entry is a valid
                  X25519 public key (4.4): top bit 0, below p, not of low order. A validity check, not a privacy one:
                  a valid key can still carry a message.
  randomness      the structure tests on every field the SPEC makes random (below), and that no value drawn fresh is
                  reused: an envelope's r, an encapsulated key (a slot's, a pairing message's), a commitment, and a
                  signature's r under one key, each in two places whose bytes differ (a resend, byte for byte, is one).
                  One r in two envelopes is one key and one keystream (4.3), so they XOR to their plaintexts
  size-class      each envelope's length is a size class (5.4)
  signatures      every signature the capture lets it verify: each request's Aeyo-Auth (13.2: a device's ECDSA P-256 under
                  the key the log lists for it, low-S; the code's Ed25519 under R, by 4.5's one rule), each log
                  entry's signature (ECDSA with low-S, or Ed25519), and each code proof. A signature that does not verify
                  is a violation. A device's key no entry in the capture lists is recovered from its signature (SEC 1
                  4.1.6): one of at most four keys must derive the id beside it (4.1), or the signature is a violation;
                  a device id names one vault (4.1). A code signature whose key the capture does not hold is
                  `unchecked`, and its 64 bytes go to the structure tests instead. A signature that verifies still
                  carries what grinding its nonce buys, about 10 bits a request per 1,000 signatures, and 256 bits a
                  signature to an operator that holds the key: stated, and not caught.
  by-value        ids against the log (a device id is derived from its P-256 key, a vault id from its code key and a
                  mailbox id from its HPKE key, SPEC 4.1, 6.2 and 7, so each is checked against the key the capture
                  holds), the envelope's author against the request's authoriser, numbers and counts against their
                  fields, the log's chain, generations and slot labels (an accepted upload's generation is one past
                  the head read around it, 6.2, in a late capture too), and the heads and numbers the service answers,
                  against the log. What a request names is the value the device's state fixes (SPEC 13.3, "What a
                  device names"), judged per device: a batch read names its fetch position (its previous read's after
                  again, or that page's last sequence; 0 at first, or after an empty page to read from the start, and
                  then the position it had), a waiting read the position its reads have reached, a log read one past
                  the highest index it has read (0 while it is joining), and a lookup only what it does not hold; a
                  read from the start the SPEC does not name is unchecked. An author's batch numbers run from 1 without
                  a gap, refused uploads and refused
                  entries included; a cursor is 0 or one a response gave, and in a capture that starts late, below
                  every sequence assigned after it, and a log read's from at most one past a head given after it; a
                  lookup's n is at most the highest received;
                  a pairing message is exactly its entry's length plus 116
  markers         only with --marker: the strings you planted, searched for in every request to every host (below)

WHAT IT DOES NOT CHECK. An `r`, a commitment and an encapsulated key's bytes are random by construction: it checks their
place and length, and runs the structure tests on them. It reads a response for the log's entries, for a head, an index or
a sequence, and for each envelope a batch read returns, which must be the bytes accepted at its (d, n); it judges no other
response byte. It cannot see what a HAR cannot carry: TLS and HTTP/2 framing, whether the app can tell a certificate
authority the user installed, and the metadata the client chooses and SPEC.md 3 lists (a size class, a count, timing, the
order of headers, an HTTP/1.1 header name's case).

WHAT IT CANNOT CHECK, IT SAYS SO. A check it could not run on an item counts as `unchecked`, with its reason, and
never as passed. A capture that starts after the log's first entry cannot follow membership in the log (a device id is
still checked against the key its signature recovers); a ciphertext
too short for a test is not tested by it; a mailbox id no entry in the capture derives (a pairing message PUT to one
is a violation where the capture holds every vault it names from its genesis), a cursor or a first batch number
from before the capture, a code signature whose key is not in the capture, an entry with no headers, and an entry whose URL
does not parse, are each counted. `--strict` makes any unchecked item a failure.

--marker STRING (repeatable, at least 6 characters) searches every request, to every host, in its URL (as sent and
decoded), its headers and its body bytes as the HAR carries them and form-decoded, for the string and the forms a client
that normalises text leaves it in: NFC and NFD, lower and upper case, accents stripped, spaces as -, _, +, %20 or none,
and JSON-escaped. Each form is searched in UTF-8, UTF-16LE and UTF-16BE, and its UTF-8 as SHA-256, SHA-1 and MD5, each as
itself, as hex in both cases, and as base64 and base64url at all three alignments (a string in the middle of a base64
field is not the base64 of the string alone). A hit in a request to the vault origin is a violation; a hit to any other
host is listed and not judged, since a person may have shared that item.

THE STRUCTURE TESTS. Each field is tested on its own, and every p-value is a bound, never an estimate:
  every random field (a ciphertext, `r`, a commitment, a key, a P-256 coordinate, a signature the capture cannot verify):
  0. the longest run of bytes of one top bit (below 0x80, as text and JSON are; or from 0x80 up, as CJK text is). Of n
     random bytes, a run of r or more has probability at most (n - r + 2) 2^-r (run_p). It sees text that fills a part
     of a field, as measured in 95 of 100 plantings: in a capture of about 5,000 p-values (a thousand envelopes), 35
     bytes of it in a 4 KB ciphertext, 29 in an 81-byte sealed name, 26 in a 32-byte key; 32, 26 and 23 in one of about
     600 (this repository's fixture); 29, 23 and 21 in one of about 130 (a phone's few minutes). An X25519 key is
     tested without its last byte, whose top bit SPEC 4.4 fixes at 0;
  every ciphertext (an envelope's, a pairing message's, each slot's, a sealed previous secret's and a sealed name's):
  1. bit balance (n >= 32): the count of one-bits against a fair coin; its p-value is Hoeffding's bound,
     2 exp(-2 t^2 / N) for N = 8n bits and t the distance from N/2, which never understates a p-value;
  2. byte frequency (n >= 1280, so every byte value is expected 5 times or more): Pearson's chi-square on the 256
     byte counts, 255 degrees of freedom, two-sided (too uneven and too flat both fail);
  3. compression (n >= 32): zlib at level 9 may not save 8 bytes. Fewer than 2^-55 of all strings compress that
     far (counting argument), so this test adds no false alarm worth stating;
  4. inflation: the ciphertext's first byte read as raw DEFLATE, zlib and gzip (a compressed plaintext is not 7-bit, so
     the run test cannot see it). A random start decodes 64 bytes or more about once in 120 tries, so the bytes inflated
     are not the statistic; it is how unlikely a random start is to look this much like a stream, from three bounds: the
     fixed-code block's leading literals, its leading literals of one top bit, and its bytes inflated (computed exactly,
     fixed_tail), and, for a dynamic-code block, that 4 of 800 million random headers were valid (DYN_HEADER_BOUND).
A ciphertext under 32 bytes is not tested, and counts as unchecked. A short ciphertext is tested with little power: a
48-byte slot passes unless it is grossly structured (zeros, text), which is what a leaked plaintext would be.
THE FALSE-ALARM RATE is set per capture, not per field: with M p-value tests run, each uses the threshold
ALPHA / M (Bonferroni), so an honest capture of any size raises a false alarm with probability at most ALPHA, as
long as the p-values are valid. ALPHA defaults to 0.001 (--alpha): one honest capture in a thousand. At 1,000
envelopes M is 5,000 and each test fails below 2e-7. The chi-square p-value is the asymptotic one, so for it the
stated rate is a design target; CHECK.md gives the measured calibration.

EXIT STATUS  0 no violation; 1 a violation; 2 the check did not run (no request to the vault origin, none to an
authenticated vault endpoint, so only GET /v1/time and the mailbox, or an unreadable capture, or a marker too short to
search); 3 with --strict, no violation but an unchecked item. Exit 0 says the checks that ran found nothing: read the
`unchecked` lines, and add --strict when none may remain. A case the inspector does not handle is its own fault: what it
was judging is counted as unchecked, with the error, and never ends the run or exits 1.
"""

import argparse
import base64
import collections
import datetime
import hashlib
import json
import math
import re
import struct
import sys
import unicodedata
import zlib
from urllib.parse import unquote_plus, urlsplit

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
    "clear-fields", "headers", "x25519-keys", "randomness", "size-class", "signatures",
    "by-value: vault id", "by-value: device id", "by-value: mailbox id", "by-value: envelope author",
    "by-value: numbers and counts", "by-value: log", "by-value: responses",
]
MARKERS = "markers"          # a check of its own, listed only when --marker is given
MIN_RUN = 31                 # the shortest random field the run test is run on (an X25519 key, less its forced top bit)
MIN_MARKER = 6               # a marker shorter than this meets its own encodings in unrelated bytes


# ----------------------------------------------------------------------------------------------------------------------
# The report: one place that counts, so that nothing is ever silently zero.

class Report:
    def __init__(self):
        every = CHECKS + [MARKERS]
        self.n = {c: [0, 0, 0] for c in every}                      # checked, violations, unchecked
        self.violations = collections.OrderedDict((c, []) for c in every)
        self.unchecked_why = collections.OrderedDict((c, collections.Counter()) for c in every)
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
        self.har_headers = []      # every header as the HAR lists it, pseudo-headers too: what a marker search reads
        self.post_text = None      # the body text as the HAR carries it, or None
        self.post_params = []      # a form body's parameters, as the HAR lists them
        self.t0 = None             # when it started, in microseconds since 1970, or None
        self.t1 = None             # when its response ended (startedDateTime + time), or None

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


_STARTED = re.compile(r"^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(?:\.(\d+))?(Z|[+-]\d\d:?\d\d)?$")


def started_at(e):
    """An entry's startedDateTime (ISO 8601) as microseconds since 1970, or None when it has none that parses."""
    m = _STARTED.match(str(e.get("startedDateTime", "")).strip()) if isinstance(e, dict) else None
    if not m:
        return None
    y, mo, d, h, mi, s, frac, tz = m.groups()
    try:
        t = datetime.datetime(int(y), int(mo), int(d), int(h), int(mi), int(s), tzinfo=datetime.timezone.utc)
    except ValueError:
        return None
    us = int(((frac or "") + "000000")[:6])
    off = 0
    if tz and tz != "Z":
        sign = -1 if tz[0] == "-" else 1
        hh, mm = tz[1:3], tz[-2:]
        off = sign * (int(hh) * 3600 + int(mm) * 60)
    return int((t - datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)).total_seconds() - off) * 1000000 + us


def reqs_from_har(har):
    """The requests, in the order they started: HAR 1.2 asks a reader to sort by startedDateTime, and an exporter may
    write them newest first. An entry with no time keeps its place after the one before it. Each keeps its index in
    the file, which is how the report names it."""
    entries = har["log"]["entries"]
    reqs = []
    order = []
    last = None
    for i, e in enumerate(entries):
        t = started_at(e)
        last = t if t is not None else last
        order.append((last if last is not None else -1, i))
    for _, i in sorted(order):
        e = entries[i]
        r = Req(i)
        reqs.append(r)
        r.t0 = started_at(e)
        took = e.get("time") if isinstance(e, dict) else None
        if r.t0 is not None and isinstance(took, (int, float)) and took >= 0:
            r.t1 = r.t0 + int(took * 1000)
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
        r.har_headers = [(str(h.get("name", "")), str(h.get("value", ""))) for h in hs if isinstance(h, dict)]
        pd = q.get("postData")
        if isinstance(pd, dict):
            r.post_text = pd.get("text") if isinstance(pd.get("text"), str) else None
            r.post_params = [(str(x.get("name", "")), str(x.get("value", ""))) for x in (pd.get("params") or [])
                             if isinstance(x, dict)]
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
    ("batch-read",   "GET",  r"/v1/vaults/%s/batches" % SEG_V,           {1},    False, (("after",), ("wait",))),
    ("lookup",       "POST", r"/v1/vaults/%s/batches/lookup" % SEG_V,    {1},    True,  ((), ())),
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
    order = [k for k in required + optional if k in seen]
    if list(seen) != order:
        rep.bad("clear-fields", ref, "query parameters in the order %s; SPEC 13.1 sends them in the order 13.3 writes them, %s"
                % ("&".join(seen), "&".join(order)))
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
# Signatures (SPEC 4.5 and 13.2), from FIPS 186-5 and RFC 8032 and the SPEC's one rule for Ed25519, in plain integers. They
# are slow (a few milliseconds each) and small, and nothing here touches a secret: every input is public.

P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P256_G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
          0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)


def _p256_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    (x1, y1), (x2, y2) = a, b
    if x1 == x2:
        if (y1 + y2) % P256_P == 0:
            return None
        m = (3 * x1 * x1 - 3) * pow(2 * y1, -1, P256_P) % P256_P
    else:
        m = (y2 - y1) * pow(x2 - x1, -1, P256_P) % P256_P
    x3 = (m * m - x1 - x2) % P256_P
    return x3, (m * (x1 - x3) - y1) % P256_P


def _p256_mul(k, pt):
    r = None
    while k:
        if k & 1:
            r = _p256_add(r, pt)
        pt = _p256_add(pt, pt)
        k >>= 1
    return r


_VERIFIED = {}                  # (algorithm, key, message, signature, rule) -> the verdict: a capture repeats what it resends


def _memo(key, compute):
    if key not in _VERIFIED:
        if len(_VERIFIED) > 20000:
            _VERIFIED.clear()
        _VERIFIED[key] = compute()
    return _VERIFIED[key]


def ecdsa_p256_verify(pub, msg, sig, low_s=False):
    """FIPS 186-5's ECDSA verification, P-256 with SHA-256, the signature as the 64 bytes r || s (SPEC 4.5).
    `low_s` adds the rule that binds log entries: s at most n/2. -> None when it verifies, else the reason."""
    return _memo(("p256", bytes(pub), bytes(msg), bytes(sig), low_s), lambda: _ecdsa_p256_verify(pub, msg, sig, low_s))


def _ecdsa_p256_verify(pub, msg, sig, low_s):
    if p256_problem(pub):
        return "the public key is not a point of P-256"
    if len(sig) != 64:
        return "the signature is %d bytes, not 64" % len(sig)
    r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    if not (0 < r < P256_N and 0 < s < P256_N):
        return "r or s is not in 1 .. n - 1"
    if low_s and s > P256_N // 2:
        return "s is above n/2: SPEC 4.5 makes a log entry's and a request's signature low-S"
    e = int.from_bytes(sha256(msg), "big")
    w = pow(s, -1, P256_N)
    q = (int.from_bytes(pub[1:33], "big"), int.from_bytes(pub[33:], "big"))
    pt = _p256_add(_p256_mul(e * w % P256_N, P256_G), _p256_mul(r * w % P256_N, q))
    if pt is None or pt[0] % P256_N != r:
        return "the signature does not verify under the key"
    return None


def p256_recover(msg, sig):
    """SEC 1 4.1.6: the public keys under which the 64-byte signature r || s verifies over `msg`, as SEC1 uncompressed
    keys; at most four (x = r or r + n, each y). FIPS 186-5 lets either s verify, so no low-S rule here."""
    return _memo(("p256-recover", bytes(msg), bytes(sig)), lambda: _p256_recover(msg, sig))


def _p256_recover(msg, sig):
    if len(sig) != 64:
        return []
    r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    if not (0 < r < P256_N and 0 < s < P256_N):
        return []
    e = int.from_bytes(sha256(msg), "big")
    rinv = pow(r, -1, P256_N)
    out = []
    for x in (r, r + P256_N):
        if x >= P256_P:
            continue
        rhs = (x * x * x - 3 * x + P256_B) % P256_P
        y = pow(rhs, (P256_P + 1) // 4, P256_P)          # p = 3 mod 4
        if y * y % P256_P != rhs:
            continue
        for yy in (y, P256_P - y):
            q = _p256_add(_p256_mul(s * rinv % P256_N, (x, yy)), _p256_mul((-e * rinv) % P256_N, P256_G))
            if q is not None:
                out.append(b"\x04" + q[0].to_bytes(32, "big") + q[1].to_bytes(32, "big"))
    return out


ED_P = 2 ** 255 - 19
ED_D = -121665 * pow(121666, -1, ED_P) % ED_P
ED_L = 2 ** 252 + 27742317777372353535851937790883648493
ED_I = pow(2, (ED_P - 1) // 4, ED_P)                    # a square root of -1
ED_B = (15112221349535400772501151409588531511454012693041857206046113283949847762202,
        46316835694926478169428394003475163141307993866256225615783033603165251855960)


def _ed_point(x, y):
    return (x, y, 1, x * y % ED_P)


def _ed_decode(b):
    """RFC 8032 5.1.3, and SPEC 4.5 rule 2: None unless the encoding is canonical and a point of the curve."""
    v = int.from_bytes(b, "little")
    sign, y = v >> 255, v & (2 ** 255 - 1)
    if y >= ED_P:
        return None
    x2 = (y * y - 1) * pow(ED_D * y * y + 1, -1, ED_P) % ED_P
    x = pow(x2, (ED_P + 3) // 8, ED_P)
    if (x * x - x2) % ED_P:
        x = x * ED_I % ED_P
    if (x * x - x2) % ED_P:
        return None
    if x == 0 and sign:
        return None
    if x & 1 != sign:
        x = ED_P - x
    return _ed_point(x, y)


def _ed_add(p, q):
    a = (p[1] - p[0]) * (q[1] - q[0]) % ED_P
    b = (p[1] + p[0]) * (q[1] + q[0]) % ED_P
    c = 2 * p[3] * q[3] * ED_D % ED_P
    d = 2 * p[2] * q[2] % ED_P
    e, f, g, h = b - a, d - c, d + c, b + a
    return e * f % ED_P, g * h % ED_P, f * g % ED_P, e * h % ED_P


def _ed_mul(k, pt):
    r = (0, 1, 1, 0)
    while k:
        if k & 1:
            r = _ed_add(r, pt)
        pt = _ed_add(pt, pt)
        k >>= 1
    return r


def _ed_encode(p):
    zi = pow(p[2], -1, ED_P)
    x, y = p[0] * zi % ED_P, p[1] * zi % ED_P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _ed_small_order(p):
    q = _ed_mul(8, p)
    return q[0] == 0 and q[1] == q[2]


def ed25519_verify(pub, msg, sig):
    """SPEC 4.5's one rule: S below L; A and R canonical and decoding; neither of small order; and the cofactorless equation,
    [S]B - [k]A encoding to R's 32 bytes. -> None when it verifies, else the first rule that fails."""
    return _memo(("ed25519", bytes(pub), bytes(msg), bytes(sig)), lambda: _ed25519_verify(pub, msg, sig))


def _ed25519_verify(pub, msg, sig):
    if len(pub) != 32 or len(sig) != 64:
        return "a key of %d bytes or a signature of %d, not 32 and 64" % (len(pub), len(sig))
    s = int.from_bytes(sig[32:], "little")
    if s >= ED_L:
        return "rule 1: S is not below the group order"
    a, r = _ed_decode(pub), _ed_decode(sig[:32])
    if a is None:
        return "rule 2: the public key is not a canonical point"
    if r is None:
        return "rule 2: R is not a canonical point"
    if _ed_small_order(a):
        return "rule 3: the public key is of small order"
    if _ed_small_order(r):
        return "rule 3: R is of small order"
    k = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % ED_L
    na = (ED_P - a[0], a[1], a[2], ED_P - a[3])
    if _ed_encode(_ed_add(_ed_mul(s, _ed_point(*ED_B)), _ed_mul(k, na))) != sig[:32]:
        return "rule 4: the equation does not hold"
    return None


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


def top_bit_run(x):
    """The longest run of bytes with the same top bit: of bytes below 0x80 (text, ASCII, JSON) or of bytes from 0x80 up."""
    best = cur = 0
    prev = -1
    for v in x:
        t = v >> 7
        cur = cur + 1 if t == prev else 1
        prev = t
        if cur > best:
            best = cur
    return best


def run_p(r, n):
    """An upper bound on the probability that n random bytes hold a run of r or more bytes of one top bit. A run starts at
    byte 0, with probability 2^(1-r), or after a byte of the other top bit, with probability 2^-r at each of the n - r
    later places; the union bound adds them. It is a bound, never an estimate."""
    if r >= n:
        return min(1.0, 2.0 ** (1 - r))
    return min(1.0, (n - r + 2) * 2.0 ** -r)


# DEFLATE (RFC 1951) read from a ciphertext's first byte. A compressor's output is not text, so the run test does not see
# a compressed plaintext; this reads the bytes as raw DEFLATE, zlib or gzip, and asks how likely a random string is to
# decode as far as this one does. The answer is a bound, from three facts about a random start:
#   - a stored block (BTYPE 0) holds its bytes in the clear, so it is the run test's, and gets p = 1 here;
#   - a block of dynamic Huffman codes (BTYPE 2) needs a header that is a valid, complete set of prefix codes: zlib took
#     DYN_SEEN of DYN_TRIALS random headers (`calibrate.py headers`), so DYN_HEADER_BOUND, the 95% upper limit of a count
#     of 4 (9.15 events), bounds the rate;
#   - a block of the fixed codes (BTYPE 1) is a tree whose symbols have known probabilities, so the chance that a random
#     stream decodes into at least y bytes, or begins with n literals, or with n literals of one top bit, is a bound
#     computed exactly (fixed_tail below).
DYN_TRIALS = 800_000_000
DYN_SEEN = 4                             # random headers zlib took, in DYN_TRIALS of them
DYN_HEADER_BOUND = 9.2 / DYN_TRIALS      # the 95% upper limit of a Poisson count of 4 is 9.15 events
ZLIB_HEADER_BOUND = 6.2e-4               # P(a random 2-byte zlib header is valid, with no preset dictionary): (1/32)(5/256)
GZIP_HEADER_BOUND = 2.0 ** -24           # P(a random start is 1f 8b 08)
LITERAL_P = 0.78125                      # P(a symbol of the fixed code is a literal): 144/256 + 112/512
INFLATE_CAP = 1 << 22

_LEN = [(3, 0), (4, 0), (5, 0), (6, 0), (7, 0), (8, 0), (9, 0), (10, 0), (11, 1), (13, 1), (15, 1), (17, 1), (19, 2),
        (23, 2), (27, 2), (31, 2), (35, 3), (43, 3), (51, 3), (59, 3), (67, 4), (83, 4), (99, 4), (115, 4), (131, 5),
        (163, 5), (195, 5), (227, 5), (258, 0)]
_DIST = [(1, 0), (2, 0), (3, 0), (4, 0), (5, 1), (7, 1), (9, 2), (13, 2), (17, 3), (25, 3), (33, 4), (49, 4), (65, 5),
         (97, 5), (129, 6), (193, 6), (257, 7), (385, 7), (513, 8), (769, 8), (1025, 9), (1537, 9), (2049, 10),
         (3073, 10), (4097, 11), (6145, 11), (8193, 12), (12289, 12), (16385, 13), (24577, 13)]


class _Bits:
    def __init__(self, b, pos):
        self.b, self.pos = b, pos

    def bit(self):
        i = self.pos >> 3
        if i >= len(self.b):
            raise EOFError
        v = (self.b[i] >> (self.pos & 7)) & 1
        self.pos += 1
        return v

    def bits(self, n):
        v = 0
        for k in range(n):
            v |= self.bit() << k
        return v


def fixed_block(b, off):
    """The first block of the DEFLATE stream at b[off:], when its type is 1, the fixed Huffman codes (RFC 1951 3.2.6).
    -> (n_lit, n_same, y): the symbols at its start that are literals; of those, the leading ones whose bytes share a top
    bit (text, or bytes all from 0x80 up); and the bytes it inflates to before an end of block, an invalid symbol, a
    distance past what it has output, or the end of the data."""
    br = _Bits(b, 8 * off)
    br.bits(3)
    out = bytearray()
    n_lit, n_same, lead, same = 0, 0, True, True
    try:
        while len(out) < INFLATE_CAP:
            c = 0
            for _ in range(7):
                c = c << 1 | br.bit()
            if c <= 0b0010111:
                sym = 256 + c
            else:
                c = c << 1 | br.bit()
                if 0b00110000 <= c <= 0b10111111:
                    sym = c - 0b00110000
                elif 0b11000000 <= c <= 0b11000111:
                    sym = 280 + c - 0b11000000
                else:
                    c = c << 1 | br.bit()
                    sym = 144 + c - 0b110010000
            if sym < 256:
                out.append(sym)
                if lead:
                    n_lit += 1
                    same = same and (n_lit == 1 or sym >> 7 == out[0] >> 7)
                    n_same += same
                continue
            lead = False
            if sym == 256 or sym > 285:
                break
            base, eb = _LEN[sym - 257]
            length = base + br.bits(eb)
            if sym == 284 and length > 257:
                break
            d = 0
            for _ in range(5):
                d = d << 1 | br.bit()
            if d > 29:
                break
            base, eb = _DIST[d]
            dist = base + br.bits(eb)
            if dist > len(out):
                break
            for _ in range(length):
                out.append(out[-dist])
    except EOFError:
        pass
    return n_lit, n_same, len(out)


_TAILS = {}


def fixed_tail(y):
    """P(a random stream decodes, as the fixed codes, to at least y bytes before its first end of block): exact, by
    dynamic programming over the bytes output so far. Symbol probabilities are those of random bits through the fixed code."""
    y = min(y, 8192)
    if y in _TAILS:
        return _TAILS[y]
    if y <= 0:
        return 1.0
    lp = [2.0 ** -7] * 23 + [2.0 ** -8] * 6               # codes 257..285
    f = [0.0] * y
    suf = [0.0] * (y + 2)                                  # suf[o] = sum of f[o .. y-1]
    for o in range(y - 1, -1, -1):
        s = LITERAL_P * (f[o + 1] if o + 1 < y else 1.0)
        if o >= 1:
            pv = 0.0
            for base, eb in _DIST:
                if base > o:
                    break
                pv += (min(o, base + (1 << eb) - 1) - base + 1) / float(1 << eb) / 32.0
            for k, (base, eb) in enumerate(_LEN):
                hi = base + (1 << eb) - 1
                if k == 27:
                    hi = 257
                a, b = o + base, o + hi
                tot = float(b - a + 1) if a >= y else (suf[a] - (suf[b + 1] if b + 1 < y else 0.0)) + max(0, b - max(a, y) + 1)
                s += lp[k] * pv * tot / (1 << eb)
        f[o] = min(1.0, s)
        suf[o] = suf[o + 1] + f[o]
    _TAILS[y] = f[0]
    return f[0]


def _zlib_header_end(b):
    if len(b) >= 3 and b[0] & 0x0F == 8 and b[0] >> 4 <= 7 and (b[0] * 256 + b[1]) % 31 == 0 and not b[1] & 0x20:
        return 2
    return None


def _gzip_header_end(b):
    if len(b) < 11 or b[:3] != b"\x1f\x8b\x08" or b[3] & 0xE0:
        return None
    flg, off = b[3], 10
    if flg & 4:
        if off + 2 > len(b):
            return None
        off += 2 + b[off] + 256 * b[off + 1]
    for bit in (8, 16):
        if flg & bit:
            end = b.find(b"\0", off)
            if end < 0:
                return None
            off = end + 1
    if flg & 2:
        off += 2
    return off if off < len(b) else None


def _dynamic_output(b, off):
    """Whether zlib decodes at least one byte of the raw DEFLATE at b[off:], so its dynamic header was valid."""
    d = zlib.decompressobj(-15)
    tail = b[off:]
    try:
        for i in range(0, len(tail), 64):
            part = tail[i:i + 64]
            keep = d.copy()
            try:
                if d.decompress(part):
                    return True
            except zlib.error:
                for j in range(len(part)):
                    try:
                        if keep.decompress(part[j:j + 1]):
                            return True
                    except zlib.error:
                        return False
                return False
    except zlib.error:
        return False
    return False


def inflate_p(ct):
    """-> (p, how). p bounds the probability that a random string looks as much like the start of a compressed stream as
    `ct` does; how says what was seen, or ''. A ciphertext that inflates is a compressor's output, not a cipher's."""
    best, how = 1.0, ""
    for mode, off, prefix in (("raw DEFLATE", 0, 1.0), ("zlib", _zlib_header_end(ct), ZLIB_HEADER_BOUND),
                              ("gzip", _gzip_header_end(ct), GZIP_HEADER_BOUND)):
        if off is None or off >= len(ct):
            continue
        btype = (ct[off] >> 1) & 3
        if btype == 1:
            n_lit, n_same, y = fixed_block(ct, off)
            # Three statistics, so a union: three times the smallest. A block starts with n literals with probability
            # LITERAL_P^n; with n literals of one top bit, at most 0.5^n + 0.28125^n (bytes below 0x80 are 0.5 of a symbol,
            # from 0x80 up 0.28125); and it inflates to y bytes with probability fixed_tail(y).
            same = 0.5 ** n_same + 0.28125 ** n_same if n_same else 1.0
            p = 0.75 * prefix * min(LITERAL_P ** n_lit, same, fixed_tail(y))
            what = ("%s, fixed Huffman codes: %d literals at the start, %d of them of one top bit, %d bytes inflated"
                    % (mode, n_lit, n_same, y))
        elif btype == 2 and _dynamic_output(ct, off):
            p = 0.25 * prefix * DYN_HEADER_BOUND
            what = "%s, dynamic Huffman codes: a valid header, and bytes inflate" % mode
        else:
            continue
        if p < best:
            best, how = p, what
    return min(1.0, 3.0 * best), how                                          # three modes: a union again


def field_tests(x):
    """The test of a field the SPEC makes random but short: only the run test (a key, `r`, a commitment, a signature)."""
    run = top_bit_run(x)
    return {"n": len(x), "run": run, "p_run": run_p(run, len(x))}


def randomness_tests(x):
    """-> a dict of what was measured; p-values, and the compression saving. `x` has at least MIN_BYTES bytes."""
    n = len(x)
    counts = collections.Counter(x)
    out = {"n": n}
    out["p_bits"], out["ones"] = bit_balance_p(counts, n)
    if n >= MIN_CHI_BYTES:
        out["p_chi"], out["chi"] = chi_square_p(counts, n)
    out["saved"] = n - len(zlib.compress(x, 9))
    out.update(field_tests(x))
    out["p_inflate"], out["inflate"] = inflate_p(x)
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
# Markers (CHECK.md step 4): a string the person planted, searched for in every request to every host, in every form a
# client or a HAR export may have left it in.

def _b64_inside(data, alphabet):
    """The characters of base64 that `data` fixes whatever bytes surround it, for each of the three alignments (0, 1 or 2
    bytes before it in its group of three). A character is fixed when all six of its bits lie inside `data`."""
    out = {}
    for k in (0, 1, 2):
        text = base64.b64encode(bytes(k) + data + bytes(2)).decode("ascii").replace("+", alphabet[0]).replace("/", alphabet[1])
        first = -(-8 * k // 6)                                  # the first character whose six bits start inside the data
        last = (8 * (k + len(data))) // 6                       # one past the last whose six bits end inside it
        out[k] = text[first:last].encode("ascii")
    return out


def marker_forms(marker):
    """-> {description: text}: the marker as typed, and the forms a client that normalises text into a key leaves it in:
    NFC and NFD, lower and upper case, accents stripped, spaces as '-', '_', '+', '%20' or none, and JSON-escaped. Only
    forms of at least MIN_MARKER characters, so that none meets unrelated bytes."""
    nfd = unicodedata.normalize("NFD", marker)
    plain = unicodedata.normalize("NFC", "".join(c for c in nfd if unicodedata.category(c) != "Mn"))
    bases = {"as typed": marker, "NFC": unicodedata.normalize("NFC", marker), "NFD": nfd, "lower-case": marker.lower(),
             "upper-case": marker.upper(), "accents stripped": plain, "accents stripped, lower-case": plain.lower(),
             "accents stripped, upper-case": plain.upper(), "NFD, lower-case": nfd.lower()}
    out = {}
    for name, text in bases.items():
        for sep, how in (((None, ""), (" -", ", spaces as -"), (" _", ", spaces as _"), (" +", ", spaces as +"),
                          (" %20", ", spaces as %20"), (" ", ", no spaces"))):
            if sep is None:
                form = text
            else:
                form = re.sub(r"\s+", sep[1:], text)
            out.setdefault(form, name + how)
            esc = json.dumps(form)[1:-1]
            if esc != form:
                out.setdefault(esc, name + how + ", JSON-escaped")
                out.setdefault(re.sub(r"\\u([0-9a-f]{4})", lambda m: "\\u" + m.group(1).upper(), esc),
                               name + how + ", JSON-escaped in upper case")
    return {desc: form for form, desc in out.items() if len(form) >= MIN_MARKER}


def _encoded(raw, name):
    """{description: bytes}: `raw` as itself, as hex in both cases, and as base64 and base64url at all three alignments."""
    out = {name: raw, "%s as lower-case hex" % name: raw.hex().encode("ascii"),
           "%s as upper-case hex" % name: raw.hex().upper().encode("ascii")}
    for label, alphabet in (("base64", "+/"), ("base64url", "-_")):
        for k, text in _b64_inside(raw, alphabet).items():
            if len(text) >= 4:
                out["%s as %s, alignment %d" % (name, label, k)] = text
    return out


def marker_patterns(marker):
    """-> {description: bytes}: each of the marker's forms (marker_forms) as UTF-8, UTF-16LE and UTF-16BE, and the SHA-256,
    SHA-1 and MD5 of its UTF-8, each as itself, as hex in both cases, and as base64 and base64url at all three alignments
    (the base64 of a string in the middle of a longer one differs from the base64 of the string alone, except in the
    characters whose bits all lie inside it)."""
    out = {}
    for desc, form in marker_forms(marker).items():
        for enc, name in (("utf-8", "UTF-8"), ("utf-16-le", "UTF-16LE"), ("utf-16-be", "UTF-16BE")):
            out.update(_encoded(form.encode(enc, "surrogatepass"), "%s, %s" % (desc, name)))
        raw = form.encode("utf-8", "surrogatepass")
        for h in ("sha256", "sha1", "md5"):
            out.update(_encoded(hashlib.new(h, raw).digest(), "%s, its %s" % (desc, h.upper().replace("SHA", "SHA-"))))
    return out


def request_haystacks(r):
    """-> [(where, bytes)]: what a request holds, as the HAR carries it and decoded."""
    hs = []
    if r.url:
        u = r.url.encode("utf-8", "surrogatepass")
        hs.append(("the URL as sent", u))
        hs.append(("the URL decoded", unquote_plus(r.url).encode("utf-8", "surrogatepass")))
    if r.har_headers:
        hs.append(("the headers", "\n".join("%s: %s" % kv for kv in r.har_headers).encode("utf-8", "surrogatepass")))
    if r.post_text is not None:
        hs.append(("the body text as the HAR carries it", r.post_text.encode("utf-8", "surrogatepass")))
        try:
            hs.append(("the body text, one character a byte", r.post_text.encode("latin-1")))
        except UnicodeEncodeError:
            pass
        hs.append(("the body text, form-decoded", unquote_plus(r.post_text).encode("utf-8", "surrogatepass")))
    if r.post_params:
        hs.append(("the form parameters", "\n".join("%s=%s" % kv for kv in r.post_params).encode("utf-8", "surrogatepass")))
    if r.body:
        hs.append(("the body bytes", r.body))
    return hs


# ----------------------------------------------------------------------------------------------------------------------
# The inspection.

class Inspection:
    def __init__(self, reqs, origin, alpha=DEFAULT_ALPHA, markers=()):
        self.reqs = reqs
        self.origin = origin
        self.alpha = alpha
        self.markers = list(markers)
        self.marker_notes = []        # the hits outside the vault origin, listed and not judged
        self.rep = Report()
        self.logs = {}                # vault id -> VaultLog
        self.auth = {}                # request idx -> (authoriser, device id)
        self.judged = []
        self.skipped = collections.Counter()
        self.coverage = collections.Counter()
        self.samples = []             # (ref, kind, bytes, request, ciphertext?) each random field the tests will run on
        self.entry_ref = {}           # entry bytes -> where it was first seen, for a signature's message
        self.sent_entry = {}          # entry bytes -> (reference, request) of the first request that sent it
        self.entry_errs = {}          # entry bytes -> its parse, so that a resent or re-read entry is judged once
        self.envelopes = {}           # (vault, d, n) -> envelope bytes of a 201
        self.consts = {}              # header name -> first value, for the same-on-every-request check
        self.written = set()          # (vault, index) of each entry whose landing, a 201, the capture shows
        self.unreadable = []          # indexes of entries whose request or URL could not be read
        self.authenticated = 0        # requests to an authenticated endpoint
        self.mailboxes = {}           # mailbox id -> the entry that adds the device whose HPKE key derives it
        self.fresh = {}               # (what, value) -> {container hash: where}: each value the SPEC draws fresh
        self.devkeys = {}             # device id -> P-256 key, as an entry in the capture lists it
        self.recovered = {}           # device id -> P-256 key, recovered from a signature and deriving that id
        self.unrecoverable = {}       # request idx -> why its signature recovers to no key deriving its id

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
            self.guarded("clear-fields", "request %s" % r.ref(), self.one, r)
        self.guarded("by-value: log", "the log", self.build_logs)
        self.mailboxes = {mailbox_id(e.added[2]): e for log in self.logs.values() for e in log.entries.values() if e.added}
        self.guarded("signatures", "the keys recovered from signatures", self.recover_keys)
        for r in self.judged:
            self.guarded("by-value: numbers and counts", "request %s" % r.ref(), self.by_value, r)
        self.guarded("by-value: device id", "one vault per device", self.one_vault_per_device)
        self.guarded("by-value: numbers and counts", "what requests name, against the responses", self.ties)
        self.guarded("signatures", "the signatures", self.signatures)
        self.guarded("randomness", "the fresh values", self.fresh_values)
        self.guarded("randomness", "the structure tests", self.randomness)
        self.guarded(MARKERS, "the marker search", self.search_markers)
        self.authenticated = sum(1 for r in self.judged if r.ep is not None and r.ep.auth is not None)
        return self.rep

    def guarded(self, check, what, step, *args):
        """Runs one step. A case the inspector does not handle is its own fault, not a finding about the capture: the step
        counts as unchecked, with the error, and the rest of the report stands. Never a traceback, never exit 1."""
        try:
            step(*args)
        except Exception as ex:                        # noqa: BLE001: any fault of the inspector's own
            self.rep.skip(check, "the inspector could not handle %s (%s: %s), so what it holds was not judged"
                          % (what, type(ex).__name__, ex))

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
        if not r.no_headers:
            conn = h.get("connection")
            first = self.consts.setdefault(("connection", r.h2), (conn, ref))
            rep.judge("headers", ref, conn == first[0],
                      "Connection %s, but %s had %s: the transport's own Connection has one value, or none, on every request "
                      "of one HTTP version (SPEC 13.1)" % (repr(conn) if conn is not None else "absent", first[1],
                                                           repr(first[0]) if first[0] is not None else "none"))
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
        self.entry_ref[raw] = "%s (%s)" % (ref, where)
        if where.startswith("sent"):
            self.sent_entry[raw] = (self.entry_ref[raw], r)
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
            here = "%s (%s)" % (ref, where)
            for label, enc, ct in e.slots:
                self.sample(here, "slot's encapsulated key", enc[:31], r, False)     # the 32nd byte's top bit is 0 by 4.4
                self.sample(here, "slot ciphertext", ct, r)
            if e.prev_secret:
                self.sample(here, "sealed previous secret", e.prev_secret, r)
            if e.name:
                self.sample(here, "sealed name", e.name, r)
            if e.commit != ZERO32:
                self.sample(here, "commitment", e.commit, r, False)
            if e.new_sign != ZERO32:
                self.sample(here, "the new code's signing key R", e.new_sign, r, False)
            if e.new_hpke != ZERO32:
                self.sample(here, "the new code's HPKE key RH", e.new_hpke[:31], r, False)
            if e.added:
                self.sample(here, "the added device's P-256 x coordinate", e.added[1][1:33], r, False)
                self.sample(here, "the added device's P-256 y coordinate", e.added[1][33:], r, False)
                self.sample(here, "the added device's HPKE key", e.added[2][:31], r, False)
        return e

    def sample(self, ref, kind, data, r, ciphertext=True):
        """A field the SPEC makes random, for the structure tests. A ciphertext gets all of them; a short field, the run test."""
        self.samples.append((ref, kind, bytes(data), r, ciphertext))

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
        self.sample(ref, "envelope's r", d["r"], r, False)
        self.sample(ref, "envelope ciphertext", d["ct"], r)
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
        self.sample(ref, "pairing message's encapsulated key", body[:31], r, False)
        if len(body) > 32:
            self.sample(ref, "pairing message ciphertext", body[32:], r)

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
        if who and who[0] == 1 and who[1] not in self.devkeys and who[1] in self.recovered:
            rep.ok("by-value: device id")              # derived from the key that signs the request (SPEC 4.1)
        elif who and who[0] == 1:
            if log is None:
                rep.skip("by-value: device id", "no log of this vault is in the capture")
            elif who[1] in log.ever_added():
                rep.ok("by-value: device id")
            elif log.contiguous_from_zero() > 0 and log.complete_to(max(log.entries)) and log.entries:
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
            if log is None and r.status == 201:
                pass                                    # judged against the heads around it (generations)
            elif log is None:
                rep.skip("by-value: numbers and counts", "no log of this vault is in the capture (generation)")
            else:
                g = log.max_generation()
                rep.judge("by-value: numbers and counts", ref, env["gen"] <= g,
                          "the envelope names generation %d; the log reaches %d" % (env["gen"], g))
        if ep.name in ("mailbox-put", "mailbox-get"):
            owner = self.mailboxes.get(ep.ident)
            if owner is None and ep.name == "mailbox-put" and self.holds_every_log_from_genesis():
                rep.bad("by-value: mailbox id", ref, "a pairing message to a mailbox no entry derives, though the capture holds "
                                                     "every vault it names from its genesis: a member PUTs only after the entry "
                                                     "that adds the device has landed (SPEC 7)")
            elif owner is None:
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

    def holds_every_log_from_genesis(self):
        """Whether the capture shows every vault it names being created, and holds each one's log without a gap: then an
        entry any of its devices could have landed is in it."""
        return bool(self.logs) and all((v, 0) in self.written and log.complete_to(max(log.entries))
                                       for v, log in self.logs.items())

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
        heads = self.heads_given()
        assigned = collections.defaultdict(list)     # vault -> [(when the upload started, the sequence its 201 gave)]
        for x in self.judged:
            if x.ep is not None and x.ep.name == "batch-write" and x.status == 201 and x.t0 is not None:
                num, _ = parse_number(x.resp_body) if x.resp_body is not None else (None, "")
                if num is not None:
                    assigned[x.ep.ident].append((x.t0, num))

        def later_seqs(vault, r):
            """Sequences assigned to uploads that started after `r` ended: each is above any the service held then."""
            return [q for t, q in assigned.get(vault, []) if r.t1 is not None and t >= r.t1]

        def later_heads(vault, r):
            """Heads given to requests that started after `r` ended: each is no lower than the head when `r` was read."""
            return [i for _, t, i, exact in heads.get(vault, []) if exact and r.t1 is not None and t >= r.t1]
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
                elif later_seqs(key, r) and k >= min(later_seqs(key, r)):
                    rep.bad(N, ref, "after=%d, though arrival sequence %d was assigned after it: a cursor is a sequence the "
                                    "device was given, so below every one assigned later (SPEC 13.3)" % (k, min(later_seqs(key, r))))
                else:
                    rep.skip(N, "a cursor (after) no response in the capture gave: the capture starts after the device "
                                "joined, so what it held is unknown")
            if ep.name == "log-read" and key and "from" in ep.query:
                k = ep.query["from"]
                if k == 0 or k - 1 in held[key]:
                    rep.ok(N)
                elif known:
                    rep.bad(N, ref, "from=%d is not 0 or one past a log index this device holds (SPEC 13.3)" % k)
                elif later_heads(key, r) and k > min(later_heads(key, r)) + 1:
                    rep.bad(N, ref, "from=%d, past one more than head %d, which a request started after it was given: a log "
                                    "read names at most one past the head (SPEC 13.3)" % (k, min(later_heads(key, r))))
                elif later_heads(key, r) and k == min(later_heads(key, r)) + 1:
                    rep.ok(N)                           # one past the head: the device holds the whole log
                else:
                    rep.skip(N, "a cursor (from) one past no log index the capture shows the device holding: the capture "
                                "starts after the device joined, so what it held is unknown")
            if ep.name == "lookup" and key and hasattr(r, "pairs"):
                for d, n in r.pairs:
                    top = max(received[key].get(d, 0), max(sent.get((vault, d)) or {0}))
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
        self.generations()
        self.named_by_state()

    def named_by_state(self):
        """SPEC 13.3, "What a device names": each value is the one the device's state fixes, judged per device, in the
        order the requests started. A batch read names the fetch position: the device's previous read's after again (its
        page not applied yet, or no page came), the last sequence of that read's page, or 0 where it has read nothing; a
        waiting read names the position its reads without wait have reached. A read naming 0 again after an empty page
        starts over from the start, and the next read after that one ends may name the position it had. A log read names
        one past the highest index the device has read (or written), or 0 while it is not yet a member. A lookup names
        only (d, n) the device does not hold. A read the SPEC does not name, from the start, is unchecked."""
        rep, N = self.rep, "by-value: numbers and counts"
        ZERO_AGAIN = "a re-read from the start, which the SPEC does not name"
        reads = collections.defaultdict(list)       # (vault, device) -> [(start, end, after, last or None or "?")]
        prev = {}                                   # (vault, device) -> the latest read without wait
        saved = {}                                  # (vault, device) -> the position before a read from the start
        log_read = collections.defaultdict(set)     # (vault, device) -> log indexes its reads were given
        log_written = collections.defaultdict(set)  # (vault, device) -> indexes of entries it landed
        member = set()                              # (vault, device) that has acted as a member
        holds = collections.defaultdict(set)        # (vault, device) -> (d, n) it was given or uploaded

        def page_of(r):
            """-> (the page's last sequence or None when empty, [(d, n)]), or ("?", []) when its bytes are not there."""
            if r.status != 200:
                return None, []
            if r.resp_body is None:
                return "?", []
            got, _ = parse_page(r.resp_body)
            if not got:
                return "?", []
            pairs = [(env[22:38], struct.unpack(">Q", env[38:46])[0]) for _, env in got[1] if len(env) >= ENVELOPE_HEADER]
            return (got[1][-1][0] if got[1] else None), pairs

        for r in self.judged:
            ep, who = r.ep, self.auth.get(r.idx)
            if ep is None or who is None or ep.ident is None or ep.name not in (
                    "log-read", "log-write", "batch-write", "batch-read", "lookup"):
                continue
            dev, ref = (ep.ident, who), r.ref()
            if ep.name in ("batch-write", "batch-read", "lookup", "log-write") and who[0] == 1:
                member.add(dev)
            if ep.name == "batch-write" and hasattr(r, "env"):
                holds[dev].add((r.env["d"], r.env["n"]))
            if ep.name == "log-write" and r.status == 201 and r.body in self.entry_errs and self.entry_errs[r.body]:
                log_written[dev].add(self.entry_errs[r.body].index)
            if ep.name == "lookup" and hasattr(r, "pairs"):
                for d, n in r.pairs:
                    if (d, n) in holds[dev]:
                        rep.bad(N, ref, "the lookup names (%s, %d), which the capture shows this device holding: a lookup "
                                        "names only what it does not hold (SPEC 13.3)" % (d.hex(), n))
                    else:
                        rep.ok(N)
                holds[dev].update(page_of(r)[1])
            if ep.name == "log-read" and "from" in ep.query:
                k = ep.query["from"]
                had = log_read[dev] | log_written[dev]
                if who[0] == 2:
                    rep.judge(N, ref, k == 0, "from=%d in a log read by the code: an install that reads as the code holds "
                                              "no log, so it reads from 0 (SPEC 13.3)" % k)
                elif k == 0 and (not log_read[dev] or dev not in member):
                    rep.ok(N)                           # it holds none, or is joining and keeps none yet
                elif k == 0:
                    rep.skip(N, ZERO_AGAIN)
                elif log_read[dev]:
                    ok = k in (max(log_read[dev]) + 1, max(had) + 1)
                    rep.judge(N, ref, ok, "from=%d, though this device has read through index %d: a log read names one past "
                                          "the highest index it holds (SPEC 13.3)" % (k, max(log_read[dev])))
                if r.status == 200 and r.resp_body is not None:
                    for raw in parse_entries(r.resp_body)[0] or []:
                        e = self.entry_errs.get(raw)
                        if e:
                            log_read[dev].add(e.index)
            if ep.name != "batch-read" or "after" not in ep.query or who[0] != 1:
                continue
            k, last = ep.query["after"], page_of(r)[0]
            holds[dev].update(page_of(r)[1])
            if "wait" in ep.query:
                sent_before = [x for x in reads[dev] if r.t0 is not None and x[0] is not None and x[0] <= r.t0]
                done_before = [x for x in sent_before if x[1] is not None and x[1] <= r.t0 and x[3] not in (None, "?")]
                if not sent_before and not self.start_known(ep.ident, who):
                    continue                            # a position from before the capture: the membership check says so
                allowed = {sent_before[-1][2]} if sent_before else {0}
                if done_before:
                    allowed.add(done_before[-1][3])
                if dev in saved:
                    allowed.add(saved[dev])
                if k in allowed:
                    rep.ok(N)
                elif any(x[3] == "?" for x in sent_before[-2:]):
                    rep.skip(N, "a waiting read after a page whose bytes the capture does not hold")
                else:
                    rep.bad(N, ref, "after=%d in a waiting read, where the device's reads had reached %s: a read names the "
                                    "fetch position (SPEC 13.3)" % (k, " or ".join(str(a) for a in sorted(allowed))))
                continue
            p = prev.get(dev)
            if p is None:
                if k == 0:
                    rep.ok(N)
                elif self.start_known(ep.ident, who):
                    rep.bad(N, ref, "after=%d in the first batch read of a device the capture shows joining: it reads from 0 "
                                    "(SPEC 13.3)" % k)
            else:
                after_p, last_p = p
                allowed = {after_p} | ({last_p} if last_p not in (None, "?") else set())
                if last_p is None and dev in saved:
                    allowed.add(saved[dev])             # a read from the start has ended: back to the position it had
                if k in allowed:
                    rep.ok(N)
                    if last_p is None and k == saved.get(dev) and k != after_p:
                        del saved[dev]
                elif k == 0 and last_p is None:
                    rep.ok(N)                           # from the start again, after an empty page
                    saved.setdefault(dev, after_p)
                elif k == 0:
                    rep.skip(N, ZERO_AGAIN)
                elif last_p == "?":
                    rep.skip(N, "a batch read after a page whose bytes the capture does not hold")
                else:
                    rep.bad(N, ref, "after=%d, where the device's previous read named %d and its page ended at %s: a read "
                                    "names the fetch position (SPEC 13.3)" % (k, after_p, last_p if last_p is not None else "nothing"))
            prev[dev] = (k, last)
            reads[dev].append((r.t0, r.t1, k, last))

    def heads_given(self):
        """Every head a response gave, by vault: [(when the response ended, when its request started, index, exact)]. A log
        read gives only a lower bound (its last entry), the others the head itself."""
        heads = collections.defaultdict(list)       # vault -> [(when the response ended, when its request started, index, exact)]
        for r in self.judged:
            ep = r.ep
            if ep is None or r.resp_body is None or r.t1 is None:
                continue
            idx, exact = None, True
            if ep.name in ("batch-read", "lookup") and r.status == 200:
                got, _ = parse_page(r.resp_body)
                idx = got[0][0] if got and got[0] else None
            elif ep.name == "log-write" and r.status == 409:
                head, _ = parse_head(r.resp_body)
                idx = head[0] if head else None
            elif ep.name == "batch-write" and r.status == 409:
                got, _ = parse_conflict(r.resp_body)
                idx = got[1][0] if got and got[1] else None
            elif ep.name == "log-write" and r.status == 201:
                num, _ = parse_number(r.resp_body)
                idx = num
            elif ep.name == "log-read" and r.status == 200:
                raws, _ = parse_entries(r.resp_body)
                found = [self.entry_errs.get(x) for x in raws or []]
                idx, exact = max([x.index for x in found if x] or [None], key=lambda v: -1 if v is None else v), False
            vault = ep.ident if ep.name != "create" else None
            if idx is not None and vault is not None:
                heads[vault].append((r.t1, r.t0, idx, exact))
            if ep.name == "create" and r.status == 201 and r.body in self.entry_errs and self.entry_errs[r.body]:
                heads[self.entry_errs[r.body].vault].append((r.t1, r.t0, 0, True))
        return heads

    def generations(self):
        """SPEC 6.2: genesis starts generation 1 and each change the next, so after entry i the current generation is
        i + 1 (nothing follows an erase). An accepted upload names the generation current when it landed (10.1 step 4):
        one past the head at that moment, which lies between the newest head a response gave before the upload started and
        the oldest one a request started after it ended was given. Where neither side bounds it, it is unchecked."""
        rep, N = self.rep, "by-value: numbers and counts"
        heads = self.heads_given()
        for r in self.judged:
            env = getattr(r, "env", None)
            if r.ep is None or r.ep.name != "batch-write" or env is None or r.status != 201:
                continue
            if r.t0 is None or r.t1 is None:
                rep.skip(N, "an accepted upload whose capture times are missing, so no head brackets its generation")
                continue
            hs = heads.get(env["vault"], [])
            before = [i for end, _, i, _ in hs if end <= r.t0]
            after = [i for _, start, i, exact in hs if exact and start >= r.t1]
            lo = max(before) if before else None
            hi = min(after) if after else None
            g = env["gen"] - 1                          # the head index this generation follows
            if (lo is not None and g < lo) or (hi is not None and g > hi):
                rep.bad(N, r.ref(), "generation %d, where one past the head read around the upload is %s (SPEC 6.2, 10.1)"
                        % (env["gen"], "%d" % (lo + 1) if lo == hi or hi is None else "%d to %d" % ((lo or 0) + 1, hi + 1)))
            elif (lo is not None and g == lo) or (lo is not None and hi is not None):
                rep.ok(N)
            else:
                rep.skip(N, "an accepted upload's generation with no head before it and none after it in the capture to "
                            "bracket it")

    # -- phase 5: signatures (SPEC 4.5, 13.2) -----------------------------------------------------------------------
    def signatures(self):
        """Verify every signature whose key the capture holds: each request's Aeyo-Auth, each log entry's signature, and each
        code proof. A device's key is in the entry that adds it (its id is derived from the key, SPEC 4.1); the code's R is in
        the entry that installs it, or, for a recovery lookup, in the URL. A signature whose key the capture does not hold
        is unchecked, never passed, and its 64 bytes then go to the structure tests as a random field."""
        rep, S = self.rep, "signatures"
        devkeys = self.devkeys

        def code_keys(vault, below):
            """The code keys the capture's log of `vault` installs at an index under `below`, newest first, and whether the
            log is held from its first entry to the last of them, so that no installing entry can be missing."""
            log = self.logs.get(vault)
            if log is None:
                return [], False
            top = min(below - 1, max(log.entries))
            keys = [log.entries[i].new_sign for i in sorted(log.entries, reverse=True)
                    if i <= top and log.entries[i].new_sign != ZERO32]
            return keys, top >= 0 and log.complete_to(top)

        def judge_code(ref, keys, complete, msg, sig, what):
            if not keys:
                return False
            why = []
            for k in keys:
                bad = ed25519_verify(k, msg, sig)
                if bad is None:
                    rep.ok(S)
                    return True
                why.append(bad)
            if complete:
                rep.bad(S, ref, "%s does not verify under any code key the log holds (%s)" % (what, why[0]))
                return True
            return False

        for r in self.judged:
            ep = r.ep
            who = self.auth.get(r.idx)
            if ep is None or not ep.auth or who is None:
                continue
            ref = r.ref()
            hdr = next((v for n, v in r.headers if n.lower() == "aeyo-auth"), None)
            parsed = parse_auth(hdr) if hdr is not None else None
            if parsed is None:
                continue
            msg, why = self.request_message(r, parsed)
            if msg is None:
                rep.skip(S, why)
                continue
            g = self.entry_errs.get(r.body) if ep.name == "create" else None
            vault = g.vault if g is not None else ZERO16 if ep.name == "recovery" else ep.ident
            self.nonce(("device %s" % parsed[1].hex()) if parsed[0] == 1 else "the code", parsed[2][:32], sha256(msg), ref)
            if parsed[0] == 1 and int.from_bytes(parsed[2][32:], "big") > P256_N // 2:
                rep.bad(S, ref, "the Aeyo-Auth signature of device %s is high-S: SPEC 4.5 and 13.2 make a request's "
                                "signature low-S, so s or n - s is no choice the device makes" % parsed[1].hex())
                continue
            if parsed[0] == 1:
                key = devkeys.get(parsed[1])
                if key is None and r.idx in self.unrecoverable:
                    rep.bad(S, ref, self.unrecoverable[r.idx])
                    continue
                if key is None:
                    key = self.recovered.get(parsed[1])
                if key is None:
                    rep.skip(S, "a device's request whose key no entry in the capture lists, and no signature recovers")
                    self.sample(ref, "the request's unverified signature", parsed[2], r, False)
                    continue
                bad = ecdsa_p256_verify(key, msg, parsed[2], low_s=True)
                rep.judge(S, ref, bad is None, "the Aeyo-Auth signature of device %s: %s" % (parsed[1].hex(), bad))
                continue
            if ep.name == "recovery":
                keys, complete = [ep.ident], True
            elif ep.name == "create":
                keys, complete = [g.new_sign], True
            else:
                keys, complete = code_keys(vault, 2 ** 64)
            if not judge_code(ref, keys, complete, msg, parsed[2], "the Aeyo-Auth signature of the code"):
                rep.skip(S, "a request by the code whose key the capture's log does not settle: it holds the log from its "
                            "first entry for no vault it names, or no entry that installs a code key")
                self.sample(ref, "the request's unverified signature", parsed[2], r, False)

        for raw, e in sorted(self.entry_errs.items(), key=lambda kv: self.entry_ref.get(kv[0], "")):
            if e is None:
                continue
            ref = self.entry_ref.get(raw, "an entry")
            sent = self.sent_entry.get(raw)
            msg, sig = b"aeyo-vault/1 log" + raw[:-64], raw[-64:]
            if e.actor_t in (1, 2):
                self.nonce(("device %s" % e.actor_id.hex()) if e.actor_t == 1 else "the code", sig[:32], sha256(msg), ref)
            if e.actor_t == 1:
                key = devkeys.get(e.actor_id) or self.recover(msg, sig, e.actor_id)
                if key is None and e.actor_id not in devkeys and p256_recover(msg, sig):
                    rep.bad(S, ref, "the entry's signature verifies under no key whose id is its actor's, device %s (SPEC 4.1, "
                                    "4.5): key recovery" % e.actor_id.hex())
                    done = True
                elif key is None:
                    rep.skip(S, "a log entry by a device whose key no entry in the capture lists")
                    done = False
                else:
                    bad = ecdsa_p256_verify(key, msg, sig, low_s=True)
                    rep.judge(S, ref, bad is None, "the entry's signature, by device %s: %s" % (e.actor_id.hex(), bad))
                    done = True
            elif e.actor_t == 2:
                if e.kind == 1:
                    keys, complete = [e.new_sign], True
                else:
                    keys, complete = code_keys(e.vault, e.index)
                done = judge_code(ref, keys, complete, msg, sig, "the entry's signature by the code")
                if not done:
                    rep.skip(S, "a log entry by the code whose key the capture's log does not settle (the log below it is "
                                "not held)")
            else:
                done = True
            if not done and sent:
                self.sample(sent[0], "the entry's unverified signature", sig, sent[1], False)
            if e.has_proof:
                bad = ed25519_verify(e.new_sign, b"aeyo-vault/1 code proof" + raw[:-128], e.proof)
                rep.judge(S, ref, bad is None, "the code proof, by the new R the entry sets: %s" % bad)

    def request_message(self, r, parsed):
        """SPEC 13.2's signed bytes for a request, or (None, why) when the capture cannot give them."""
        ep = r.ep
        body = r.body if (ep.has_body or r.body is not None) else b""
        if body is None:
            return None, "a request whose body bytes the HAR cannot give exactly: its signature covers a hash of them"
        if ep.name == "create":
            g = self.entry_errs.get(body)
            if g is None:
                return None, "a creation whose genesis entry did not parse, so its vault id is unknown"
            vault = g.vault
        elif ep.name == "recovery":
            vault = ZERO16
        else:
            vault = ep.ident
        return (b"aeyo-vault/1 request" + struct.pack(">H", len(r.method)) + r.method.encode("ascii", "replace") +
                struct.pack(">H", len(r.target.encode())) + r.target.encode() + vault + bytes([parsed[0]]) + parsed[1] +
                sha256(body)), ""

    def recover(self, msg, sig, dev):
        """The key a signature recovers to whose id is `dev` (SPEC 4.1), remembered for the device; or None."""
        for key in p256_recover(msg, sig):
            if device_id(key) == dev:
                self.recovered.setdefault(dev, key)
                return key
        return None

    def recover_keys(self):
        """Before the by-value checks: the key behind each device's request whose key no entry in the capture lists. An
        honest signature recovers to the key that signed it, which derives the header's id; one that recovers to no such
        key was not made by any key with that id."""
        for e in self.entry_errs.values():
            if e is not None and e.added and p256_problem(e.added[1]) is None:
                self.devkeys[e.added[0]] = e.added[1]
        for r in self.judged:
            who = self.auth.get(r.idx)
            if r.ep is None or not r.ep.auth or who is None or who[0] != 1 or who[1] in self.devkeys:
                continue
            hdr = next((v for n, v in r.headers if n.lower() == "aeyo-auth"), None)
            parsed = parse_auth(hdr) if hdr is not None else None
            if parsed is None:
                continue
            msg, _ = self.request_message(r, parsed)
            if msg is not None and self.recover(msg, parsed[2], parsed[1]) is None:
                self.unrecoverable[r.idx] = ("the Aeyo-Auth signature verifies under no key whose id is the header's, device "
                                             "%s (SPEC 4.1, 13.2): key recovery finds none" % parsed[1].hex())

    def one_vault_per_device(self):
        """SPEC 4.1: a key a log has listed serves no later vault, so a device id names one vault in a capture."""
        names = collections.defaultdict(dict)        # device id -> {vault: first request}
        for r in self.judged:
            who = self.auth.get(r.idx)
            if r.ep is None or who is None or who[0] != 1 or r.ep.ident is None or r.ep.name == "recovery":
                continue
            if r.ep.name in ("mailbox-put", "mailbox-get"):
                continue
            names[who[1]].setdefault(r.ep.ident, r.ref())
        for dev, vaults in names.items():
            if len(vaults) > 1:
                refs = list(vaults.values())
                self.rep.bad("by-value: device id", refs[1], "device %s names vaults %s: a device's key serves one vault "
                                                            "(SPEC 4.1)" % (dev.hex(), ", ".join(b64u_encode(v) for v in vaults)))
            else:
                self.rep.ok("by-value: device id")

    # -- phase 5b: values drawn fresh (SPEC 4.3, 4.4, 4.5, 6.3) -------------------------------------------------------
    def drawn(self, what, value, container, where):
        """A value the SPEC has a device draw afresh, seen in a container (the bytes it sits in)."""
        self.fresh.setdefault((what, bytes(value)), {}).setdefault(sha256(container), where)

    def nonce(self, signer, r, message_hash, where):
        """A signature's r half: ECDSA's is its nonce's point, Ed25519's (R) is fixed by the key and the message. Under one
        key, one r for two messages gives up the key (ECDSA) or shows a nonce that is not the message's (Ed25519)."""
        self.drawn("signature's r, by %s," % signer, r, message_hash, where)

    def fresh_values(self):
        """Every value drawn fresh, against every other: one in two containers whose bytes differ is reused. A resend, byte
        for byte, is one container. An envelope's r with one generation is one object key and one keystream (SPEC 4.3), so
        two envelopes under it XOR to their plaintexts; an encapsulated key, a commitment and a signature's r are each
        drawn per use (4.4, 6.3, 4.5)."""
        rep = self.rep
        for e in self.entry_errs.values():
            if e is None:
                continue
            where = self.entry_ref.get(e.raw, "an entry")
            for i, (_, enc, _) in enumerate(e.slots):
                self.drawn("encapsulated key", enc, e.raw + struct.pack(">I", i), where)
            if e.commit != ZERO32:
                self.drawn("commitment", e.commit, e.raw, where)
        for r in self.judged:
            ep = r.ep
            if ep is None:
                continue
            if ep.name == "mailbox-put" and r.body and len(r.body) > 32:
                self.drawn("encapsulated key", r.body[:32], r.body, r.ref())
            envs = [r.body] if ep.name == "batch-write" and r.body else []
            if ep.name in ("batch-read", "lookup") and r.status == 200 and r.resp_body is not None:
                got, _ = parse_page(r.resp_body)
                envs += [env for _, env in (got[1] if got else [])]
            for env in envs:
                if len(env) >= ENVELOPE_HEADER:
                    self.drawn("envelope's r", env[46:78], env, r.ref())
        for (what, value), seen in self.fresh.items():
            if len(seen) == 1:
                rep.ok("randomness")
                continue
            places = list(seen.values())
            rep.bad("randomness", places[0], "the %s %s... is reused in %d places whose bytes differ (%s): a value the SPEC "
                                             "draws fresh for each use" % (what, value[:8].hex(), len(seen), "; ".join(places[1:4])))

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

    # -- phase 7: markers -------------------------------------------------------------------------------------------
    def search_markers(self):
        """Each marker, in every request to every host. A hit in a request to the vault origin is a violation: the vault
        service is to see ciphertext. A hit to any other host is listed, since a person may have shared that item there."""
        rep, M = self.rep, MARKERS
        if not self.markers:
            return
        pats = {m: marker_patterns(m) for m in self.markers}
        for r in self.reqs:
            hay = request_haystacks(r)
            if not hay:
                continue
            for m, ps in pats.items():
                hits = sorted({"%s, in %s" % (how, where) for where, h in hay for how, p in ps.items() if p in h})
                if r.url_problem:
                    rep.skip(M, "a request whose host is unknown, because its URL does not parse: it was searched, but a hit "
                                "could not be placed")
                elif r.origin == self.origin:
                    rep.judge(M, r.ref(), not hits, "the marker %r is in a request to the vault service: %s" % (m, "; ".join(hits)))
                    continue
                if hits:
                    self.marker_notes.append("marker %r in %s (%s): %s" % (m, r.ref(), r.origin or "host unknown", "; ".join(hits)))

    # -- phase 6: randomness ---------------------------------------------------------------------------------------
    def randomness(self):
        """The structure tests, on each field the SPEC makes random, each p-value compared with ALPHA / M for the M
        p-values of the whole capture (Bonferroni)."""
        rep = self.rep
        items = []
        seen = set()
        for ref, kind, data, r, ciphertext in self.samples:
            h = sha256(data)
            if h in seen:
                continue                       # a resend, byte for byte: the same field, tested once
            seen.add(h)
            items.append((ref, kind, data, ciphertext))
        self.n_tests, self.threshold, bad, ok, short = structure_tests(items, self.alpha)
        for kind, size, need in short:
            rep.skip("randomness", "a %s of %d bytes, under the %d the tests need" % (kind, size, need))
        for ref, kind, message in bad:
            rep.bad("randomness", ref, message)
        rep.ok("randomness", ok)


def structure_tests(items, alpha):
    """The structure tests on [(ref, kind, bytes, ciphertext?)], each of them a distinct field. -> (M, the threshold
    alpha / M, [(ref, kind, message)] of those that failed, how many passed, [(kind, size, need)] too short to test)."""
    results, short = [], []
    m = 0
    for ref, kind, data, ciphertext in items:
        need = MIN_BYTES if ciphertext else MIN_RUN
        if len(data) < need:
            short.append((kind, len(data), need))
            continue
        t = randomness_tests(data) if ciphertext else field_tests(data)
        m += 1 + (ciphertext and (2 + ("p_chi" in t)))
        results.append((ref, kind, t))
    threshold = alpha / m if m else None
    bad, ok = [], 0
    for ref, kind, t in results:
        why = []
        if t.get("p_bits", 1) < threshold:
            why.append("bit balance: %d one-bits of %d, p <= %.3g" % (t["ones"], 8 * t["n"], t["p_bits"]))
        if t.get("p_chi", 1) < threshold:
            why.append("byte frequency: chi-square %.1f on 255 degrees of freedom, p = %.3g" % (t["chi"], t["p_chi"]))
        if t.get("saved", 0) >= 8:
            why.append("it compresses: zlib saves %d of %d bytes" % (t["saved"], t["n"]))
        if t["p_run"] < threshold:
            why.append("a run of %d bytes of one top bit (text, or bytes all from 0x80 up) in %d, p <= %.3g"
                       % (t["run"], t["n"], t["p_run"]))
        if t.get("p_inflate", 1) < threshold:
            why.append("it inflates: %s, p <= %.3g" % (t["inflate"], t["p_inflate"]))
        if why:
            bad.append((ref, kind, "the %s is not random: %s (threshold %.3g)" % (kind, "; ".join(why), threshold)))
        else:
            ok += 1
    return m, threshold, bad, ok, short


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
    if insp.markers:
        out.append("markers: %d searched for, in every request to every host, with their case, accent, space and JSON forms "
                   "and hashes (UTF-8, UTF-16LE and BE, hex, base64 and base64url at three alignments)" % len(insp.markers))
    out.append("")
    checks = CHECKS + ([MARKERS] if insp.markers else [])
    for c in checks:
        k, v, u = rep.n[c]
        line = "%-30s checked %d, violations %d, unchecked %d" % (c, k, v, u)
        if k == 0 and v == 0 and u == 0:
            line += "   (nothing in this capture to check)"
        out.append(line)
    out.append("")
    nviol = 0
    for c in checks:
        vs = rep.violations[c]
        for msg in (vs if show_all else vs[:20]):
            out.append("VIOLATION [%s] %s" % (c, msg))
        if not show_all and len(vs) > 20:
            out.append("... and %d more violations of %s (--all lists them)" % (len(vs) - 20, c))
        nviol += len(vs)
    for note in insp.marker_notes[:20]:
        out.append("NOTE [markers] %s: listed, not judged: a person may have shared that item" % note)
    if len(insp.marker_notes) > 20 and not show_all:
        out.append("... and %d more marker hits outside the vault origin (--all lists them)" % (len(insp.marker_notes) - 20))
    elif show_all:
        for note in insp.marker_notes[20:]:
            out.append("NOTE [markers] %s: listed, not judged: a person may have shared that item" % note)
    for c in checks:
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
    ap.add_argument("--marker", action="append", default=[], metavar="STRING",
                    help="a string you planted (CHECK.md step 2), searched for in every request to every host, with its "
                         "case, accent, space and JSON forms and their hashes, in UTF-8, UTF-16LE and BE, hex in both "
                         "cases, and base64 and base64url at all three alignments; a hit in a "
                         "request to the vault origin is a violation, a hit elsewhere is listed. Repeatable; at least %d "
                         "characters" % MIN_MARKER)
    ap.add_argument("--strict", action="store_true", help="exit 3 when nothing is wrong but something went unchecked")
    ap.add_argument("--all", action="store_true", help="list every violation, not the first 20 of each check")
    args = ap.parse_args(argv)
    for m in args.marker:
        if len(m) < MIN_MARKER:
            print("inspector: the marker %r is under %d characters, so its encodings would meet unrelated bytes; plant a "
                  "longer one." % (m, MIN_MARKER), file=sys.stderr)
            return 2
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
    insp = Inspection(reqs, origin, args.alpha, args.marker)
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
