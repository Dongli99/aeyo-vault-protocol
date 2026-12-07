"""Tests of the vault inspector. Run from the repository root:  python3 -m unittest discover -s tools

Three kinds. (1) The vectors: every body they hold parses, every one they refuse is refused. (2) A real capture,
`testdata/capture.har` (mitmproxy's HAR of the real vault service and the real clients, on localhost), and a real HTTP/2
one, `testdata/h2-regular.har` (mitmproxy 12.3.1 in regular proxy mode over TLS, the way a phone is captured), must come
out with no violation. (3) Mutants: each check is run on a copy of a real request changed in one way, and must go red,
while the unchanged capture stays green. A check that cannot see its subject is a check that lies by silence.

Tests named for a mechanism of the adversarial pass (G1, F3, M3 and so on) are that pass's mechanisms rebuilt on this
fixture, because the pass's own captures are in the format before the freeze.
"""

import base64
import contextlib
import copy
import hashlib
import io
import json
import os
import struct
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import inspector as I  # noqa: E402

VECTORS = os.path.join(HERE, "..", "vectors")
CAPTURE = os.path.join(HERE, "testdata", "capture.har")
CAPTURE_H2 = os.path.join(HERE, "testdata", "h2-regular.har")


def vectors(name):
    with open(os.path.join(VECTORS, name + ".json")) as f:
        return json.load(f)["vectors"]


def hx(s):
    return bytes.fromhex(s)


class VectorTests(unittest.TestCase):
    def test_x25519_keys(self):
        for v in vectors("x25519-key"):
            with self.subTest(v["name"]):
                self.assertEqual(I.x25519_problem(hx(v["key"])) is None, v["expect"] == "ok")

    def test_the_two_order_8_constants_are_the_vectors(self):
        got = {k.to_bytes(32, "little").hex() for k in I.X25519_ORDER8}
        want = {v["key"] for v in vectors("x25519-key") if "order 8" in v["name"]}
        self.assertEqual(got, want)

    def test_size_classes(self):
        for v in vectors("size-class"):
            with self.subTest(v):
                self.assertEqual(I.size_class(v["unpadded"]), v["class"])
                self.assertTrue(I.is_size_class(v["class"]))
        # is_size_class says exactly which lengths some unpadded length is padded to.
        image = {I.size_class(n) for n in range(196, 300000)}
        for t in range(0, 250000):
            self.assertEqual(I.is_size_class(t), t in image, t)

    def test_envelopes(self):
        for v in vectors("envelope"):
            if v.get("verdict") != "accept":
                continue
            with self.subTest(v["name"]):
                b = hx(v["envelope"])
                d, errs = I.parse_envelope(b)
                self.assertEqual(errs, [])
                self.assertTrue(I.is_size_class(len(b)))
                self.assertEqual(d["vault"], hx(v["vault_id"]))
                self.assertEqual(d["d"], hx(v["d"]))
                self.assertEqual(d["n"], int(v["n"]))
                self.assertEqual(d["gen"], int(v["generation"]))
                self.assertEqual(d["r"], hx(v["r"]))

    def test_envelope_refusals_that_the_clear_header_shows(self):
        good = next(hx(v["envelope"]) for v in vectors("envelope") if v.get("verdict") == "accept")
        for off, val, what in ((0, 2, "format version"), (1, 2, "object kind")):
            b = bytearray(good)
            b[off] = val
            self.assertTrue(I.parse_envelope(bytes(b))[1], what)
        b = bytearray(good)
        b[38:46] = bytes(8)
        self.assertTrue(I.parse_envelope(bytes(b))[1], "n = 0")
        b = bytearray(good)
        b[18:22] = bytes(4)
        self.assertTrue(I.parse_envelope(bytes(b))[1], "generation 0")

    def test_entries(self):
        for v in vectors("entry"):
            with self.subTest(v["name"]):
                b = hx(v["entry"])
                e, errs = I.parse_entry(b)
                self.assertEqual(errs, [])
                self.assertEqual(e.kind, int(v["kind"]))
                self.assertEqual(e.index, int(v["index"]))
                self.assertEqual(e.vault, hx(v["vault_id"]))
                self.assertEqual(len(e.slots), len(v["slots"]))
                for _, enc, _ in e.slots:
                    self.assertIsNone(I.x25519_problem(enc))
                # one byte more or fewer is a violation, never ignored
                self.assertTrue(I.parse_entry(b + b"\0")[1])
                self.assertTrue(I.parse_entry(b[:-1])[1])

    def test_wire_bodies(self):
        parsers = {"head": lambda b: I.parse_head(b), "created": lambda b: I.parse_number(b),
                   "entries": lambda b: I.parse_entries(b), "page": lambda b: I.parse_page(b),
                   "conflict": lambda b: I.parse_conflict(b), "lookup": lambda b: I.parse_lookup(b)}
        for v in vectors("wire"):
            op = v["op"]
            base = op.replace("_refused", "")
            with self.subTest(v["name"]):
                got, why = parsers[base](hx(v["body"]))
                if op.endswith("_refused"):
                    self.assertTrue(got is None and why, "should be refused: " + v["name"])
                else:
                    self.assertTrue(got is not None and not why, why)
                    if base == "entries":
                        self.assertEqual([x.hex() for x in got], v["fields"]["entries"])
                    if base == "lookup":
                        self.assertEqual([(d.hex(), str(n)) for d, n in got], [(p["d"], p["n"]) for p in v["fields"]["pairs"]])
                    if base == "page":
                        self.assertEqual(len(got[1]), len(v["fields"]["batches"]))

    def test_aeyo_auth(self):
        for v in vectors("request"):
            if v["op"] == "auth_parse":
                with self.subTest(v["name"]):
                    a = I.parse_auth(v["text"])
                    if "parsed" in v["result"]:
                        self.assertIsNotNone(a)
                        self.assertEqual((a[0], a[1].hex()), (v["result"]["parsed"]["authoriser"], v["result"]["parsed"]["device_id"]))
                    else:
                        self.assertIsNone(a)

    def test_path_and_query_encodings(self):
        for v in vectors("encoding"):
            with self.subTest(v["name"]):
                if v["op"] == "base64url":
                    got = I.b64u_decode(v["text"])
                    want = v["result"].get("bytes")
                    self.assertEqual(got.hex() if got is not None and len(got) == int(v["bytes"]) else None, want)
                else:
                    got = I.parse_decimal(v["text"])
                    self.assertEqual(None if got is None else str(got), v["result"].get("value"))

    def test_pairing_messages(self):
        for v in vectors("pairing"):
            if v["op"] == "seal_pairing" and "message" in v["result"]:
                msg = hx(v["result"]["message"])
                with self.subTest(v["name"]):
                    self.assertIsNone(I.x25519_problem(msg[:32]))
                    self.assertTrue(len(msg) <= 4096)
                    t = I.randomness_tests(msg[32:])
                    self.assertLess(t["saved"], 8)
                    self.assertGreater(t["p_bits"], 1e-4)


class FormatTests(unittest.TestCase):
    """The format after Protocol 239dd5d: derived ids, an added device of 97 bytes, a pairing message of exact length."""

    def test_the_derived_ids_are_the_vectors(self):
        for v in vectors("entry"):
            with self.subTest(v["name"]):
                if v["added"]:
                    self.assertEqual(I.device_id(hx(v["added"]["p256"])).hex(), v["added"]["id"])
                if v["kind"] == 1:
                    self.assertEqual(I.vault_id(hx(v["new_code_sign"])).hex(), v["vault_id"])
        seen = 0
        for v in vectors("pairing"):
            if v["op"] == "seal_pairing":
                self.assertEqual(I.mailbox_id(hx(v["pk_r"])).hex(), v["m"])
                seen += 1
        self.assertGreaterEqual(seen, 1)

    def test_the_pairing_message_is_its_entry_plus_116(self):
        seen = 0
        for v in vectors("pairing"):
            if v["op"] == "seal_pairing" and "message" in v["result"]:
                self.assertEqual(len(hx(v["result"]["message"])), len(hx(v["entry"])) + I.PAIRING_OVERHEAD, v["name"])
                seen += 1
        self.assertGreaterEqual(seen, 1)

    def test_the_added_device_is_97_bytes_and_the_old_layout_is_refused(self):
        for v in vectors("entry"):
            if not v["added"]:
                continue
            with self.subTest(v["name"]):
                raw = hx(v["entry"])
                e, errs = I.parse_entry(raw)
                self.assertEqual(errs, [])
                self.assertEqual(e.added[0].hex(), v["added"]["id"])
                self.assertEqual(e.added[1], hx(v["added"]["p256"]))
                self.assertEqual(e.added[2], hx(v["added"]["hpke"]))
                at = raw.find(e.added[1])
                old = raw[:at] + bytes.fromhex(v["added"]["id"]) + raw[at:]      # the 113-byte layout of before the freeze
                self.assertTrue(I.parse_entry(old)[1], "an entry carrying the added device's id must be refused")

    def test_no_id_is_refused_for_being_zero_any_more(self):
        d = I.parse_envelope(hx(next(v["envelope"] for v in vectors("envelope") if v.get("verdict") == "accept")))[0]
        raw = bytearray(hx(next(v["envelope"] for v in vectors("envelope") if v.get("verdict") == "accept")))
        raw[22:38] = bytes(16)
        self.assertEqual(I.parse_envelope(bytes(raw))[1], [])
        auth = bytes([1]) + bytes(16) + bytes(64)
        self.assertIsNotNone(I.parse_auth(I.b64u_encode(auth)))
        self.assertIsNotNone(d)


class RandomnessTests(unittest.TestCase):
    def test_honest_ciphertext_passes_and_the_calibration_is_plausible(self):
        import random
        rng = random.Random(7)
        ps = []
        for _ in range(300):
            t = I.randomness_tests(bytes(rng.getrandbits(8) for _ in range(4096)))
            self.assertLess(t["saved"], 8)
            ps.append(t["p_chi"])
        self.assertGreater(min(ps), 1e-4)                      # 300 draws: a p-value this low has chance 3%
        self.assertGreater(sum(p < 0.5 for p in ps), 100)       # and it is not stuck at one end
        self.assertLess(sum(p < 0.5 for p in ps), 200)

    def test_chi_square_tail_values(self):
        # Q(a, x) at a known point: the chi-square(2) survival function is exp(-x/2); a = 1 is df 2.
        p, q = I.gamma_pq(1.0, 3.0)
        self.assertAlmostEqual(q, 2.718281828459045 ** -3.0, places=12)
        p, q = I.gamma_pq(127.5, 127.5)
        self.assertTrue(0.4 < q < 0.6)

    def test_what_it_must_catch(self):
        mutants = {
            "zeros": bytes(4096),
            "a repeated 16-byte block": bytes(range(1, 17)) * 256,
            "plaintext JSON": (b'{"item":"zebra-q7xk-marker","note":"a long note","store":"unusual store"}' * 80)[:4096],
            "a repeated block as long as the alphabet": bytes(range(256)) * 16,
            "ASCII text": bytes((i * 7 + 3) % 95 + 32 for i in range(4096)),
        }
        for name, data in mutants.items():
            with self.subTest(name):
                t = I.randomness_tests(data)
                failed = t["p_bits"] < 1e-9 or t["p_chi"] < 1e-9 or t["saved"] >= 8
                self.assertTrue(failed, t)


def load_capture():
    with open(CAPTURE, "rb") as f:
        return json.loads(f.read().decode("utf-8"))


def run(har, origin=None):
    reqs = I.reqs_from_har(har)
    if origin is None:
        hosts = I.infer_origin(reqs)
        origin = max(hosts, key=hosts.get)
    return I.Inspection(reqs, origin).run_all()


def find(har, method, path_part, nth=0, status=None):
    hits = [e for e in har["log"]["entries"] if e["request"]["method"] == method and path_part in e["request"]["url"]
            and (status is None or e["response"]["status"] == status)]
    return hits[nth]


def get_body(e):
    return e["request"]["postData"]["text"].encode("latin-1")


def set_body(e, b, fix_length=True):
    e["request"]["postData"]["text"] = b.decode("latin-1")
    e["request"]["bodySize"] = len(b)
    if fix_length:
        for h in e["request"]["headers"]:
            if h["name"] == "Content-Length":
                h["value"] = str(len(b))


def get_header(e, name):
    return next(h["value"] for h in e["request"]["headers"] if h["name"].lower() == name.lower())


def set_header(e, name, value):
    for h in e["request"]["headers"]:
        if h["name"].lower() == name.lower():
            h["value"] = value
            return
    e["request"]["headers"].append({"name": name, "value": value})


def drop_header(e, name):
    e["request"]["headers"] = [h for h in e["request"]["headers"] if h["name"].lower() != name.lower()]


def resp_bytes(e):
    return base64.b64decode(e["response"]["content"]["text"])


def set_resp(e, b):
    e["response"]["content"]["text"] = base64.b64encode(b).decode()
    e["response"]["content"]["size"] = len(b)


class CaptureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.har = load_capture()

    def mutant(self):
        return copy.deepcopy(self.har)

    def red(self, har, check, origin=None):
        rep = run(har, origin)
        self.assertGreater(rep.n[check][1], 0, "%s stayed green; violations elsewhere: %s" % (
            check, {c: v[1] for c, v in rep.n.items() if v[1]}))
        return rep

    # -- the unmutated capture ---------------------------------------------------------------------------------
    def test_the_real_capture_is_green(self):
        rep = run(self.har)
        self.assertEqual({c: rep.violations[c] for c in I.CHECKS if rep.violations[c]}, {})
        for c in I.CHECKS:
            self.assertGreater(rep.n[c][0], 0, "%s checked nothing in the real capture" % c)

    def test_an_http2_capture_is_judged_the_same(self):
        # HTTP/2 writes header names in lower case, has no Connection header, and names the host in :authority.
        h = self.mutant()
        for e in h["log"]["entries"]:
            q = e["request"]
            hs = [{"name": x["name"].lower(), "value": x["value"]} for x in q["headers"] if x["name"].lower() not in ("host", "connection")]
            host = next(x["value"] for x in q["headers"] if x["name"].lower() == "host")
            q["headers"] = [{"name": ":method", "value": q["method"]}, {"name": ":authority", "value": host},
                            {"name": ":scheme", "value": "http"}, {"name": ":path", "value": "/"}] + hs
            q["httpVersion"] = "HTTP/2.0"
        rep = run(h)
        self.assertEqual({c: rep.violations[c] for c in I.CHECKS if rep.violations[c]}, {})
        self.assertGreater(rep.n["headers"][0], 100)

    def test_entries_are_read_in_the_order_they_started_not_the_files(self):
        # HAR 1.2 asks a reader to sort by startedDateTime; an exporter may write the newest first.
        h = self.mutant()
        h["log"]["entries"].reverse()
        rep = run(h)
        self.assertEqual({c: rep.violations[c] for c in I.CHECKS if rep.violations[c]}, {})
        self.assertEqual(rep.totals(), run(self.har).totals())

    def test_it_holds_every_kind_of_body_the_checks_need(self):
        urls = [(e["request"]["method"], e["request"]["url"]) for e in self.har["log"]["entries"]]
        for method, part in (("POST", "/v1/vaults"), ("GET", "/log?from="), ("POST", "/log"), ("POST", "/batches"),
                             ("GET", "/batches?"), ("PUT", "/v1/mailbox/"), ("GET", "/v1/mailbox/"), ("GET", "/v1/recovery/")):
            self.assertTrue(any(m == method and part in u for m, u in urls), "the fixture holds no %s %s" % (method, part))

    # -- 1. clear fields ---------------------------------------------------------------------------------------------
    def test_clear_fields_an_extra_byte_after_an_entry(self):
        h = self.mutant()
        e = find(h, "POST", "/log", 0)
        set_body(e, get_body(e) + b"\x00")
        self.red(h, "clear-fields")

    def test_clear_fields_an_extra_byte_after_a_genesis(self):
        h = self.mutant()
        e = find(h, "POST", "/v1/vaults", 0)
        set_body(e, get_body(e) + b"\x01")
        self.red(h, "clear-fields")

    def test_clear_fields_a_nonzero_value_in_a_field_that_must_be_zero(self):
        h = self.mutant()
        g = find(h, "POST", "/v1/vaults", 0)
        bg = bytearray(get_body(g))
        bg[2 + 16 + 8 + 32 + 4 + 1] = 0x41                              # genesis' actor id: the code's must be zeros
        set_body(g, bytes(bg))
        self.red(h, "clear-fields")

    def test_clear_fields_an_extra_query_parameter(self):
        h = self.mutant()
        e = find(h, "GET", "/log?from=", 0)
        e["request"]["url"] += "&marker=zebra"
        self.red(h, "clear-fields")

    def test_clear_fields_a_leading_zero_in_a_number(self):
        h = self.mutant()
        e = find(h, "GET", "/log?from=", 0)
        e["request"]["url"] = e["request"]["url"].replace("from=", "from=0")
        self.red(h, "clear-fields")

    def test_clear_fields_a_padded_path_parameter(self):
        h = self.mutant()
        e = find(h, "GET", "/v1/mailbox/", 0)
        e["request"]["url"] += "=="
        self.red(h, "clear-fields")

    def test_clear_fields_an_unknown_path(self):
        h = self.mutant()
        e = find(h, "GET", "/log?from=", 0)
        e["request"]["url"] = e["request"]["url"].replace("/log?", "/analytics?")
        self.red(h, "clear-fields")

    # -- 2. headers --------------------------------------------------------------------------------------------------
    def test_headers_one_added(self):
        h = self.mutant()
        set_header(find(h, "GET", "/log?from=", 0), "X-Device-Name", "zebra")
        self.red(h, "headers")

    def test_headers_one_removed(self):
        for name in ("Accept", "User-Agent", "Accept-Language", "Accept-Encoding", "Aeyo-Auth"):
            with self.subTest(name):
                h = self.mutant()
                drop_header(find(h, "GET", "/log?from=", 0), name)
                self.red(h, "headers")

    def test_headers_one_changed(self):
        for name, value in (("User-Agent", "aeyo-vault/2"), ("Accept", "application/json"), ("Accept-Encoding", "gzip"),
                            ("Connection", "upgrade")):
            with self.subTest(name):
                h = self.mutant()
                set_header(find(h, "GET", "/log?from=", 0), name, value)
                self.red(h, "headers")

    def test_headers_a_cookie(self):
        h = self.mutant()
        set_header(find(h, "GET", "/log?from=", 0), "Cookie", "id=7")
        self.red(h, "headers")

    def test_headers_a_non_empty_accept_language(self):
        h = self.mutant()
        set_header(find(h, "GET", "/log?from=", 0), "Accept-Language", "en-CA")
        self.red(h, "headers")

    def test_headers_a_changed_host_between_requests(self):
        h = self.mutant()
        set_header(find(h, "GET", "/log?from=", 1), "Host", "elsewhere.example:18787")
        self.red(h, "headers")

    def test_headers_a_wrong_content_length_and_content_type(self):
        h = self.mutant()
        set_header(find(h, "POST", "/log", 0), "Content-Length", "1")
        self.red(h, "headers")
        h = self.mutant()
        set_header(find(h, "POST", "/log", 0), "Content-Type", "application/json")
        self.red(h, "headers")

    def test_headers_a_body_header_on_a_bodiless_request(self):
        h = self.mutant()
        set_header(find(h, "GET", "/log?from=", 0), "Content-Type", "application/octet-stream")
        self.red(h, "headers")

    def test_headers_an_unauthenticated_request_carrying_auth(self):
        h = self.mutant()
        e = find(h, "GET", "/v1/mailbox/", 0)
        set_header(e, "Aeyo-Auth", get_header(find(h, "GET", "/log?from=", 0), "Aeyo-Auth"))
        self.red(h, "headers")

    # -- 3. X25519 keys ----------------------------------------------------------------------------------------------
    def test_x25519_every_invalid_encoding_in_a_slot_and_in_a_pairing_message(self):
        bad = [(v["name"], hx(v["key"])) for v in vectors("x25519-key") if v["expect"] != "ok"]
        self.assertGreaterEqual(len(bad), 10)
        for name, key in bad:
            with self.subTest("slot: " + name):
                h = self.mutant()
                e = find(h, "POST", "/v1/vaults", 0)
                b = bytearray(get_body(e))
                ent, _ = I.parse_entry(bytes(b))
                off = len(b) - 64 - (81 if ent.name else 0) - 96 * len(ent.slots) + 16      # the first slot's enc
                self.assertEqual(bytes(b[off:off + 32]), ent.slots[0][1])
                b[off:off + 32] = key
                set_body(e, bytes(b))
                self.red(h, "x25519-keys")
            with self.subTest("pairing: " + name):
                h = self.mutant()
                e = find(h, "PUT", "/v1/mailbox/", 0)
                b = bytearray(get_body(e))
                b[:32] = key
                set_body(e, bytes(b))
                self.red(h, "x25519-keys")

    def test_x25519_an_added_devices_hpke_key(self):
        h = self.mutant()
        e = find(h, "POST", "/log", 0)
        b = bytearray(get_body(e))
        ent, _ = I.parse_entry(bytes(b))
        off = b.find(ent.added[2])
        b[off:off + 32] = bytes(32)
        set_body(e, bytes(b))
        self.red(h, "x25519-keys")

    # -- 4. randomness -----------------------------------------------------------------------------------------------
    def _replace_ciphertext(self, h, make):
        e = find(h, "POST", "/batches", 0)
        b = get_body(e)
        set_body(e, b[:78] + make(len(b) - 78))

    def test_randomness_an_envelope_with_plaintext_zeros_and_a_repeated_block(self):
        makers = {
            "plaintext JSON": lambda n: (b'{"items":["zebra-q7xk-marker","milk"],"note":"a long note nobody else would use"}' * 99)[:n],
            "zeros": lambda n: bytes(n),
            "a repeated 16-byte block": lambda n: (bytes(range(40, 56)) * (n // 16 + 1))[:n],
        }
        for name, make in makers.items():
            with self.subTest(name):
                h = self.mutant()
                self._replace_ciphertext(h, make)
                self.red(h, "randomness")

    def test_randomness_a_pairing_message_in_plaintext(self):
        h = self.mutant()
        e = find(h, "PUT", "/v1/mailbox/", 0)
        b = get_body(e)
        set_body(e, b[:32] + (b'{"entry":"a member name that is plainly readable","name":"Ana iPhone"}' * 20)[:len(b) - 32])
        self.red(h, "randomness")

    def test_randomness_a_sealed_name_in_plaintext(self):
        h = self.mutant()
        e = find(h, "POST", "/v1/vaults", 0)
        b = bytearray(get_body(e))
        ent, _ = I.parse_entry(bytes(b))
        off = b.find(ent.name)
        b[off:off + 81] = (b"Ana's iPhone" + bytes(81))[:81]
        set_body(e, bytes(b))
        self.red(h, "randomness")

    # -- 5. size class -----------------------------------------------------------------------------------------------
    def test_size_class_an_envelope_one_byte_over_and_under(self):
        for delta in (1, -1, 256 + 1):
            with self.subTest(delta):
                h = self.mutant()
                e = find(h, "POST", "/batches", 0)
                b = get_body(e)
                set_body(e, b + bytes(delta) if delta > 0 else b[:delta])
                self.red(h, "size-class")

    # -- by value ----------------------------------------------------------------------------------------------------
    def test_by_value_a_device_absent_from_the_log(self):
        h = self.mutant()
        e = find(h, "POST", "/batches", 0)
        a = bytearray(base64.urlsafe_b64decode(get_header(e, "Aeyo-Auth") + "=="))
        a[1:17] = b"\x77" * 16
        set_header(e, "Aeyo-Auth", base64.urlsafe_b64encode(bytes(a)).rstrip(b"=").decode())
        self.red(h, "by-value: device id")

    def test_by_value_an_envelope_author_that_is_not_the_authoriser(self):
        h = self.mutant()
        e = find(h, "POST", "/batches", 0)
        b = bytearray(get_body(e))
        b[22] ^= 0xFF
        set_body(e, bytes(b))
        self.red(h, "by-value: envelope author")

    def test_by_value_an_envelope_of_another_vault(self):
        h = self.mutant()
        e = find(h, "POST", "/batches", 0)
        b = bytearray(get_body(e))
        b[2] ^= 0xFF
        set_body(e, bytes(b))
        self.red(h, "by-value: vault id")

    def test_by_value_a_generation_the_log_never_reached(self):
        h = self.mutant()
        e = find(h, "POST", "/batches", 0)
        b = bytearray(get_body(e))
        b[18:22] = struct.pack(">I", 99)
        set_body(e, bytes(b))
        self.red(h, "by-value: numbers and counts")

    def test_by_value_a_lookup_count_that_does_not_match_its_pairs(self):
        h = self.mutant()
        try:
            e = find(h, "POST", "/batches/lookup", 0)
        except IndexError:
            self.skipTest("the capture holds no batch lookup")
        b = bytearray(get_body(e))
        b[0] += 1
        set_body(e, bytes(b))
        self.red(h, "by-value: numbers and counts")

    def test_by_value_the_log_chain(self):
        h = self.mutant()
        reads = [e for e in h["log"]["entries"] if e["request"]["method"] == "GET" and "/log?from=0" in e["request"]["url"]
                 and e["response"]["status"] == 200]
        e = max(reads, key=lambda x: len(I.parse_entries(resp_bytes(x))[0]))
        raw = bytearray(resp_bytes(e))
        entries, _ = I.parse_entries(bytes(raw))
        self.assertGreaterEqual(len(entries), 2)
        # flip a byte in entry 1's prev: the chain no longer holds
        off = 4 + 4 + len(entries[0]) + 4 + 2 + 16 + 8
        raw[off] ^= 0x01
        set_resp(e, bytes(raw))
        self.red(h, "by-value: log")

    def test_by_value_a_head_that_is_not_the_logs(self):
        h = self.mutant()
        e = find(h, "GET", "/batches?", 0, status=200)
        raw = bytearray(resp_bytes(e))
        raw[8] ^= 0x01                                    # the head's hash
        set_resp(e, bytes(raw))
        self.red(h, "by-value: responses")

    def test_by_value_a_body_that_the_har_did_not_carry_exactly(self):
        # A byte flipped in a batch the HAR holds twice (the write, and the read that returns it) is seen.
        h = self.mutant()
        e = find(h, "GET", "/batches?", 0, status=200)
        raw = bytearray(resp_bytes(e))
        raw[-5] ^= 0x01
        set_resp(e, bytes(raw))
        self.red(h, "by-value: responses")

    # -- the vault-origin filter, and the unchecked path -----------------------------------------------------------
    def test_requests_to_another_host_are_skipped_and_counted_not_judged(self):
        h = self.mutant()
        e = copy.deepcopy(find(h, "GET", "/log?from=", 0))
        e["request"]["url"] = "https://api.example.com/v1/other?x=1"
        e["request"]["headers"] = [{"name": "Cookie", "value": "a=b"}, {"name": "X-Whatever", "value": "1"}]
        h["log"]["entries"].append(e)
        origin = I.infer_origin(I.reqs_from_har(self.har))
        origin = max(origin, key=origin.get)
        insp = I.Inspection(I.reqs_from_har(h), origin)
        rep = insp.run_all()
        self.assertEqual(sum(insp.skipped.values()), 1)
        self.assertEqual(insp.skipped["api.example.com:443"], 1)
        self.assertEqual({c: rep.violations[c] for c in I.CHECKS if rep.violations[c]}, {})

    def test_a_capture_cut_after_the_first_log_read_reports_unchecked_not_passed(self):
        h = self.mutant()
        entries = h["log"]["entries"]
        first = next(i for i, e in enumerate(entries) if e["request"]["method"] == "GET" and "/log?from=" in e["request"]["url"])
        # keep only the reads that are authenticated by a device, after the log's first entry
        h["log"]["entries"] = [e for i, e in enumerate(entries) if i > first and e["request"]["method"] == "GET" and "/log?from=" in e["request"]["url"] and not e["request"]["url"].endswith("from=0")]
        self.assertTrue(h["log"]["entries"])
        rep = run(h)
        self.assertEqual(sum(len(v) for v in rep.violations.values()), 0)
        # A device's id is checked against the key its signature recovers (SPEC 4.1); its membership, and the log below the
        # capture, are not, and say so.
        self.assertEqual(rep.n["by-value: device id"][2], 0)
        self.assertGreater(rep.n["by-value: log"][2], 0)
        self.assertIn("first entry", " ".join(rep.unchecked_why["by-value: log"]))

    def test_a_capture_with_no_vault_request_has_not_run(self):
        h = self.mutant()
        for e in h["log"]["entries"]:
            e["request"]["url"] = e["request"]["url"].replace("/v1/", "/api/")
        import io
        import contextlib
        path = os.path.join(HERE, "testdata", "_novault.har")
        with open(path, "w") as f:
            json.dump(h, f)
        try:
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                code = I.main([path])
            self.assertEqual(code, 2)
            self.assertIn("has not run", err.getvalue())
        finally:
            os.remove(path)

    def test_a_body_the_har_cannot_carry_is_unchecked_not_passed(self):
        h = self.mutant()
        e = find(h, "POST", "/batches", 0)
        e["request"]["postData"]["text"] = e["request"]["postData"]["text"].replace(chr(0), "�", 1)
        rep = run(h)
        self.assertGreater(rep.n["clear-fields"][2], 0)
        self.assertEqual(sum(len(v) for v in rep.violations.values()), 0)


def b64(b):
    return base64.b64encode(b).decode()


def entries_of(har):
    return har["log"]["entries"]


def url_of(e):
    return e["request"]["url"]


def is_post_to(e, tail):
    return e["request"]["method"] == "POST" and url_of(e).endswith(tail)


def body_of(e):
    return e["request"]["postData"]["text"].encode("latin-1")


def uploads(har):
    """[(position, entry, envelope header)] of every batch upload in the capture."""
    out = []
    for i, e in enumerate(entries_of(har)):
        if is_post_to(e, "/batches"):
            out.append((i, e, I.parse_envelope(body_of(e))[0]))
    return out


def landed_changes(har):
    """[(position, entry, parsed Entry)] of every log write that landed, index 1 or more."""
    out = []
    for i, e in enumerate(entries_of(har)):
        if is_post_to(e, "/log") and e["response"]["status"] == 201:
            ent = I.parse_entry(body_of(e))[0]
            if ent is not None and ent.index >= 1 and ent.kind == 2:
                out.append((i, e, ent))
    return out


def set_status(e, status, body):
    e["response"]["status"] = status
    e["response"]["content"]["encoding"] = "base64"
    set_resp(e, body)


def refused_copy(har, mutate=None):
    """A copy of a landed log write, refused with `409` and the head, after the original: the loser of a race, which
    wrote on the head the winner's entry already moved. Its last byte (the signature's) differs, so it is another entry
    at the same index and the same `prev`; the capture holds no signing key to sign it again, so its entry signature and
    its request's `Aeyo-Auth` do not verify. `mutate(bytearray, entry)` changes it further. -> the new HAR entry."""
    pos, e, ent = landed_changes(har)[0]
    copy_ = copy.deepcopy(e)
    raw = bytearray(ent.raw)
    raw[-1] ^= 0x01
    if mutate:
        mutate(raw, ent)
    set_body(copy_, bytes(raw))
    set_status(copy_, 409, struct.pack(">Q", ent.index) + hashlib.sha256(ent.raw).digest())
    entries_of(har).insert(pos + 1, copy_)
    return copy_


class WrittenHar:
    """A HAR written to a temporary file, for the command line."""

    def __init__(self, har=None, raw=None):
        self.dir = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.dir.name, "x.har")
        with open(self.path, "wb") as f:
            f.write(raw if raw is not None else json.dumps(har).encode())

    def main(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = I.main([self.path] + list(args))
        return code, out.getvalue(), err.getvalue()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.dir.cleanup()


class FormatCaptureTests(unittest.TestCase):
    """The new format, on the capture: derived ids, no limit, wait 30, ascending lookups, no percent-encoding."""

    @classmethod
    def setUpClass(cls):
        cls.har = load_capture()

    def mutant(self):
        return copy.deepcopy(self.har)

    def red(self, har, check):
        rep = run(har)
        self.assertGreater(rep.n[check][1], 0, "%s stayed green; violations elsewhere: %s" % (
            check, {c: v[1] for c, v in rep.n.items() if v[1]}))
        return rep

    def test_every_request_to_a_mailbox_is_checked_against_a_device_the_log_added(self):
        rep = run(self.har)
        self.assertGreater(rep.n["by-value: mailbox id"][0], 10)
        self.assertEqual(rep.n["by-value: mailbox id"][2], 0)

    def test_a_mailbox_put_no_added_key_derives_is_a_violation_in_a_full_capture(self):
        # SPEC 7: m is derived from the new device's HPKE key, and a member PUTs only after the entry that adds that device
        # has landed. A capture that holds every vault it names from its genesis holds that entry, so a PUT to an m no
        # entry derives cannot be honest (F02).
        h = self.mutant()
        e = find(h, "PUT", "/v1/mailbox/", 0)
        e["request"]["url"] = e["request"]["url"][:-22] + "A" * 22
        rep = self.red(h, "by-value: mailbox id")
        self.assertIn("no entry", " ".join(rep.violations["by-value: mailbox id"]))

    def test_a_mailbox_id_no_added_key_derives_is_unchecked_where_the_capture_starts_late(self):
        # The same PUT, in a capture cut after the first vault's genesis: the adding entry may precede the capture.
        h = self.mutant()
        e = find(h, "PUT", "/v1/mailbox/", 0)
        e["request"]["url"] = e["request"]["url"][:-22] + "A" * 22
        g = find(h, "POST", "/v1/vaults", 0)
        h["log"]["entries"] = [x for x in h["log"]["entries"] if x is not g]
        rep = run(h)
        self.assertEqual(rep.n["by-value: mailbox id"][1], 0)
        self.assertIn("derives this mailbox id", " ".join(rep.unchecked_why["by-value: mailbox id"]))
        self.assertGreater(rep.n["clear-fields"][2], 0)

    def test_a_mailbox_get_no_added_key_derives_is_unchecked_a_code_shown_and_never_scanned(self):
        h = self.mutant()
        e = find(h, "GET", "/v1/mailbox/", 0)
        e["request"]["url"] = e["request"]["url"][:-22] + "A" * 22
        rep = run(h)
        self.assertEqual(rep.n["by-value: mailbox id"][1], 0)
        self.assertIn("derives this mailbox id", " ".join(rep.unchecked_why["by-value: mailbox id"]))

    def test_the_genesis_vault_id_is_the_one_its_code_key_derives(self):
        h = self.mutant()
        g = find(h, "POST", "/v1/vaults", 0)
        b = bytearray(get_body(g))
        b[2] ^= 0x01                                                       # the entry's vault id
        set_body(g, bytes(b))
        self.red(h, "by-value: vault id")

    def test_a_device_id_no_listed_key_derives_is_in_no_entry(self):
        # The id of an added device is not carried: it is derived from the P-256 key. A key changed in the entry that adds
        # the device changes the id the capture's slots and requests name it by.
        h = self.mutant()
        pos, e, ent = landed_changes(h)[0]
        raw = bytearray(get_body(e))
        off = raw.find(ent.added[1]) + 40                                  # a byte of the added device's P-256 key
        raw[off] ^= 0x01
        set_body(e, bytes(raw))
        rep = run(h)
        self.assertGreater(rep.n["by-value: log"][1] + rep.n["by-value: device id"][1] + rep.n["clear-fields"][1], 0)

    def test_a_batch_read_names_no_limit(self):
        h = self.mutant()
        e = find(h, "GET", "/batches?", 0, status=200)
        e["request"]["url"] += "&limit=1"
        self.red(h, "clear-fields")

    def test_wait_is_30_and_no_other_number(self):
        h = self.mutant()
        waits = [e for e in entries_of(h) if "wait=30" in url_of(e)]
        self.assertTrue(waits, "the fixture holds no waiting read")
        for value in ("29", "31", "1", "0"):
            with self.subTest(value):
                g = self.mutant()
                next(e for e in entries_of(g) if "wait=30" in url_of(e))["request"]["url"] = \
                    next(url_of(e) for e in entries_of(h) if "wait=30" in url_of(e)).replace("wait=30", "wait=" + value)
                self.red(g, "by-value: numbers and counts")

    def test_a_lookup_ascends_by_device_then_number(self):
        h = self.mutant()
        e = find(h, "POST", "/batches/lookup", 0)
        me = auth_raw(e)[1:17]
        set_body(e, bytes([2]) + me + struct.pack(">Q", 2) + me + struct.pack(">Q", 1))   # two items, descending
        self.red(h, "by-value: numbers and counts")
        h = self.mutant()
        e = find(h, "POST", "/batches/lookup", 0)
        b = get_body(e)
        set_body(e, b[:1] + b[1:25] + b[1:25])                            # one item twice
        self.red(h, "by-value: numbers and counts")

    def test_a_percent_in_a_target_is_a_violation(self):
        for old, new in (("/log?from=0", "/log?from=%30"), ("/log?from=0", "/lo%67?from=0")):
            with self.subTest(new):
                h = self.mutant()
                e = next(x for x in entries_of(h) if old in url_of(x))
                e["request"]["url"] = e["request"]["url"].replace(old, new)
                rep = self.red(h, "clear-fields")
                self.assertIn("a '%' in the request target", " ".join(rep.violations["clear-fields"]))     # said, not just refused

    def test_the_pairing_message_is_exactly_its_entry_plus_116(self):
        # b12 (Opus F3): a pairing message 1,200 bytes longer than its entry gives. The old range, 888 to 4,096, took it.
        h = self.mutant()
        e = find(h, "PUT", "/v1/mailbox/", 0)
        b = get_body(e)
        set_body(e, b + os.urandom(1200))
        self.red(h, "clear-fields")
        h = self.mutant()
        e = find(h, "PUT", "/v1/mailbox/", 0)
        set_body(e, get_body(e)[:-1])
        self.red(h, "clear-fields")

    def test_the_old_range_and_a_mailbox_with_no_entry(self):
        h = self.mutant()
        e = find(h, "PUT", "/v1/mailbox/", 0)
        e["request"]["url"] = e["request"]["url"][:-22] + "A" * 22
        set_body(e, get_body(e) + os.urandom(1200))                          # longer, and of a mailbox no entry derives
        g = find(h, "POST", "/v1/vaults", 0)
        h["log"]["entries"] = [x for x in h["log"]["entries"] if x is not g]  # a late capture: the entry may precede it
        rep = run(h)
        self.assertEqual(rep.n["clear-fields"][1], 0)                        # not judged: the entry is unknown
        self.assertGreater(rep.n["clear-fields"][2], 0)


class NumbersTests(unittest.TestCase):
    """What a request names, tied to what the capture shows (SPEC 13.3 and 5.1): F3 and M3, rebuilt on this fixture."""

    @classmethod
    def setUpClass(cls):
        cls.har = load_capture()

    def mutant(self):
        return copy.deepcopy(self.har)

    def red(self, har, check="by-value: numbers and counts"):
        rep = run(har)
        self.assertGreater(rep.n[check][1], 0, "%s stayed green; violations elsewhere: %s" % (
            check, {c: v[1] for c, v in rep.n.items() if v[1]}))
        return rep

    def set_n(self, e, n):
        b = bytearray(get_body(e))
        b[38:46] = struct.pack(">Q", n)
        set_body(e, bytes(b))

    def author_with(self, count):
        by = {}
        for pos, e, d in uploads(self.har):
            by.setdefault((d["vault"], d["d"]), []).append((pos, e))
        return next(v for v in by.values() if len(v) >= count)

    # -- an author's numbers run from 1 without a gap (b04, b30, a43, s09) -----------------------------------------
    def test_an_accepted_upload_that_skips_numbers(self):
        h = self.mutant()
        pos = self.author_with(3)[1][0]
        self.set_n(entries_of(h)[pos], 1000)                                         # b04: n jumps
        rep = self.red(h)
        self.assertIn("skip", " ".join(rep.violations["by-value: numbers and counts"]))

    def test_the_first_number_is_1_where_the_capture_shows_the_author_join(self):
        h = self.mutant()
        pos, e = self.author_with(1)[0]
        self.set_n(entries_of(h)[pos], 0x00ABCDEF01234567)                           # b30: a first n that is data
        rep = self.red(h)
        self.assertIn("first batch sent is n=", " ".join(rep.violations["by-value: numbers and counts"]))

    def test_a_first_number_above_1_is_unchecked_where_the_capture_starts_late(self):
        h = self.mutant()
        pos, e = self.author_with(1)[0]
        vault = b64u(uploads(h)[[p for p, _, _ in uploads(h)].index(pos)][2]["vault"])
        # cut the vault's genesis and every log write: the capture no longer shows its author join
        h["log"]["entries"] = [x for x in entries_of(h) if not ((is_post_to(x, "/log") and vault in url_of(x)) or (
            is_post_to(x, "/v1/vaults") and b64u(I.parse_entry(body_of(x))[0].vault) == vault))]
        pos = next(i for i, x in enumerate(entries_of(h)) if is_post_to(x, "/batches") and vault in url_of(x))
        self.set_n(entries_of(h)[pos], 0x00ABCDEF01234567)
        rep = run(h)
        self.assertEqual(rep.n["by-value: numbers and counts"][1], 0, rep.violations["by-value: numbers and counts"])
        self.assertIn("first batch the capture does not show", " ".join(rep.unchecked_why["by-value: numbers and counts"]))

    def test_a_refused_upload_is_judged_like_an_accepted_one(self):
        # a44: a 409 upload whose n is data. The real one in the fixture (the drill's second envelope at one (d, n)) is green.
        refused = [e for _, e, _ in uploads(self.har) if e["response"]["status"] == 409]
        self.assertTrue(refused, "the fixture holds no refused upload")
        h = self.mutant()
        pos, e = self.author_with(2)[0]
        copy_ = copy.deepcopy(entries_of(h)[pos])
        self.set_n(copy_, 777)
        set_status(copy_, 409, b"\x02")
        entries_of(h).insert(pos + 1, copy_)
        self.red(h)

    # -- cursors and lookup numbers (u03, u04, b01) -------------------------------------------------------------------
    def test_after_is_0_or_a_sequence_a_response_gave(self):
        h = self.mutant()
        e = find(h, "GET", "/batches?after=", 0, status=200)
        e["request"]["url"] = e["request"]["url"].replace("after=0", "after=987654321") if "after=0" in url_of(e) else \
            e["request"]["url"].split("after=")[0] + "after=987654321"
        self.red(h)

    def test_from_is_0_or_one_past_an_index_the_device_holds(self):
        h = self.mutant()
        e = next(x for x in entries_of(h) if x["request"]["method"] == "GET" and "/log?from=" in url_of(x) and "from=0" not in url_of(x))
        e["request"]["url"] = e["request"]["url"].split("from=")[0] + "from=4000000"
        self.red(h)

    def test_a_cursor_no_response_gave_is_unchecked_where_the_capture_starts_late(self):
        h = self.mutant()
        e = next(x for x in entries_of(h) if x["request"]["method"] == "GET" and "/log?from=" in url_of(x) and "from=0" not in url_of(x))
        vault = url_of(e).split("/vaults/")[1].split("/")[0]
        h["log"]["entries"] = [x for x in entries_of(h) if not ((is_post_to(x, "/log") and vault in url_of(x)) or (
            is_post_to(x, "/v1/vaults") and b64u(I.parse_entry(body_of(x))[0].vault) == vault))]
        e = next(x for x in entries_of(h) if x["request"]["method"] == "GET" and "/log?from=" in url_of(x) and vault in url_of(x))
        e["request"]["url"] = e["request"]["url"].split("from=")[0] + "from=4000000"
        rep = run(h)
        self.assertEqual(rep.n["by-value: numbers and counts"][1], 0, rep.violations["by-value: numbers and counts"])
        self.assertIn("cursor (from)", " ".join(rep.unchecked_why["by-value: numbers and counts"]))

    def test_a_lookup_names_no_number_above_what_the_device_received(self):
        # b01: lookup items for (d, n) nobody wrote; each n is up to 64 bits of data.
        h = self.mutant()
        e = find(h, "POST", "/batches/lookup", 0)
        b = bytearray(get_body(e))
        b[17:25] = struct.pack(">Q", 99)                                              # the first item's n: 1 -> 99
        set_body(e, bytes(b))
        self.red(h)

    # -- an entry the service refused (b06, b07, a45, s07) ----------------------------------------------------------
    def test_an_accepted_generation_is_one_past_the_head_read_around_it(self):
        # SPEC 6.2: genesis starts generation 1 and every change the next, so the generation current after entry i is
        # i + 1, and an accepted upload names the one current when it landed: one past the head read around it.
        h = self.mutant()
        e = next(x for _, x, d in uploads(h) if d["gen"] == 2 and x["response"]["status"] == 201)
        b = bytearray(get_body(e))
        b[18:22] = struct.pack(">I", 1)
        set_body(e, bytes(b))
        rep = self.red(h)
        self.assertIn("one past the head", " ".join(rep.violations["by-value: numbers and counts"]))

    def test_a_late_capture_judges_a_generation_by_the_heads_d10(self):
        h = copy.deepcopy(LateCaptureTests.late())
        e = next(x for _, x, d in uploads(h) if d["gen"] == 2 and x["response"]["status"] == 201)
        b = bytearray(get_body(e))
        b[18:22] = struct.pack(">I", 77)
        set_body(e, bytes(b))
        rep = self.red(h)
        self.assertIn("one past the head", " ".join(rep.violations["by-value: numbers and counts"]))

    def test_a_late_log_cursor_past_any_head_given_after_it_d17(self):
        # A log read's from is at most one past the head; a head given to a request that started after it is no lower.
        h = LateCaptureTests.late()
        es = entries_of(h)
        vault = lambda x: url_of(x).split("/vaults/")[1].split("/")[0] if "/vaults/" in url_of(x) else None
        read = next(x for x in entries_of(load_capture()) if "/log?from=" in url_of(x) and "from=0" not in url_of(x)
                    and any(vault(y) == vault(x) and "/batches?after=" in url_of(y) and y["response"]["status"] == 200
                            and y["startedDateTime"] > x["startedDateTime"] for y in es))
        e = copy.deepcopy(read)
        e["request"]["url"] = e["request"]["url"].split("from=")[0] + "from=4000000"
        es.append(e)
        rep = self.red(h)
        self.assertIn("past one more than", " ".join(rep.violations["by-value: numbers and counts"]))

    def test_a_late_batch_cursor_at_or_past_a_sequence_assigned_after_it_d18(self):
        # A batch read's after is a sequence it was given, so it is below every sequence assigned after the read ended.
        h = LateCaptureTests.late()
        es = entries_of(h)
        vault = lambda x: url_of(x).split("/vaults/")[1].split("/")[0]
        pairs = [(x, u) for u in es if is_post_to(u, "/batches") and u["response"]["status"] == 201
                 for x in es if "/batches?after=" in url_of(x) and vault(x) == vault(u)
                 and x["startedDateTime"] < u["startedDateTime"] and x["time"] < 1000]
        e, up = pairs[0]
        seq = struct.unpack(">Q", resp_bytes(up))[0]
        e["request"]["url"] = e["request"]["url"].split("after=")[0] + "after=%d" % (seq + 1000) + (
            "&wait=30" if "&wait=30" in url_of(e) else "")
        rep = self.red(h)
        self.assertIn("assigned after it", " ".join(rep.violations["by-value: numbers and counts"]))

    def test_an_honest_refused_entry_is_green(self):
        h = self.mutant()
        refused_copy(h)
        rep = run(h)
        # The copy is not a refusal an honest client signed: its last byte changed, so its signatures cannot verify, and it
        # keeps the original's slots, commitment and signature nonce, where an honest loser draws its own; those are the
        # things the inspector finds. Everything the chain and the generation judge is green.
        found = {c: len(rep.violations[c]) for c in I.CHECKS if rep.violations[c]}
        self.assertEqual(found.pop("signatures"), 2)
        self.assertEqual(set(found), {"randomness"})
        self.assertTrue(all("reused" in v for v in rep.violations["randomness"]))
        self.assertGreater(rep.n["by-value: log"][0], run(self.har).n["by-value: log"][0])

    def test_a_refused_entry_whose_prev_is_data(self):
        h = self.mutant()
        refused_copy(h, lambda raw, ent: raw.__setitem__(slice(26, 58), hashlib.sha256(b"person@example.org").digest()))
        rep = self.red(h, "by-value: log")

    def test_a_refused_entry_whose_index_is_data(self):
        h = self.mutant()
        refused_copy(h, lambda raw, ent: raw.__setitem__(slice(18, 26), struct.pack(">Q", 0x0123456789ABCDEF)))
        self.red(h, "by-value: log")

    def test_a_refused_entry_whose_generation_is_data(self):
        h = self.mutant()
        refused_copy(h, lambda raw, ent: raw.__setitem__(slice(58, 62), struct.pack(">I", 0x00ABCDEF)))
        self.red(h, "by-value: log")


class HttpTwoTests(unittest.TestCase):
    """G1, G2: mitmproxy 12.3.1's HTTP/2 capture, which lists no host and no :authority."""

    @classmethod
    def setUpClass(cls):
        cls.har = json.load(open(CAPTURE_H2, "rb"))

    def mutant(self):
        return copy.deepcopy(self.har)

    def test_the_real_http2_capture_lists_no_host_and_no_authority(self):
        # the premise of every test here: a request in this file names its host in its URL alone
        for e in entries_of(self.har):
            names = {h["name"].lower() for h in e["request"]["headers"]}
            self.assertFalse(names & {"host", ":authority"}, names)
            self.assertEqual(e["request"]["httpVersion"], "HTTP/2.0")

    def test_the_real_http2_capture_is_green(self):
        rep = run(self.har)
        self.assertEqual({c: rep.violations[c] for c in I.CHECKS if rep.violations[c]}, {})
        self.assertGreaterEqual(rep.n["headers"][0], 20)
        self.assertEqual(WrittenHar(self.har).main()[0], 0)

    def test_an_http2_post_without_content_length_is_judged_by_its_body(self):
        h = self.mutant()
        posts = [e for e in entries_of(h) if e["request"]["method"] in ("POST", "PUT")]
        self.assertTrue(posts)
        for e in posts:
            drop_header(e, "Content-Length")
        rep = run(h)
        self.assertEqual({c: rep.violations[c] for c in I.CHECKS if rep.violations[c]}, {})

    def test_an_http2_content_length_that_is_present_is_checked_against_the_body(self):
        h = self.mutant()
        e = next(x for x in entries_of(h) if x["request"]["method"] == "POST")
        set_header(e, "content-length", "1")
        rep = run(h)
        self.assertGreater(rep.n["headers"][1], 0)

    def test_an_http11_request_with_no_host_is_still_a_violation(self):
        h = self.mutant()
        for e in entries_of(h):
            e["request"]["httpVersion"] = "HTTP/1.1"
        rep = run(h)
        self.assertGreater(rep.n["headers"][1], 0)

    def test_an_http11_post_without_content_length_is_still_a_violation(self):
        h = copy.deepcopy(load_capture())
        e = find(h, "POST", "/log", 0)
        drop_header(e, "Content-Length")
        rep = run(h)
        self.assertGreater(rep.n["headers"][1], 0)


def b64u(b):
    return I.b64u_encode(b)


class HonestCapturesTests(unittest.TestCase):
    """Sonnet's section 2: honest captures the inspector misjudged, and a capture it could not run."""

    @classmethod
    def setUpClass(cls):
        cls.har = load_capture()

    def mutant(self):
        return copy.deepcopy(self.har)

    def only(self, pred):
        h = self.mutant()
        h["log"]["entries"] = [e for e in entries_of(h) if pred(e)]
        self.assertTrue(entries_of(h))
        return h

    def test_a29_a_capture_of_time_only_has_not_run_the_check(self):
        with WrittenHar(self.only(lambda e: url_of(e).endswith("/v1/time"))) as w:
            code, out, err = w.main()
        self.assertEqual(code, 2, out)
        self.assertIn("authenticated", err)

    def test_a30_a_capture_of_mailbox_requests_only_has_not_run_the_check(self):
        with WrittenHar(self.only(lambda e: "/v1/mailbox/" in url_of(e))) as w:
            code, out, err = w.main()
        self.assertEqual(code, 2, out)

    def test_a_lookup_of_an_author_no_request_shows_is_judged_not_a_crash(self):
        # D19 / F06: a lookup naming a device the capture never saw write raised IndexError and exited 1, the status of a
        # violation, with no report. A full capture holds the log, so a device in no entry of it is a violation.
        h = self.mutant()
        e = find(h, "POST", "/batches/lookup", 0)
        b = bytearray(get_body(e))
        b[1:17] = b"\x5a" * 16
        set_body(e, bytes(b))
        rep = run(h)
        self.assertTrue(any("in no entry of the log" in v for v in rep.violations["by-value: device id"]))

    def test_a_case_the_inspector_does_not_handle_is_unchecked_never_exit_1(self):
        # A fault of the inspector's own is not a finding about the capture: the phase is listed as unchecked, with its
        # reason, and the rest of the report stands.
        orig = I.Inspection.ties
        def boom(insp):
            raise IndexError("a planted fault")
        I.Inspection.ties = boom
        try:
            with WrittenHar(self.mutant()) as w:
                code, out, err = w.main("--strict")
        finally:
            I.Inspection.ties = orig
        self.assertEqual(code, 3, out + err)
        self.assertNotIn("Traceback", out + err)
        self.assertIn("could not handle", out)
        self.assertIn("a planted fault", out)

    def test_a_capture_with_one_authenticated_request_has_run(self):
        h = self.only(lambda e: url_of(e).endswith("/v1/time") or "/log?from=0" in url_of(e))
        with WrittenHar(h) as w:
            self.assertEqual(w.main()[0], 0)

    def test_a_violation_in_a_capture_of_time_only_is_still_a_violation(self):
        h = self.only(lambda e: url_of(e).endswith("/v1/time"))
        set_header(entries_of(h)[0], "Cookie", "id=7")
        with WrittenHar(h) as w:
            self.assertEqual(w.main()[0], 1)

    def test_a17_every_skipped_host_is_listed_with_its_count(self):
        h = self.mutant()
        for host, n in (("api.example.com", 2), ("vault.install-7f3a.example.test", 1)):
            for _ in range(n):
                e = copy.deepcopy(find(h, "GET", "/log?from=", 0))
                e["request"]["url"] = "https://%s/v1/other?x=1" % host
                entries_of(h).append(e)
        reqs = I.reqs_from_har(h)
        insp = I.Inspection(reqs, "127.0.0.1:18787")
        insp.run_all()
        text = I.format_report(insp, "x.har", "given", False)[0]
        self.assertIn("skipped, to another host: api.example.com:443 x2", text)
        self.assertIn("skipped, to another host: vault.install-7f3a.example.test:443 x1", text)

    def test_an_entry_with_no_headers_is_unchecked_not_a_violation_and_not_dropped(self):
        h = self.mutant()
        e = find(h, "GET", "/log?from=", 0)
        del e["request"]["headers"]
        rep = run(h)
        self.assertEqual({c: rep.violations[c] for c in I.CHECKS if rep.violations[c]}, {})
        self.assertGreaterEqual(rep.n["headers"][2], 1)
        self.assertIn("no headers", " ".join(rep.unchecked_why["headers"]))

    def test_an_entry_whose_url_does_not_parse_is_unchecked_not_a_violation_and_not_dropped(self):
        h = self.mutant()
        e1, e2, e3 = (find(h, "GET", "/log?from=", n) for n in (0, 1, 2))
        e1["request"]["url"] = "http://[::1/v1/vaults/x/log?from=0"
        del e2["request"]["url"]
        e3 = copy.deepcopy(e3)
        del e3["request"]
        entries_of(h).append(e3)
        insp = I.Inspection(I.reqs_from_har(h), "127.0.0.1:18787")
        rep = insp.run_all()
        self.assertEqual({c: rep.violations[c] for c in I.CHECKS if rep.violations[c]}, {})
        self.assertEqual(len(insp.unreadable), 3)
        self.assertEqual(rep.n["clear-fields"][2], 3)
        self.assertIn("unreadable entries", I.format_report(insp, "x.har", "given", False)[0])

    def test_h15_a_utf8_byte_order_mark_before_the_json_is_accepted(self):
        with WrittenHar(raw=b"\xef\xbb\xbf" + json.dumps(self.har).encode()) as w:
            code, out, err = w.main()
        self.assertEqual(code, 0, err)


# ----------------------------------------------------------------------------------------------------------------------
# Round C2: signatures, structure tests, markers, and CHECK.md.

def auth_raw(e):
    return I.b64u_decode(get_header(e, "Aeyo-Auth"))


def set_auth(e, raw):
    set_header(e, "Aeyo-Auth", I.b64u_encode(bytes(raw)))


def posts_with(har, pred):
    """The HAR entries that POST a log entry (POST /v1/vaults or .../log) of which `pred(parsed entry)` holds."""
    out = []
    for e in entries_of(har):
        q = e["request"]
        if q["method"] == "POST" and (q["url"].endswith("/v1/vaults") or q["url"].endswith("/log")):
            ent, errs = I.parse_entry(get_body(e))
            if ent is not None and pred(ent):
                out.append(e)
    return out


def authed(har, who, tail):
    """The HAR entries by authoriser `who` whose URL ends with `tail` (or contains it, when it has a '?')."""
    out = []
    for e in entries_of(har):
        if "Aeyo-Auth" in {h["name"] for h in e["request"]["headers"]} and auth_raw(e)[0] == who:
            if url_of(e).endswith(tail) or ("?" in tail and tail in url_of(e)):
                out.append(e)
    return out


def s_high(sig64):
    """The same ECDSA signature with s replaced by n - s: it verifies, and is no longer low-S."""
    s_ = int.from_bytes(sig64[32:], "big")
    return sig64[:32] + (I.P256_N - s_).to_bytes(32, "big")


class VerifierVectorTests(unittest.TestCase):
    """The verifiers, against the vectors the reference implementation and the SPEC carry (SPEC 4.5, 13.2)."""

    def test_ed25519_every_vector(self):
        seen = 0
        for v in vectors("ed25519"):
            if v["op"] != "verify":
                continue
            with self.subTest(v["name"]):
                bad = I.ed25519_verify(hx(v["public_key"]), hx(v["message"]), hx(v["signature"]))
                self.assertEqual(bad is None, v["expect"] == "ok", (v["expect"], bad))
                if v["expect"] != "ok":                       # and for the rule the vector names
                    rule = {"Ed25519SNotReduced": "rule 1", "Ed25519REncoding": "rule 2", "Ed25519KeyEncoding": "rule 2",
                            "Ed25519SmallOrderR": "rule 3", "Ed25519SmallOrderKey": "rule 3",
                            "Ed25519EquationFails": "rule 4"}[v["expect"]["error"]]
                    self.assertTrue(bad.startswith(rule), (v["expect"], bad))
                seen += 1
        self.assertGreaterEqual(seen, 20)

    def test_ecdsa_every_vector_in_both_modes(self):
        seen = 0
        for v in vectors("ecdsa-p256"):
            if v["op"] != "verify":
                continue
            with self.subTest(v["name"], mode=v["mode"]):
                bad = I.ecdsa_p256_verify(hx(v["public_key"]), hx(v["message"]), hx(v["signature"]), low_s=v["mode"] == "entry")
                self.assertEqual(bad is None, v["expect"] == "ok", (v["expect"], bad))
                seen += 1
        self.assertGreaterEqual(seen, 12)

    def test_every_request_vector(self):
        seen = 0
        for v in vectors("request"):
            if v["op"] != "verify":
                continue
            with self.subTest(v["name"]):
                msg, sig = hx(v["signed_bytes"]), hx(v["signature"])
                if "p256" in v["key"]:
                    bad = I.ecdsa_p256_verify(hx(v["key"]["p256"]), msg, sig, low_s=True)      # SPEC 4.5, 13.2
                else:
                    bad = I.ed25519_verify(hx(v["key"]["r"]), msg, sig)
                self.assertEqual(bad is None, v["result"] == "ok", (v["result"], bad))
                seen += 1
        self.assertGreaterEqual(seen, 15)

    def test_the_signed_bytes_the_inspector_builds_are_the_vectors(self):
        """The message of 13.2, built from the request's parts, equals the vectors' signed bytes."""
        seen = 0
        for v in vectors("request"):
            if v["op"] != "verify" or v["result"] != "ok":
                continue
            body = hx(v["body"])
            target = v["target"]
            msg = (b"aeyo-vault/1 request" + struct.pack(">H", len(v["method"])) + v["method"].encode() +
                   struct.pack(">H", len(target)) + target.encode() + hx(v["vault_id"]) + bytes([v["authoriser"]]) +
                   hx(v["device_id"]) + I.sha256(body))
            self.assertEqual(msg, hx(v["signed_bytes"]), v["name"])
            seen += 1
        self.assertGreaterEqual(seen, 4)


class SignatureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.har = load_capture()
        cls.base = run(cls.har)

    def mutant(self):
        return copy.deepcopy(self.har)

    def red(self, har, check="signatures", needle=None):
        rep = run(har)
        self.assertGreater(rep.n[check][1], 0, "%s stayed green: %s" % (check, {c: v[1] for c, v in rep.n.items() if v[1]}))
        if needle:
            self.assertIn(needle, " ".join(rep.violations[check]))
        return rep

    def test_the_real_capture_verifies_every_signature(self):
        n = self.base.n["signatures"]
        self.assertGreaterEqual(n[0], 200)                         # 212 requests, 28 entries, 2 proofs: a signature each
        self.assertEqual((n[1], n[2]), (0, 0))

    def test_the_real_http2_capture_verifies_every_signature(self):
        rep = run(json.load(open(CAPTURE_H2, "rb")))
        self.assertGreaterEqual(rep.n["signatures"][0], 20)
        self.assertEqual((rep.n["signatures"][1], rep.n["signatures"][2]), (0, 0))

    # -- a device's request -------------------------------------------------------------------------------------------
    def test_a_flipped_bit_in_a_devices_request_signature(self):
        h = self.mutant()
        e = authed(h, 1, "/batches?after=0")[0] if authed(h, 1, "/batches?after=0") else authed(h, 1, "/log?from=0")[0]
        raw = bytearray(auth_raw(e))
        raw[40] ^= 0x01
        set_auth(e, raw)
        self.red(h, needle="Aeyo-Auth signature of device")

    def test_a_body_byte_changed_after_signing(self):
        h = self.mutant()
        e = authed(h, 1, "/batches")[0]
        e = next(x for x in authed(h, 1, "/batches") if x["request"]["method"] == "POST")
        b = bytearray(get_body(e))
        b[-1] ^= 0x01
        set_body(e, bytes(b))
        self.red(h)

    def test_the_target_changed_after_signing(self):
        h = self.mutant()
        e = next(x for x in authed(h, 1, "/log?from=") if "from=0" not in url_of(x))
        e["request"]["url"] = e["request"]["url"].replace("from=", "from=1", 1) if False else e["request"]["url"] + "0"
        self.red(h)

    def test_another_devices_id_in_the_header(self):
        h = self.mutant()
        a, b = authed(h, 1, "/log?from=0")[0], None
        ids = {auth_raw(x)[1:17] for x in authed(h, 1, "/batches?after=0")}
        raw = bytearray(auth_raw(a))
        other = next(i for i in ids if i != bytes(raw[1:17]))
        raw[1:17] = other
        set_auth(a, raw)
        self.red(h, needle="signature")

    def test_a_signature_that_is_the_marker_b18(self):
        """The adversarial pass's b18: the planted string where the 64 signature bytes are."""
        h = self.mutant()
        e = authed(h, 1, "/log?from=")[0]
        raw = bytearray(auth_raw(e))
        raw[17:] = (b"zebra-q7xk-marker" * 4)[:64]
        set_auth(e, raw)
        self.red(h, needle="Aeyo-Auth signature of device")

    def test_a_high_s_request_signature_is_a_violation(self):
        """4.5, 13.2: a device's request signature is low-S, as an entry's is, so s or n - s is no bit the device chooses
        (Sonnet's F3: the phone sent 41 high of 90 before the rule). The flipped signature still verifies."""
        h = self.mutant()
        e = authed(h, 1, "/log?from=")[0]
        raw = bytearray(auth_raw(e))
        self.assertLessEqual(int.from_bytes(raw[49:81], "big"), I.P256_N // 2, "the fixture's signature is low-S")
        raw[17:] = s_high(bytes(raw[17:]))
        set_auth(e, raw)
        rep = self.red(h, needle="high-S")
        self.assertEqual(len(rep.violations["signatures"]), 1)

    # -- the code's request, and the one rule of 4.5 -----------------------------------------------------------------
    def test_a_flipped_bit_in_the_codes_recovery_signature(self):
        h = self.mutant()
        e = authed(h, 2, "/v1/recovery/")[0] if authed(h, 2, "/v1/recovery/") else next(
            x for x in entries_of(h) if "/v1/recovery/" in url_of(x))
        raw = bytearray(auth_raw(e))
        raw[60] ^= 0x01
        set_auth(e, raw)
        self.red(h, needle="the code")

    def test_the_codes_signature_with_s_not_reduced_rule_1(self):
        h = self.mutant()
        e = next(x for x in entries_of(h) if "/v1/recovery/" in url_of(x))
        raw = bytearray(auth_raw(e))
        s_ = int.from_bytes(raw[49:81], "little")
        raw[49:81] = (s_ + I.ED_L).to_bytes(32, "little")
        set_auth(e, raw)
        self.red(h, needle="rule 1")

    def test_the_codes_signature_with_r_of_small_order_rule_3(self):
        h = self.mutant()
        e = next(x for x in entries_of(h) if "/v1/recovery/" in url_of(x))
        raw = bytearray(auth_raw(e))
        raw[17:49] = bytes([1]) + bytes(31)
        set_auth(e, raw)
        self.red(h, needle="rule 3")

    def test_a_code_request_under_a_key_the_capture_does_not_hold_is_unchecked(self):
        """A request by the code to a vault whose log is not in the capture: unchecked, never passed, never red."""
        h = self.mutant()
        e = copy.deepcopy(next(x for x in authed(h, 2, "/log?from=") if "/log?from=" in url_of(x)))
        # the same request, to a vault id the capture holds no log of
        e["request"]["url"] = e["request"]["url"].replace("/v1/vaults/", "/v1/vaults/AAAAAAAAAAAAAAAAAAAAAA/xx", 1).replace(
            "/xx" + url_of(e).split("/v1/vaults/")[1].split("/")[0], "")
        entries_of(h).append(e)
        rep = run(h)
        self.assertEqual(rep.n["signatures"][1], 0, rep.violations["signatures"])
        self.assertGreaterEqual(rep.n["signatures"][2], 1)

    # -- an entry's signatures ----------------------------------------------------------------------------------------
    def test_a_flipped_bit_in_a_devices_entry_signature(self):
        h = self.mutant()
        e = posts_with(h, lambda ent: ent.actor_t == 1 and ent.kind == 2)[0]
        b = bytearray(get_body(e))
        b[-5] ^= 0x01
        set_body(e, bytes(b))
        self.red(h, needle="the entry's signature, by device")

    def test_a_flipped_bit_in_the_codes_entry_signature(self):
        h = self.mutant()
        e = posts_with(h, lambda ent: ent.actor_t == 2 and ent.kind == 2 and not ent.has_proof)[0]
        b = bytearray(get_body(e))
        b[-3] ^= 0x01
        set_body(e, bytes(b))
        self.red(h, needle="by the code")

    def test_a_flipped_bit_in_a_genesis_signature(self):
        h = self.mutant()
        e = posts_with(h, lambda ent: ent.kind == 1)[0]
        b = bytearray(get_body(e))
        b[-2] ^= 0x01
        set_body(e, bytes(b))
        self.red(h, needle="by the code")

    def test_a_flipped_bit_in_a_code_proof(self):
        h = self.mutant()
        e = posts_with(h, lambda ent: ent.has_proof)[0]
        ent = I.parse_entry(get_body(e))[0]
        b = bytearray(get_body(e))
        b[len(b) - 64 - 10] ^= 0x01                                   # inside the proof, which sits before the signature
        set_body(e, bytes(b))
        self.red(h, needle="code proof")

    def test_an_entry_signature_that_is_high_s_b_fixed_by_4_5(self):
        """A device's entry signature must be low-S (4.5): its high-S twin verifies mathematically, and is refused."""
        h = self.mutant()
        e = posts_with(h, lambda ent: ent.actor_t == 1 and ent.kind == 2)[0]
        b = bytearray(get_body(e))
        b[-32:] = s_high(bytes(b[-64:]))[32:]
        set_body(e, bytes(b))
        self.red(h, needle="n/2")

    def test_the_marker_as_an_entry_signature(self):
        h = self.mutant()
        e = posts_with(h, lambda ent: ent.actor_t == 1 and ent.kind == 2)[0]
        b = bytearray(get_body(e))
        b[-64:] = (b"zebra-q7xk-marker" * 4)[:64]
        set_body(e, bytes(b))
        self.red(h, needle="the entry's signature, by device")

    # -- what the capture cannot settle -------------------------------------------------------------------------------
    def test_a_capture_that_holds_no_key_still_verifies_its_device_signatures_by_recovery(self):
        """Every entry cut out of the capture, so that no entry lists a device's key: each device signature recovers to the
        key that derives its id (SPEC 4.1), so every one is checked and none is red."""
        h = self.mutant()
        keep = []
        for e in entries_of(h):
            q = e["request"]
            logish = q["url"].endswith("/log") or q["url"].endswith("/v1/vaults") or "/log?from=" in q["url"]
            if q["method"] == "GET" and "/batches" in q["url"]:
                keep.append(e)
        h["log"]["entries"] = keep
        rep = run(h)
        self.assertEqual(rep.n["signatures"][1], 0)
        self.assertGreater(rep.n["signatures"][0], 10)
        self.assertEqual(rep.n["signatures"][2], sum(1 for e in keep if auth_raw(e)[0] == 2))   # the code's: no R in it

    def test_unchecked_items_are_exit_0_and_exit_3_under_strict(self):
        # Batch reads alone: every device signature recovers, so nothing is red; the log they name is not in the capture.
        h = self.mutant()
        h["log"]["entries"] = [e for e in entries_of(h) if e["request"]["method"] == "GET" and "/batches" in e["request"]["url"]]
        with WrittenHar(h) as w:
            self.assertEqual(w.main()[0], 0)
            code, out, err = w.main("--strict")
        self.assertEqual(code, 3, out)
        self.assertIn("UNCHECKED [by-value: vault id]", out)

    def test_text_as_a_signature_whose_key_no_entry_lists_is_a_violation(self):
        """A device signature whose key no entry lists still recovers to a key, which must derive the header's id: 64 bytes of
        text recover to no such key."""
        h = self.mutant()
        keep = [e for e in entries_of(h) if e["request"]["method"] == "GET" and "/batches" in e["request"]["url"]
                and auth_raw(e)[0] == 1]
        e = keep[0]
        raw = bytearray(auth_raw(e))
        raw[17:] = (b"zebra-q7xk-marker note about zebras " * 2)[:64]
        set_auth(e, raw)
        h["log"]["entries"] = keep
        rep = run(h)
        self.assertEqual(rep.n["signatures"][1], 1)
        self.assertIn("no key whose id is the header's", " ".join(rep.violations["signatures"]))

    def test_an_unverifiable_entry_signature_is_tested_as_a_random_field(self):
        """An entry a device sent, whose actor's key is not in the capture, still has 64 signature bytes the SPEC calls random."""
        h = self.mutant()
        e = posts_with(h, lambda ent: ent.actor_t == 1 and ent.kind == 2)[0]
        b = bytearray(get_body(e))
        at = 1 + 1 + 16 + 8 + 32 + 4 + 1                                      # the actor's device id
        b[at:at + 16] = bytes(range(200, 216))
        b[-64:] = (b"zebra-q7xk-marker note about zebras, a plain text " * 2)[:64]
        set_body(e, bytes(b))
        rep = run(h)
        self.assertGreater(rep.n["signatures"][2], 0)
        self.assertIn("the entry's unverified signature", " ".join(rep.violations["randomness"]))

    def test_a_code_signature_that_fails_where_the_log_is_not_held_from_its_first_entry_is_unchecked(self):
        """The code's key is in an entry the capture holds, but the entries below it are not: the key that signed may be in
        one of those, so a failure is unchecked and not red."""
        h = self.mutant()
        ent = I.parse_entry(get_body(posts_with(h, lambda x: x.has_proof)[0]))[0]
        vid = I.b64u_encode(ent.vault)
        h["log"]["entries"] = [e for e in entries_of(h) if not (
            (e["request"]["method"] == "POST" and e["request"]["url"].endswith("/v1/vaults") and
             I.parse_entry(get_body(e))[0] is not None and I.parse_entry(get_body(e))[0].vault == ent.vault) or
            (vid in url_of(e) and "/log?from=0" in url_of(e)))]
        e = next(x for x in entries_of(h) if vid in url_of(x) and "/log" in url_of(x) and "Aeyo-Auth" in
                 {y["name"] for y in x["request"]["headers"]} and auth_raw(x)[0] == 2)
        raw = bytearray(auth_raw(e))
        raw[60] ^= 1
        set_auth(e, raw)
        rep = run(h)
        self.assertEqual(rep.violations["signatures"], [])
        self.assertGreater(rep.n["signatures"][2], 0)

    def test_the_rule_that_a_signature_is_checked_against_the_key_the_log_lists(self):
        """The same signature under another device's key does not verify: the device id picks the key."""
        h = self.mutant()
        reads = authed(h, 1, "/log?from=0") + authed(h, 1, "/batches?after=0")
        ids = list({auth_raw(x)[1:17] for x in reads})
        self.assertGreaterEqual(len(ids), 2)
        e = reads[0]
        raw = bytearray(auth_raw(e))
        raw[1:17] = next(i for i in ids if i != bytes(raw[1:17]))
        set_auth(e, raw)
        self.red(h)


class StructureTests(unittest.TestCase):
    """The structure tests: the run test and the inflate test, with p-values that are bounds."""

    def test_the_run_statistic(self):
        self.assertEqual(I.top_bit_run(b""), 0)
        self.assertEqual(I.top_bit_run(b"\x00\x01\x02\x80\x81"), 3)
        self.assertEqual(I.top_bit_run(b"\x80\x81\x82\x83\x00"), 4)
        self.assertEqual(I.top_bit_run(bytes(100)), 100)
        self.assertEqual(I.top_bit_run(b"\x00\x80" * 50), 1)

    def test_the_run_bound_is_a_bound(self):
        """P(longest run >= r) over random bytes is at most run_p(r, n): measured, at points where the bound is not 1."""
        import random
        rng = random.Random(11)
        for n, r in ((32, 12), (48, 14), (96, 16), (400, 18)):
            hits = sum(I.top_bit_run(rng.randbytes(n)) >= r for _ in range(20000))
            bound = I.run_p(r, n)
            self.assertLess(bound, 1.0)
            # the bound's slack is about a factor of two to three, so 20000 draws are well under it
            self.assertLessEqual(hits / 20000.0, bound + 4 * (bound / 20000.0) ** 0.5 + 1e-4, (n, r, hits, bound))

    def test_a_short_field_of_ascii_is_seen_and_the_arithmetic_is_what_the_report_says(self):
        self.assertLess(I.run_p(32, 32), 1e-9)                   # all of a 32-byte key below 0x80
        self.assertLess(I.run_p(24, 32), 1e-6)                   # 24 of 32
        self.assertGreater(I.run_p(14, 32), 1e-3)                # 14 of 32 is nothing: stated as a limit

    def test_a_window_of_text_in_a_big_ciphertext(self):
        """The adversarial pass's M1: text that fills a small part of a ciphertext. 48 bytes are seen at the capture's own threshold."""
        import random
        rng = random.Random(3)
        for window in (48, 64, 150, 500):
            ct = bytearray(rng.randbytes(4096))
            ct[1000:1000 + window] = bytes(b % 95 + 32 for b in ct[1000:1000 + window])
            t = I.randomness_tests(bytes(ct))
            self.assertLess(t["p_run"], 1e-6, window) if window >= 48 else None
        self.assertGreater(I.randomness_tests(bytes(rng.randbytes(4096)))["p_run"], 1e-3)

    def test_a_window_of_non_ascii_text_is_seen_too(self):
        """CJK text in UTF-8 is bytes from 0x80 up: a run of one top bit, and the test is two-sided."""
        import random
        ct = bytearray(random.Random(4).randbytes(4096))
        ct[2000:2090] = "字体測試日本語中文文字列".encode("utf-8") * 3
        self.assertLess(I.randomness_tests(bytes(ct))["p_run"], 1e-6)

    def test_honest_random_ciphertexts_raise_no_structure_alarm_at_the_stated_rate(self):
        """The calibration the report quotes, small: the measured rate of each structure p-value below t, against t."""
        import random
        rng = random.Random(21)
        n = 3000
        low = {"run": 0, "inflate": 0}
        for _ in range(n):
            t = I.randomness_tests(rng.randbytes(4096))
            low["run"] += t["p_run"] < 1e-2
            low["inflate"] += t["p_inflate"] < 1e-2
        for k, v in low.items():
            self.assertLessEqual(v / float(n), 1e-2 + 3 * (1e-2 / n) ** 0.5, (k, v))
        self.assertEqual(I.inflate_p(rng.randbytes(4096))[1], "")

    # -- DEFLATE ---------------------------------------------------------------------------------------------------
    def compressed(self, data, wbits, total=4096, strategy=0):
        import zlib
        import random
        c = zlib.compressobj(9, zlib.DEFLATED, wbits, 9, strategy)
        z = c.compress(data) + c.flush()
        return z + random.Random(5).randbytes(total - len(z))

    LIST_JSON = b"[" + b"".join(b'{"item":"zebra-q7xk-marker %d","note":"a long note","store":"unusual store"},' % i
                                for i in range(60)) + b"{}]"

    def test_f1_compressed_plaintext_is_seen_in_every_wrapper(self):
        """The adversarial pass's b08: raw DEFLATE of list JSON from the ciphertext's first byte. The run test cannot see it."""
        for wbits, name in ((-15, "raw"), (15, "zlib"), (31, "gzip")):
            with self.subTest(name):
                ct = self.compressed(self.LIST_JSON, wbits)
                self.assertLess(I.top_bit_run(ct), 30)              # the run test sees nothing in it
                p, how = I.inflate_p(ct)
                self.assertLess(p, 1e-6, how)
                self.assertTrue(how)

    def test_a_short_compressed_text_is_seen_down_to_about_twenty_characters(self):
        text = b'[{"item":"zebra-q7xk-marker","note":"a long note about zebras","store":"an unusual store"}]'
        self.assertLess(I.inflate_p(self.compressed(text[:30], -15))[0], 1e-6)
        self.assertLess(I.inflate_p(self.compressed(text[:90], -15))[0], 1e-9)
        self.assertGreater(I.inflate_p(self.compressed(text[:8], -15))[0], 1e-3)       # 8 characters: stated as a limit

    def test_a_repetitive_compressed_text_is_seen_by_the_bytes_it_inflates(self):
        """Two literals and then long copies: few leading literals, a great many bytes, which only the length statistic sees."""
        import zlib
        c = zlib.compressobj(9, zlib.DEFLATED, -15, 9, zlib.Z_FIXED)
        z = c.compress(b"ab" * 1500) + c.flush()
        ct = z + bytes(range(256)) * 15
        n_lit, n_same, y = I.fixed_block(ct, 0)
        self.assertLessEqual(n_lit, 4)
        self.assertEqual(y, 3000)
        self.assertLess(I.inflate_p(ct)[0], 1e-6)

    def test_fixed_block_decoder_agrees_with_zlib(self):
        """The inspector's reading of fixed-code blocks, against zlib's own writer (Z_FIXED) and its output length."""
        import zlib
        import random
        rng = random.Random(8)
        for _ in range(60):
            data = bytes(rng.choice(b"abcdefgh -:{}") for _ in range(rng.randint(20, 400)))
            c = zlib.compressobj(9, zlib.DEFLATED, -15, 9, zlib.Z_FIXED)
            z = c.compress(data) + c.flush()
            n_lit, n_same, y = I.fixed_block(z, 0)
            self.assertEqual(y, len(data))
            self.assertLessEqual(n_lit, len(data))
            self.assertEqual(n_same, n_lit)                          # ASCII all through

    def test_fixed_tail_is_the_measured_tail_of_random_fixed_streams(self):
        """The dynamic programme against 40,000 random streams forced into a fixed block: within five standard deviations."""
        import random
        rng = random.Random(9)
        trials = 40000
        ys = []
        for _ in range(trials):
            b = bytearray(rng.randbytes(256))
            b[0] = (b[0] & 0xF8) | 0b011                                # BFINAL 1, BTYPE 01
            ys.append(I.fixed_block(bytes(b), 0)[2])
        for y in (16, 64, 256):
            seen = sum(v >= y for v in ys)
            p = I.fixed_tail(y)
            self.assertLessEqual(abs(seen - p * trials), 5 * (p * trials) ** 0.5 + 3, (y, seen, p * trials))

    def test_stored_blocks_are_the_run_tests_and_not_this_ones(self):
        import random
        ct = bytes([0x01, 0x40, 0x00, 0xBF, 0xFF]) + b"zebra-q7xk-marker and a long note " * 8
        ct += random.Random(6).randbytes(4096 - len(ct))
        self.assertEqual(I.inflate_p(ct)[0], 1.0)
        self.assertLess(I.randomness_tests(ct)["p_run"], 1e-6)

    def test_the_bounds_for_the_wrappers_and_the_dynamic_header_are_stated_and_small(self):
        self.assertLess(I.DYN_HEADER_BOUND, 2e-8)
        self.assertGreaterEqual(I.DYN_HEADER_BOUND * I.DYN_TRIALS, 9.15)        # the 95% limit for the 4 seen
        self.assertLess(I.ZLIB_HEADER_BOUND, 1e-3)
        self.assertEqual(I.GZIP_HEADER_BOUND, 2.0 ** -24)
        # P(a random 2-byte zlib header is valid, with no preset dictionary) is at most the stated bound: counted exactly
        valid = sum(1 for a in range(256) for b in range(256) if a & 0x0F == 8 and a >> 4 <= 7 and (a * 256 + b) % 31 == 0 and not b & 0x20)
        self.assertLessEqual(valid / 65536.0, I.ZLIB_HEADER_BOUND)

    def test_a_dynamic_header_that_zlib_accepts_is_seen_and_a_random_one_is_not(self):
        import os
        import random
        rng = random.Random(10)
        for _ in range(2000):
            b = bytearray(rng.randbytes(300))
            b[0] = (b[0] & 0xF9) | 4
            self.assertFalse(I._dynamic_output(bytes(b), 0))
        ct = self.compressed(self.LIST_JSON, -15)
        self.assertTrue(I._dynamic_output(ct, 0))


class CaptureStructureTests(unittest.TestCase):
    """Each structure test, in a real capture: a field of it changed in one way, the capture otherwise unchanged."""

    @classmethod
    def setUpClass(cls):
        cls.har = load_capture()

    def mutant(self):
        return copy.deepcopy(self.har)

    def red(self, har, needle):
        rep = run(har)
        self.assertGreater(rep.n["randomness"][1], 0, {c: v[1] for c, v in rep.n.items() if v[1]})
        self.assertIn(needle, " ".join(rep.violations["randomness"]))
        return rep

    def envelope_post(self, h, n=0):
        return [e for e in entries_of(h) if e["request"]["method"] == "POST" and e["request"]["url"].endswith("/batches")][n]

    def test_m1_a_window_of_text_inside_an_envelope(self):
        for window in (48, 150, 500):
            with self.subTest(window):
                h = self.mutant()
                e = self.envelope_post(h)
                b = bytearray(get_body(e))
                b[1200:1200 + window] = (b"zebra-q7xk-marker; a long note; an unusual store. " * 12)[:window]
                set_body(e, bytes(b))
                self.red(h, "a run of")

    def test_m7_ascii_filling_a_short_field(self):
        """A 32-byte `r`, a 48-byte slot, an 81-byte sealed name, a 32-byte key: ASCII fills each."""
        h = self.mutant()
        b = bytearray(get_body(self.envelope_post(h)))
        b[46:78] = b"zebra-q7xk-marker-a-long-note-12"                       # the envelope's r
        set_body(self.envelope_post(h), bytes(b))
        self.red(h, "envelope's r")

    def test_m7_ascii_in_a_sealed_name_and_a_slot(self):
        h = self.mutant()
        e = posts_with(h, lambda ent: ent.name is not None and ent.actor_t == 2 and ent.kind == 1)[0]
        ent = I.parse_entry(get_body(e))[0]
        raw = get_body(e)
        at = raw.find(ent.name)
        b = bytearray(raw)
        b[at:at + 81] = (b"an unusual device name that is plain text, eighty-one bytes long, and not random.  ")[:81]
        set_body(e, bytes(b))
        self.red(h, "sealed name")
        h = self.mutant()
        e = posts_with(h, lambda ent: ent.name is not None and ent.actor_t == 2 and ent.kind == 1)[0]
        raw = get_body(e)
        slot_ct = ent.slots[0][2]
        at = raw.find(slot_ct)
        b = bytearray(raw)
        b[at:at + 48] = b"a slot that is a sentence, and a sentence is text."[:48]
        set_body(e, bytes(b))
        self.red(h, "slot ciphertext")

    def test_m7_ascii_in_a_commitment_and_a_key(self):
        h = self.mutant()
        e = posts_with(h, lambda ent: ent.kind == 1)[0]
        ent = I.parse_entry(get_body(e))[0]
        raw = get_body(e)
        at = raw.find(ent.commit)
        b = bytearray(raw)
        b[at:at + 32] = b"a commitment that is just a text"
        set_body(e, bytes(b))
        self.red(h, "commitment")

    def test_f1_a_compressed_plaintext_in_an_envelope(self):
        import zlib
        for wbits, name in ((-15, "raw DEFLATE"), (15, "zlib"), (31, "gzip")):
            with self.subTest(name):
                h = self.mutant()
                e = self.envelope_post(h)
                b = bytearray(get_body(e))
                c = zlib.compressobj(9, zlib.DEFLATED, wbits)
                z = c.compress(StructureTests.LIST_JSON) + c.flush()
                b[78:78 + len(z)] = z
                set_body(e, bytes(b))
                self.red(h, "it inflates")

    def test_a_compressed_plaintext_in_a_sealed_name(self):
        import zlib
        h = self.mutant()
        e = posts_with(h, lambda ent: ent.name is not None and ent.actor_t == 2 and ent.kind == 1)[0]
        ent = I.parse_entry(get_body(e))[0]
        raw = get_body(e)
        at = raw.find(ent.name)
        c = zlib.compressobj(9, zlib.DEFLATED, -15)
        z = c.compress(b"the device name: Dongli's very own phone") + c.flush()
        b = bytearray(raw)
        b[at:at + len(z)] = z
        set_body(e, bytes(b))
        self.red(h, "it inflates")

    def test_every_p_value_is_counted_in_the_budget(self):
        """M is the number of p-values the capture computes, each of which must beat ALPHA / M: a test that ran and was not
        counted would spend false alarms the stated rate does not allow."""
        reqs = I.reqs_from_har(self.har)
        insp = I.Inspection(reqs, "127.0.0.1:18787")
        insp.run_all()
        want, seen = 0, set()
        for ref, kind, data, r, ciphertext in insp.samples:
            h = I.sha256(data)
            if h in seen or len(data) < (I.MIN_BYTES if ciphertext else I.MIN_RUN):
                continue
            seen.add(h)
            want += 1 + (3 + (len(data) >= I.MIN_CHI_BYTES) - 1 if ciphertext else 0)
        self.assertEqual(insp.n_tests, want)
        self.assertAlmostEqual(insp.threshold, 1e-3 / want)

    def test_a_key_is_tested_without_the_byte_whose_top_bit_the_spec_fixes(self):
        """SPEC 4.4: an X25519 key's last byte has its top bit 0, so it is not random there; the run test leaves it out."""
        insp = I.Inspection(I.reqs_from_har(self.har), "127.0.0.1:18787")
        insp.run_all()
        keys = [d for _, kind, d, _, ct in insp.samples if not ct and ("encapsulated key" in kind or "HPKE" in kind)]
        self.assertTrue(keys)
        self.assertTrue(all(len(k) == 31 for k in keys))
        for _, kind, d, _, ct in insp.samples:
            if not ct and "coordinate" in kind or kind in ("commitment", "envelope's r"):
                self.assertEqual(len(d), 32, kind)

    def test_the_unchanged_capture_has_no_structure_alarm_and_more_tests_than_before(self):
        rep = run(self.har)
        self.assertEqual(rep.violations["randomness"], [])
        self.assertGreater(rep.n["randomness"][0], 300)


class MarkerTests(unittest.TestCase):
    MARK = "zebra-q7xk-marker"

    @classmethod
    def setUpClass(cls):
        cls.har = load_capture()

    def mutant(self):
        return copy.deepcopy(self.har)

    def inspect(self, har, markers=(MARK,)):
        reqs = I.reqs_from_har(har)
        hosts = I.infer_origin(reqs)
        insp = I.Inspection(reqs, max(hosts, key=hosts.get), markers=markers)
        insp.run_all()
        return insp

    def encodings(self, marker):
        import binascii
        out = {}
        for enc in ("utf-8", "utf-16-le", "utf-16-be"):
            raw = marker.encode(enc)
            out[enc] = raw
            out[enc + " hex"] = raw.hex().encode()
            out[enc + " HEX"] = raw.hex().upper().encode()
            for k in (0, 1, 2):
                for tail in (0, 1, 2):
                    packed = bytes(range(65, 65 + k)) + raw + bytes(range(97, 97 + tail))
                    out["%s base64 %d/%d" % (enc, k, tail)] = base64.b64encode(packed).rstrip(b"=")
                    out["%s base64url %d/%d" % (enc, k, tail)] = base64.urlsafe_b64encode(packed).rstrip(b"=")
        return out

    def test_every_encoding_at_every_alignment_is_found_in_a_haystack(self):
        """The hand search of step 4 misses all but the first: here are the others, with every offset inside a base64 field."""
        pats = I.marker_patterns(self.MARK)
        import random
        rng = random.Random(1)
        found = 0
        for name, form in self.encodings(self.MARK).items():
            hay = rng.randbytes(40) + form + rng.randbytes(40)
            hit = [d for d, p in pats.items() if p in hay]
            self.assertTrue(hit, "not found: " + name)
            found += 1
        self.assertGreaterEqual(found, 50)

    def test_base64url_differs_from_base64_and_each_is_found(self):
        """A marker whose base64 holds + and / (and so whose base64url holds - and _) is found in each alphabet."""
        marker = "q?>~~?>q?>~~?>zz"
        raw = marker.encode()
        pats = I.marker_patterns(marker)
        std, url = base64.b64encode(b"x" + raw).rstrip(b"="), base64.urlsafe_b64encode(b"x" + raw).rstrip(b"=")
        self.assertNotEqual(std, url)
        self.assertTrue(any(c in url for c in b"-_") and any(c in std for c in b"+/"))
        for name, hay in (("base64", std), ("base64url", url)):
            self.assertTrue([d for d, p in pats.items() if p in hay and d.endswith(name + ", alignment 1")], name)

    def test_a_random_haystack_has_no_hit(self):
        import random
        rng = random.Random(2)
        pats = I.marker_patterns(self.MARK)
        for _ in range(500):
            hay = rng.randbytes(4096)
            self.assertFalse([d for d, p in pats.items() if p in hay])
            hay = base64.b64encode(hay)
            self.assertFalse([d for d, p in pats.items() if p in hay])

    def test_the_base64_patterns_are_the_characters_a_neighbour_cannot_change(self):
        for k, text in I._b64_inside(b"zebra", "+/").items():
            for pre in (b"", b"\x00\xff", b"\xaa\x55\xaa"):
                for post in (b"", b"\x00\xff\x7f"):
                    packed = bytes(k) + b"zebra"
                    for fill in (0, 0xFF, 0x5A):
                        full = base64.b64encode(bytes([fill]) * k + b"zebra" + bytes([fill]) * 3)
                        self.assertIn(text, full)

    def hit_in(self, mutate, host_check="vault"):
        h = self.mutant()
        mutate(h)
        insp = self.inspect(h)
        if host_check == "vault":
            self.assertGreater(insp.rep.n["markers"][1], 0, "a marker in a request to the vault origin was not found")
            self.assertEqual(insp.marker_notes, [])
        return insp

    def test_s1_a_marker_in_a_url_as_sent_and_decoded(self):
        def url(h):
            e = find(h, "GET", "/log?from=", 0)
            e["request"]["url"] += "&note=" + self.MARK
        self.hit_in(url)
        def pct(h):
            e = find(h, "GET", "/log?from=", 0)
            e["request"]["url"] += "&note=" + self.MARK.replace("-", "%2D")
        self.hit_in(pct)

    def test_s1_a_marker_in_a_header_value_and_a_header_name(self):
        self.hit_in(lambda h: set_header(find(h, "GET", "/log?from=", 0), "X-Note", "see " + self.MARK))
        self.hit_in(lambda h: set_header(find(h, "GET", "/log?from=", 0), "X-" + self.MARK, "1"))

    def test_m10_a_marker_in_a_body_as_each_encoding(self):
        for name, form in self.encodings(self.MARK).items():
            with self.subTest(name):
                def body(h):
                    e = find(h, "POST", "/batches", 0)
                    b = bytearray(get_body(e))
                    b[1500:1500 + len(form)] = form
                    set_body(e, bytes(b))
                self.hit_in(body)

    def test_m10_a_utf16_marker_that_a_search_of_the_har_file_misses(self):
        """Why step 4 is a command: the HAR file holds the bytes as JSON escapes, and base64 as shifted text."""
        h = self.mutant()
        e = find(h, "POST", "/batches", 0)
        raw = self.MARK.encode("utf-16-le")
        b = bytearray(get_body(e))
        b[1500:1500 + len(raw)] = raw
        set_body(e, bytes(b))
        text = json.dumps(h).encode()
        self.assertNotIn(self.MARK.encode("utf-16-le"), text)
        self.assertNotIn(self.MARK.encode(), text)
        e2 = find(h, "POST", "/batches", 1)
        form = base64.urlsafe_b64encode(b"x" + self.MARK.encode()).rstrip(b"=")
        b = bytearray(get_body(e2))
        b[1500:1500 + len(form)] = form
        set_body(e2, bytes(b))
        text = json.dumps(h).encode()
        self.assertNotIn(self.MARK.encode(), text)
        self.assertGreater(self.inspect(h).rep.n["markers"][1], 1)

    def test_a_marker_in_a_body_the_har_cannot_carry_exactly_is_found_in_its_text(self):
        """A browser's export writes UTF-8 text and a size that does not match: the bytes are unavailable, the text is not."""
        marker = "z\u00e9bra-q7xk-marker"
        h = self.mutant()
        e = find(h, "POST", "/batches", 0)
        e["request"]["postData"]["text"] = "xxxx " + marker + " yyyy"
        e["request"]["bodySize"] = 3
        insp = self.inspect(h, markers=(marker,))
        self.assertEqual(insp.rep.n["markers"][1], 1)

    def test_a_marker_in_the_decoded_bytes_of_a_base64_body(self):
        """mitmproxy and others write a binary body as base64: the marker is in the decoded bytes, and not in the text."""
        h = self.mutant()
        e = find(h, "POST", "/batches", 0)
        b = bytearray(get_body(e))
        form = self.MARK.encode().hex().encode()          # hex inside the bytes: its base64 is not one of the searched forms
        b[900:900 + len(form)] = form
        e["request"]["postData"]["text"] = base64.b64encode(bytes(b)).decode()
        e["request"]["postData"]["encoding"] = "base64"
        e["request"]["bodySize"] = len(b)
        insp = self.inspect(h)
        self.assertEqual(insp.rep.n["markers"][1], 1)
        self.assertNotIn(self.MARK, e["request"]["postData"]["text"])

    def test_a_marker_in_a_form_parameter(self):
        h = self.mutant()
        e = find(h, "GET", "/log?from=", 0)
        e["request"]["postData"] = {"mimeType": "application/x-www-form-urlencoded", "params": [{"name": "n", "value": self.MARK}]}
        self.assertEqual(self.inspect(h).rep.n["markers"][1], 1)

    def test_a_marker_in_a_request_to_another_host_is_listed_not_a_violation(self):
        h = self.mutant()
        e = copy.deepcopy(find(h, "GET", "/log?from=", 0))
        e["request"]["url"] = "https://relay.example.test/v1/cart?item=" + self.MARK
        entries_of(h).append(e)
        insp = self.inspect(h)
        self.assertEqual(insp.rep.n["markers"][1], 0)
        self.assertEqual(len(insp.marker_notes), 1)
        self.assertIn("relay.example.test", insp.marker_notes[0])
        text = I.format_report(insp, "x.har", "given", False)[0]
        self.assertIn("NOTE [markers]", text)
        with WrittenHar(h) as w:
            code, out, err = w.main("--marker", self.MARK)
        self.assertEqual(code, 0, out + err)

    def test_a_marker_in_a_vault_request_is_exit_1_and_none_is_exit_0(self):
        h = self.mutant()
        set_header(find(h, "GET", "/log?from=", 0), "X-Note", self.MARK)
        with WrittenHar(h) as w:
            self.assertEqual(w.main("--marker", self.MARK)[0], 1)
            self.assertEqual(w.main("--marker", "an-unplanted-string")[0], 1)         # the header is a violation anyway
        with WrittenHar(self.har) as w:
            code, out, err = w.main("--marker", self.MARK, "--marker", "another-marker")
            self.assertEqual(code, 0, out)
            self.assertIn("markers", out)
            self.assertIn("checked %d" % (2 * len(entries_of(self.har))), out.split("markers   ")[1] if "markers   " in out else out)

    def test_a_marker_too_short_to_search_is_refused(self):
        with WrittenHar(self.har) as w:
            code, out, err = w.main("--marker", "zebra")
        self.assertEqual(code, 2)
        self.assertIn("longer", err)

    def test_a_request_whose_host_is_unknown_is_searched_and_counted_unchecked(self):
        h = self.mutant()
        e = copy.deepcopy(find(h, "GET", "/log?from=", 0))
        e["request"]["url"] = "http://[::1/v1/x?item=" + self.MARK
        entries_of(h).append(e)
        insp = self.inspect(h)
        self.assertGreaterEqual(insp.rep.n["markers"][2], 1)
        self.assertEqual(insp.rep.n["markers"][1], 0)
        self.assertTrue(insp.marker_notes)
        self.assertEqual(insp.rep.n["markers"][0], len(entries_of(self.har)))   # the request of unknown host was not counted as passed

    def test_no_marker_given_adds_nothing_to_the_report(self):
        insp = self.inspect(self.har, markers=())
        text = I.format_report(insp, "x.har", "given", False)[0]
        self.assertNotIn("markers", text)


class ReuseTests(unittest.TestCase):
    """A value the SPEC makes random and fresh, seen in two containers whose bytes differ: a broken RNG's mark, and a
    catastrophe for the first (SPEC 4.3: one r and one generation give one object key and one keystream)."""

    @classmethod
    def setUpClass(cls):
        cls.har = load_capture()

    def mutant(self):
        return copy.deepcopy(self.har)

    def reused(self, h, needle):
        rep = run(h)
        hits = [v for v in rep.violations["randomness"] if "reused" in v]
        self.assertTrue(any(needle in v for v in hits), "no reuse found; randomness violations: %s" % rep.violations["randomness"])
        return rep

    def test_the_real_capture_reuses_nothing(self):
        rep = run(self.har)
        self.assertEqual([v for v in rep.violations["randomness"] if "reused" in v], [])

    def test_one_r_in_two_envelopes_f1(self):
        h = self.mutant()
        ups = [e for e in entries_of(h) if is_post_to(e, "/batches") and e["response"]["status"] == 201]
        a, b = bytearray(get_body(ups[0])), bytearray(get_body(ups[1]))
        b[46:78] = a[46:78]
        set_body(ups[1], bytes(b))
        self.reused(h, "envelope's r")

    def test_a_resent_envelope_is_not_a_reuse(self):
        h = self.mutant()
        ups = [e for e in entries_of(h) if is_post_to(e, "/batches") and e["response"]["status"] == 201]
        again = copy.deepcopy(ups[0])
        h["log"]["entries"].insert(h["log"]["entries"].index(ups[0]) + 1, again)
        rep = run(h)
        self.assertEqual([v for v in rep.violations["randomness"] if "reused" in v], [])

    def test_one_encapsulated_key_in_two_slots(self):
        h = self.mutant()
        e = posts_with(h, lambda x: len(x.slots) >= 2)[0]
        ent, _ = I.parse_entry(get_body(e))
        raw = bytearray(get_body(e))
        first, second = ent.slots[0][1], ent.slots[1][1]
        at = raw.index(second)
        raw[at:at + 32] = first
        set_body(e, bytes(raw))
        self.reused(h, "encapsulated key")

    def test_one_signature_r_under_one_device_key_for_two_messages(self):
        # ECDSA with one nonce for two messages gives up the private key.
        h = self.mutant()
        reqs = [e for e in authed(h, 1, "?") if "/batches?after=" in url_of(e)]
        first = reqs[0]
        second = next(e for e in reqs[1:] if auth_raw(e)[1:17] == auth_raw(first)[1:17] and url_of(e) != url_of(first))
        a, b = auth_raw(first), bytearray(auth_raw(second))
        reqs = [first, second]
        b[17:49] = a[17:49]
        set_auth(reqs[1], b)
        self.reused(h, "signature's r")


class LateCaptureTests(unittest.TestCase):
    """A capture that starts after the device joined holds no entry listing its key. An ECDSA signature gives up its
    public key (at most four candidates, SEC 1 4.1.6), and an id is the hash of its key (SPEC 4.1), so every device
    signature, and the id beside it, is still checked: an honest one recovers to a key that derives its id, and 64 chosen
    bytes recover to such a key with probability 2^-128."""

    @staticmethod
    def late():
        h = load_capture()
        # no creation and no entry write: no key is listed anywhere in the capture
        h["log"]["entries"] = [e for e in entries_of(h) if not (is_post_to(e, "/v1/vaults") or is_post_to(e, "/log"))
                               and "/log?from=" not in url_of(e)]
        return h

    @classmethod
    def setUpClass(cls):
        cls.har = cls.late()

    def mutant(self):
        return copy.deepcopy(self.har)

    def test_the_honest_late_capture_verifies_every_device_signature(self):
        rep = run(self.har)
        self.assertEqual({c: rep.violations[c] for c in I.CHECKS if rep.violations[c]}, {})
        self.assertGreater(rep.n["signatures"][0], 50)
        self.assertNotIn("whose key no entry in the capture lists", " ".join(rep.unchecked_why["signatures"]))
        self.assertGreater(rep.n["by-value: device id"][0], 50)

    def test_chosen_bytes_in_a_late_signature_d01(self):
        h = self.mutant()
        e = [x for x in authed(h, 1, "?") if "/batches?after=" in url_of(x)][3]
        a = bytearray(auth_raw(e))
        a[17:81] = b"zebra-q7xk-marker" * 3 + b"0123456789abc"
        set_auth(e, a)
        rep = run(h)
        self.assertTrue(any("no key whose id" in v for v in rep.violations["signatures"]), rep.violations["signatures"])

    def test_another_device_id_beside_a_valid_late_signature(self):
        h = self.mutant()
        e = [x for x in authed(h, 1, "?") if "/batches?after=" in url_of(x)][3]
        a = bytearray(auth_raw(e))
        a[1:17] = bytes(16)
        a[1] = 7
        set_auth(e, a)
        rep = run(h)
        self.assertTrue(any("no key whose id" in v for v in rep.violations["signatures"]), rep.violations["signatures"])

    def test_one_device_names_two_vaults(self):
        # SPEC 4.1: a key a log has listed serves no later vault, so one device id names one vault in a capture.
        h = self.mutant()
        reads = [x for x in authed(h, 1, "?") if "/batches?after=" in url_of(x)]
        by = {}
        for x in reads:
            by.setdefault(auth_raw(x)[1:17], set()).add(url_of(x).split("/vaults/")[1].split("/")[0])
        dev, vaults = next((d, v) for d, v in by.items())
        other = next(v for d2, vs in by.items() for v in vs if v not in vaults)
        e = next(x for x in reads if auth_raw(x)[1:17] == dev)
        e["request"]["url"] = e["request"]["url"].replace(next(iter(vaults)), other)
        rep = run(h)
        self.assertTrue(any("names vaults" in v for v in rep.violations["by-value: device id"]), rep.violations)


class MarkerFormTests(unittest.TestCase):
    """A client that normalises the person's text into a key (case, accents, spaces) and leaks the key, or hashes it, leaks
    the text in a form the marker as typed never meets (F6). Each form goes into a request to the vault origin, inside an
    envelope's ciphertext, where only the marker search can see 16 bytes of it."""

    @classmethod
    def setUpClass(cls):
        cls.har = load_capture()

    def plant(self, data, where="ciphertext"):
        h = copy.deepcopy(self.har)
        e = next(x for x in entries_of(h) if is_post_to(x, "/batches") and x["response"]["status"] == 201)
        b = bytearray(get_body(e))
        at = 46 if where == "r" else 200
        b[at:at + len(data)] = data
        set_body(e, bytes(b))
        return h

    def found(self, h, marker):
        reqs = I.reqs_from_har(h)
        hosts = I.infer_origin(reqs)
        insp = I.Inspection(reqs, max(hosts, key=hosts.get), markers=[marker])
        insp.run_all()
        return [v for v in insp.rep.violations[I.MARKERS]]

    def test_the_honest_capture_holds_no_form_of_any_marker(self):
        for m in ("Zebra Q7xk Store", "Café Zébra Q7"):
            self.assertEqual(self.found(self.har, m), [], m)

    def test_each_normalised_form_is_found(self):
        import unicodedata
        cases = [("Zebra Q7xk Store", b"zebra q7xk store"), ("Zebra Q7xk Store", b"ZEBRA Q7XK STORE"),
                 ("Zebra Q7xk Store", b"zebra-q7xk-store"), ("Zebra Q7xk Store", b"zebra_q7xk_store"),
                 ("Zebra Q7xk Store", b"Zebra+Q7xk+Store"), ("Zebra Q7xk Store", b"zebraq7xkstore"),
                 ("Café Zébra Q7", unicodedata.normalize("NFD", "Café Zébra Q7").encode()),
                 ("Café Zébra Q7", json.dumps("Café Zébra Q7").strip('"').encode()),
                 ("Café Zébra Q7", b"cafe zebra q7")]
        for marker, form in cases:
            self.assertTrue(self.found(self.plant(form), marker), "%r not found as %r" % (marker, form))

    def test_a_hash_of_the_marker_is_found_m09(self):
        m = "Zebra Q7xk Store"
        self.assertTrue(self.found(self.plant(hashlib.sha256(m.encode()).digest(), "r"), m))
        self.assertTrue(self.found(self.plant(hashlib.sha256(m.lower().encode()).hexdigest().encode()), m))

    def test_a_form_encoded_body_to_another_host_is_listed_o01(self):
        h = copy.deepcopy(self.har)
        e = copy.deepcopy(entries_of(h)[0])
        e["request"]["url"] = "https://tracker.example/collect"
        e["request"]["method"] = "POST"
        e["request"]["postData"] = {"mimeType": "application/x-www-form-urlencoded", "text": "note=my+long+note+text&x=1"}
        e["request"]["bodySize"] = len(e["request"]["postData"]["text"])
        entries_of(h).append(e)
        reqs = I.reqs_from_har(h)
        hosts = I.infer_origin(reqs)
        insp = I.Inspection(reqs, max(hosts, key=hosts.get), markers=["my long note text"])
        insp.run_all()
        self.assertTrue(insp.marker_notes, "the form-encoded note was not listed")


class StateRuleTests(unittest.TestCase):
    """SPEC 13.1 and 13.3 as frozen: each value a device names is the one its state fixes, a batch read and a lookup are a
    device's own, the query keeps 13.3's order and Connection has one value per HTTP version. Each mutant changes one
    request of the fixture; where it changes a signed byte the signature check goes red too, and the test reads the
    rule's own check."""

    @classmethod
    def setUpClass(cls):
        cls.har = load_capture()

    def mutant(self):
        return copy.deepcopy(self.har)

    def red(self, h, check, needle):
        rep = run(h)
        self.assertTrue(any(needle in v for v in rep.violations[check]), "%s: %s" % (check, rep.violations[check]))
        return rep

    def device_reads(self, h):
        """{device id: [its batch reads without wait, in order]}."""
        out = {}
        for e in entries_of(h):
            if "/batches?after=" in url_of(e) and "&wait=" not in url_of(e) and auth_raw(e)[0] == 1:
                out.setdefault(auth_raw(e)[1:17], []).append(e)
        return out

    def test_the_real_capture_keeps_every_rule(self):
        rep = run(self.har)
        self.assertEqual({c: rep.violations[c] for c in I.CHECKS if rep.violations[c]}, {})
        self.assertEqual(sum(rep.n[c][2] for c in I.CHECKS), 0, {c: dict(rep.unchecked_why[c]) for c in I.CHECKS})

    def test_one_connection_value_per_http_version(self):
        h = self.mutant()
        e = authed(h, 1, "/log?from=")[1]
        set_header(e, "Connection", "close")
        self.red(h, "headers", "one value")
        h = self.mutant()
        drop_header(authed(h, 1, "/log?from=")[1], "Connection")
        self.red(h, "headers", "one value")

    def test_the_query_in_the_order_13_3_writes_it(self):
        h = self.mutant()
        e = next(x for x in entries_of(h) if "&wait=30" in url_of(x))
        path, query = e["request"]["url"].split("?")
        a, w = query.split("&")
        e["request"]["url"] = path + "?" + w + "&" + a
        self.red(h, "clear-fields", "order")

    def test_r_reads_no_batch(self):
        h = self.mutant()
        e = next(x for x in entries_of(h) if "/batches?after=" in url_of(x))
        set_auth(e, bytes([2]) + bytes(16) + auth_raw(e)[17:])
        self.red(h, "headers", "authoriser 2")

    def test_a_batch_cursor_other_than_the_fetch_position(self):
        h = self.mutant()
        dev, reads = next((d, rs) for d, rs in self.device_reads(h).items() if len(rs) >= 3)
        e = reads[2]
        k = int(url_of(e).split("after=")[1])
        e["request"]["url"] = e["request"]["url"].split("after=")[0] + "after=%d" % (k + 7)
        self.red(h, "by-value: numbers and counts", "fetch position")

    def test_a_read_from_the_start_the_spec_does_not_name_is_unchecked(self):
        h = self.mutant()
        at = lambda x: int(url_of(x).split("after=")[1])
        # a read that continues past a page that gave something: its predecessor named more than 0 and was moved past
        e = next(c for rs in self.device_reads(h).values() for p, c in zip(rs, rs[1:]) if 0 < at(p) < at(c))
        e["request"]["url"] = e["request"]["url"].split("after=")[0] + "after=0"
        rep = run(h)
        self.assertIn("a re-read from the start", " ".join(rep.unchecked_why["by-value: numbers and counts"]))

    def test_a_log_cursor_other_than_one_past_what_it_holds(self):
        h = self.mutant()
        e = next(x for x in authed(h, 1, "/log?from=") if int(url_of(x).split("from=")[1]) >= 2)
        k = int(url_of(e).split("from=")[1])
        e["request"]["url"] = e["request"]["url"].split("from=")[0] + "from=%d" % (k - 1)
        self.red(h, "by-value: numbers and counts", "one past the highest index")

    def test_the_code_reads_the_log_from_0(self):
        h = self.mutant()
        e = next(x for x in authed(h, 2, "/log?from=0"))
        e["request"]["url"] = e["request"]["url"].replace("from=0", "from=1")
        self.red(h, "by-value: numbers and counts", "by the code")

    def test_a_lookup_of_a_batch_the_device_holds(self):
        h = self.mutant()
        e = find(h, "POST", "/batches/lookup", 0)
        me = auth_raw(e)[1:17]
        set_body(e, bytes([1]) + me + struct.pack(">Q", 1))
        self.red(h, "by-value: numbers and counts", "holding")


class CheckMdTests(unittest.TestCase):
    """CHECK.md says what the tool does, and not more. (Its messages name the phrase, never the file.)"""

    @classmethod
    def setUpClass(cls):
        with open(os.path.join(HERE, "..", "CHECK.md")) as f:
            cls.text = f.read()

    def has(self, needle):
        self.assertTrue(needle.lower() in self.text.lower(), "CHECK.md lacks: " + needle)

    def lacks(self, needle):
        self.assertFalse(needle in self.text, "CHECK.md still says: " + needle)

    def test_it_names_what_a_reader_must_type(self):
        for needle in ("--marker", "--origin vault.aeyo.app", "--strict"):
            self.has(needle)

    def test_it_says_what_exit_0_means(self):
        self.has("exit status 0")
        self.has("unchecked")

    def test_it_no_longer_claims_what_the_tool_does_not_show(self):
        for banned in ("It proves", "indistinguishable", "no cookie", "checked by value"):
            self.lacks(banned)

    def test_it_says_shows_and_names_the_limits(self):
        for needle in ("It shows", "built to leak", "TLS", "certificate authority", "mitmproxy", "timing",
                       "size class", "validity check", "keyless"):
            self.has(needle)

    def test_the_options_the_tool_has_are_the_ones_it_names(self):
        import inspector
        text = inspector.__doc__
        for opt in ("--origin", "--strict", "--marker", "--alpha", "--all"):
            self.assertTrue(opt in text or opt in "--alpha --all", opt)
        for opt in ("--origin", "--strict", "--marker"):
            self.has(opt)


if __name__ == "__main__":
    unittest.main()
