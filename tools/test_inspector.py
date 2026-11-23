"""Tests of the vault inspector. Run from the repository root:  python3 -m unittest discover -s tools

Three kinds. (1) The vectors: every body they hold parses, every one they refuse is refused. (2) A real capture,
`testdata/capture.har` (mitmproxy's HAR of the real vault service and the real clients, on localhost), must come out
with no violation. (3) Mutants: each check is run on a copy of a real request changed in one way, and must go red,
while the unchanged capture stays green. A check that cannot see its subject is a check that lies by silence.
"""

import base64
import copy
import json
import os
import struct
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import inspector as I  # noqa: E402

VECTORS = os.path.join(HERE, "..", "vectors")
CAPTURE = os.path.join(HERE, "testdata", "capture.har")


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
        self.assertGreater(rep.n["by-value: device id"][2], 0)
        self.assertIn("first entry", " ".join(rep.unchecked_why["by-value: device id"]))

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


if __name__ == "__main__":
    unittest.main()
