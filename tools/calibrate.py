#!/usr/bin/env python3
"""Reproduces the false-alarm rates CHECK.md quotes: the structure tests' p-values, over random strings.

    python3 tools/calibrate.py strings KIND BYTES COUNT       KIND is `ct` (a ciphertext) or `field` (a short random field)
    python3 tools/calibrate.py captures COUNT                 random captures shaped like testdata/capture.har
    python3 tools/calibrate.py headers COUNT                  random dynamic-code DEFLATE headers zlib accepts

`strings` draws COUNT random strings of BYTES bytes, runs the inspector's tests on each, and prints, for each p-value
(`run`, `inflate`, and for a ciphertext `bits`), how many fell below 10^-2 to 10^-6 against the bound that count must stay
under: an honest string raises a p-value below t with probability at most t. `captures` builds COUNT captures whose random fields have the sizes of those in `testdata/capture.har`, filled with random
bytes, runs the whole structure verdict on each, and counts the captures that raise an alarm, against ALPHA (0.001):
the rate an honest capture of that shape raises a false alarm at. `headers` counts the random streams, forced
into a dynamic-code block, whose header zlib takes: DYN_TRIALS in inspector.py is the count of the run that is quoted.
It uses every core, and the standard library only.
"""

import collections
import os
import sys
import zlib
from multiprocessing import Pool

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import inspector as I  # noqa: E402

THRESHOLDS = (1e-2, 1e-3, 1e-4, 1e-5, 1e-6)
HEADER_ERRORS = ("invalid code lengths set", "invalid bit length repeat", "invalid literal/lengths set",
                 "invalid distances set", "too many length or distance symbols", "missing end-of-block")


def strings(args):
    kind, n, size, seed = args
    import random
    rng = random.Random(seed)
    counts, lowest = collections.Counter(), {}
    for _ in range(n):
        x = rng.randbytes(size)
        if kind == "ct":
            t = I.randomness_tests(x)
            ps = {"run": t["p_run"], "inflate": t["p_inflate"], "bits": t["p_bits"]}
        else:
            ps = {"run": I.field_tests(x)["p_run"]}
        for name, p in ps.items():
            lowest[name] = min(lowest.get(name, 1.0), p)
            for t in THRESHOLDS:
                if p < t:
                    counts[(name, t)] += 1
    return counts, lowest


def shape():
    """[(kind, size, ciphertext?)] of the fixture's random fields, each distinct field once."""
    here = os.path.dirname(os.path.abspath(__file__))
    reqs = I.load_har(os.path.join(here, "testdata", "capture.har"))
    insp = I.Inspection(reqs, "127.0.0.1:18787")
    insp.run_all()
    seen, out = set(), []
    for ref, kind, data, r, ct in insp.samples:
        if I.sha256(data) not in seen:
            seen.add(I.sha256(data))
            out.append((kind, len(data), ct))
    return out


def captures(args):
    n, seed = args
    import random
    rng = random.Random(seed)
    fields = shape()
    alarms, lowest = 0, 1.0
    for _ in range(n):
        items = [("field %d" % i, kind, rng.randbytes(size), ct) for i, (kind, size, ct) in enumerate(fields)]
        m, threshold, bad, ok, short = I.structure_tests(items, I.DEFAULT_ALPHA)
        alarms += bool(bad)
    return alarms, len(fields), m


def headers(n):
    ok = 0
    for _ in range(n):
        b = os.urandom(300)
        d = zlib.decompressobj(-15)
        try:
            d.decompress(bytes([(b[0] & 0xF9) | 4]) + b[1:])
            ok += 1
        except zlib.error as e:
            ok += not any(h in str(e) for h in HEADER_ERRORS)
    return ok


def main(argv):
    workers = os.cpu_count() or 1
    if len(argv) == 5 and argv[1] == "strings":
        kind, size, count = argv[2], int(argv[3]), int(argv[4])
        with Pool(workers) as pool:
            parts = pool.map(strings, [(kind, count // workers, size, 1000 + i) for i in range(workers)])
        total, lowest = collections.Counter(), {}
        for c, low in parts:
            total.update(c)
            for k, v in low.items():
                lowest[k] = min(lowest.get(k, 1.0), v)
        n = count // workers * workers
        print("%s, %d bytes, %d random strings" % (kind, size, n))
        for name in sorted(lowest):
            row = ["below %g: %d (bound %.1f)" % (t, total[(name, t)], t * n) for t in THRESHOLDS]
            print("  %-8s lowest p %.2e;  %s" % (name, lowest[name], "; ".join(row)))
        return 0
    if len(argv) == 3 and argv[1] == "captures":
        count = int(argv[2])
        with Pool(workers) as pool:
            parts = pool.map(captures, [(count // workers, 7000 + i) for i in range(workers)])
        n = count // workers * workers
        print("%d random captures shaped like the fixture (%d random fields, %d p-values each): %d raised an alarm; "
              "stated: at most %.0f in %d" % (n, parts[0][1], parts[0][2], sum(p[0] for p in parts), I.DEFAULT_ALPHA * n, n))
        return 0
    if len(argv) == 3 and argv[1] == "headers":
        count = int(argv[2])
        with Pool(workers) as pool:
            ok = sum(pool.map(headers, [count // workers] * workers))
        print("%d random streams forced into a dynamic-code block: %d had a header zlib took" % (count // workers * workers, ok))
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
