#!/usr/bin/env python3
"""Merge three mitmproxy HARs into `capture.har`, the way testdata/README.md says. Standard library only.

    python3 merge_capture.py OUT.har SCENARIO.har RIG.har DRILL.har [RANGE ...]

SCENARIO.har  the two-simulator scenario (binding/apple/e2e.sh), whole.
RIG.har       the capture rig. A RANGE `LO-HI` keeps entries LO to HI (0-based, both ends); a rig run holds far more than
              a fixture needs, so each RANGE is one vault's whole run, from its `POST /v1/vaults` on.
DRILL.har     the service's drill client, whole. It sends none of the headers the app sends, so each of its requests gets
              the app's, copied from a request of SCENARIO.har of the same shape (body or none, authenticated or none);
              its Aeyo-Auth and Content-Length are kept as the service received them.

Every request is retargeted to one host, `127.0.0.1:18787`: the inspector judges one origin, and the three captures were
made on three ports.
"""

import copy
import json
import re
import sys

HOST = "127.0.0.1:18787"


def load(path):
    with open(path, "rb") as f:
        return json.loads(f.read().decode("utf-8"))


def retarget(entry):
    q = entry["request"]
    q["url"] = re.sub(r"^http://127\.0\.0\.1:\d+", "http://" + HOST, q["url"])
    for h in q["headers"]:
        if h["name"].lower() == "host":
            h["value"] = HOST
    return entry


def shape(entry):
    q = entry["request"]
    names = {h["name"].lower() for h in q["headers"]}
    return (bool(q.get("postData")), "aeyo-auth" in names)


def main(argv):
    out, scenario, rig, drill = argv[1:5]
    ranges = [tuple(int(x) for x in a.split("-")) for a in argv[5:]]
    sc, rg, dr = load(scenario), load(rig), load(drill)
    entries = [retarget(e) for e in sc["log"]["entries"]]
    for lo, hi in ranges:
        entries += [retarget(e) for e in rg["log"]["entries"][lo:hi + 1]]
    templates = {}
    for e in sc["log"]["entries"]:
        templates.setdefault(shape(e), e["request"]["headers"])
    for e in dr["log"]["entries"]:
        e = retarget(e)
        mine = {h["name"].lower(): h["value"] for h in e["request"]["headers"]}
        headers = copy.deepcopy(templates[shape(e)])
        for h in headers:
            if h["name"].lower() in ("aeyo-auth", "content-length"):
                h["value"] = mine[h["name"].lower()]
            elif h["name"].lower() == "host":
                h["value"] = HOST
        e["request"]["headers"] = headers
        entries.append(e)
    har = copy.deepcopy(sc)
    har["log"]["entries"] = entries
    with open(out, "w") as f:
        json.dump(har, f, separators=(",", ":"))
    print("%s: %d requests (%d scenario, %d rig, %d drill)" % (
        out, len(entries), len(sc["log"]["entries"]),
        sum(hi - lo + 1 for lo, hi in ranges), len(dr["log"]["entries"])))


if __name__ == "__main__":
    main(sys.argv)
