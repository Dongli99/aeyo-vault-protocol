#!/usr/bin/env python3
"""Replay the requests of a HAR over HTTP/2, one by one, through a proxy, with the app's fixed headers. Standard library
plus curl.

    python3 replay_h2.py SCENARIO.har http://127.0.0.1:<proxy port> https://localhost:<server port>

Each request is sent byte for byte: its method, its target, its body and its Aeyo-Auth, which a signature binds to the
method, the target and the body, and not to the host or the HTTP version. Against a fresh service, the same requests in
the same order are answered as they were the first time. See README.md, "The HTTP/2 capture".
"""
import json, subprocess, sys, os, tempfile
har = json.load(open(sys.argv[1]))
proxy, base = sys.argv[2], sys.argv[3]
for i, e in enumerate(har["log"]["entries"]):
    q = e["request"]
    path = "/v1/" + q["url"].split("/v1/", 1)[1]
    hs = {h["name"].lower(): h["value"] for h in q["headers"]}
    args = ["curl", "-s", "-k", "--http2", "-x", proxy, "-o", "/dev/null", "-X", q["method"],
            "-H", "User-Agent: aeyo-vault/1", "-H", "Accept: */*", "-H", "Accept-Language;", "-H", "Accept-Encoding: identity"]
    if "aeyo-auth" in hs:
        args += ["-H", "Aeyo-Auth: " + hs["aeyo-auth"]]
    tmp = None
    if q.get("postData"):
        body = q["postData"]["text"].encode("latin-1")
        tmp = tempfile.NamedTemporaryFile(delete=False); tmp.write(body); tmp.close()
        args += ["-H", "Content-Type: application/octet-stream", "--data-binary", "@" + tmp.name]
    args += [base + path, "-w", "%{http_code} %{http_version}"]
    out = subprocess.run(args, capture_output=True, text=True).stdout
    print(i, q["method"], path[:50], out, "(was %s)" % e["response"]["status"])
    if tmp: os.unlink(tmp.name)
