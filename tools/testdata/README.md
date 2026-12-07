# Test captures

Nothing in these files is a real person's: every key is a throwaway made by a test run, and every request went to a
service on the machine that made it (`127.0.0.1`, or `localhost`).

## `capture.har`: the inspector's positive input

Real requests of real clients to the real vault service, as mitmproxy 12.3 wrote them, under the rules of Protocol
`77da88d`: every request signature low-S, each cursor and lookup the one the device's state fixes, no batch read or
lookup by the code, the query in §13.3's order, one `Connection`. 212 requests, in three parts, in order:

1. **A scenario of two simulators** (22 requests), each running the apple binding's harness (`binding/apple/e2e.sh`): create a
   vault, offer, add, the pairing check, confirm, remove, recover with the code, erase. It holds the pairing mailbox's
   `GET` and `PUT`, the recovery lookups, log reads and entries of every kind.
2. **Vaults of the capture rig** (172 requests; `binding/apple/rig.sh`), which runs two real capture engines and cores
   against the service: batch writes (in the 4,096-byte class and above it), batch reads, waiting reads, a mailbox
   `409`, a recovery lookup answered `404`, and a long poll the client abandoned (a request with no response). A rig run holds far more than a fixture needs (the
   five-thousand-item cost test alone is 130 MB), so only six vaults' runs are kept, each from its `POST /v1/vaults`
   to the next.
3. **The service's own drill client**, last (18 requests): the batch `409` (reason 2), a resent genesis, the reads of
   one device from cursor 0 and then from the last sequence its page gave, the `POST /v1/batches/lookup` of a batch the
   asking device does not hold, `GET /v1/time` and a recovery find. It reads as a device reads; the code reads no
   batch. That client sends none of the headers the app sends, so **each of
   these requests carries the app's headers, copied from a request of the first part** of the same shape; its body, path
   and `Aeyo-Auth` are as the service received them.

**What it does not hold:** a log `409` with its head (no client run in this recording lost a race for the log). The tests
make a refused entry from a landed one.

Every request is retargeted to one host, `127.0.0.1:18787`, because the inspector judges one origin and the captures were
made on three ports. `merge_capture.py` does the merge and the retargeting.

**How to make a capture like it.** Each client talks to `mitmdump`, which forwards to the service on another port:

```
mitmdump -q --mode reverse:http://127.0.0.1:<service port> --listen-port <client port> \
         --set keep_host_header=true --set hardump=part.har
```

Stop it with SIGINT, or SIGTERM where a script started it in the background (a non-interactive shell's background job
ignores SIGINT); either writes the HAR. `hardump` writes a binary request body as text, one character a byte
(latin-1), and a binary response body as base64; the inspector accepts a body only when the length it recovers equals
the size the HAR records, and counts any other as unchecked. The scripts name their ports, so a copy of each, with the
service on `<service port>` and `<client port>` where the clients dial, makes parts 1 and 2:

```
# part 1: e2e.sh's `port` is the client port (18787); the service listens on 18790
# part 2: rig.sh <udid> -only-testing:AeyoCaptureTests/<class> ...   (the client port 18788; the service on 18791)
# part 3: aeyo-vault-drill http://127.0.0.1:<client port>            (built with --features drill)
python3 merge_capture.py capture.har scenario.har rig.har drill.har 461-489 490-514 647-682 755-782 887-921 1074-1092
```

The rig was run over `CaptureRigTests`, `PairingRigTests`, `CaptureRigWaitingReadTests`, `CaptureRigFaultTests` and
`CaptureRigJoinTests`; the ranges are the entries of the six vaults kept (0-based positions in that run's HAR).

## `h2-regular.har`: a real HTTP/2 capture

mitmproxy 12.3.1 in **regular proxy mode over TLS**, the way a phone is captured, with `curl --http2` as the client
(22 requests, each answered `HTTP/2`). **mitmproxy writes an HTTP/2 request with no `host` and no `:authority`**; the
inspector took the missing `host` for a violation on every request, until it read the host from the URL.

The requests are those of part 1 above, replayed in order against a fresh service by `replay_h2.py`: a signature binds a
request's method, target and body and not its host or HTTP version, so each is answered as it was the first time.

```
mitmdump -q --mode reverse:http://127.0.0.1:<service port> --listen-port 18796 --set keep_host_header=true   # TLS in front
mitmdump -q --mode regular --listen-port 18797 --ssl-insecure --set hardump=h2-regular.har
python3 replay_h2.py scenario.har http://127.0.0.1:18797 https://localhost:18796
```

## The tests

`python3 -m unittest discover -s tools`, from the repository root, copies these files, changes one request, and
requires the matching check to go red, and the unchanged file to be green.

The signatures in `capture.har` are the real clients' own: the inspector verifies all of them (every request's
`Aeyo-Auth`, by a device and by the code; every log entry's signature; every code proof) against the keys the same file's
log lists, and the tests change one bit of each kind and require `signatures` to go red. A capture keeps no private key,
so no test can sign a changed request: **a test that changes a signed byte makes a signature that cannot verify**, and
the tests that mean to leave the signatures green change what a signature does not cover (a header, a status).
