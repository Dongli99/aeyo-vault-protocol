# Test capture

`capture.har` is the inspector's positive test input: real requests of real clients to the real vault service, as
mitmproxy 12.3 wrote them. Nothing in it is a real person's: every key is a throwaway made by a test run, and every
request went to a service on the machine that made it (`127.0.0.1`).

What it holds, in order (150 requests):

1. **A scenario of two simulators**, each running the apple binding's harness: create a vault, offer, add, the pairing
   check, remove, recover with the code, erase. It holds the pairing mailbox's `GET` and `PUT`, the recovery lookups,
   log reads and entries of every kind.
2. **Three vaults of the capture rig**, which runs two real capture engines and cores against the service: batch writes
   (some in sizes above the first class), batch reads, a batch `409` (reason 2), a log `409` with its head, a mailbox
   `409`, and a long poll the client abandoned (a request with no response).
3. **The service's own drill client**, last: it holds the `POST /v1/batches/lookup`, `GET /v1/time` and a recovery
   find. That client sends none of the headers the app sends, so **each of these requests carries the app's headers,
   copied from a request of the first part**, and its body, path and `Aeyo-Auth` are as the service received them.

Every request is retargeted to one host, `127.0.0.1:18787`, because the inspector judges one origin and the captures were
made on three ports.

**How to make a capture like it.** The service listens on a free port; `mitmdump` listens on the port the clients use,
and forwards to it:

```
mitmdump -q --mode reverse:http://127.0.0.1:<service port> --listen-port <client port> \
         --set keep_host_header=true --set hardump=capture.har
```

Stop it with SIGINT, which writes the HAR. `hardump` writes a binary request body as text, one character a byte
(latin-1), and a binary response body as base64; the inspector accepts a body only when the length it recovers equals
the size the HAR records, and counts any other as unchecked.

The tests (`python3 -m unittest discover -s tools`, from the repository root) copy this file, change one request, and
require the matching check to go red, and the unchanged file to be green.
