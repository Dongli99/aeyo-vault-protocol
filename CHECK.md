# Check it yourself

This file tells a person how to check, without the app's source code, that what their device sends to Aeyo's vault
service looks like ciphertext, plus only the metadata `SPEC.md` §3 lists. It rests on four rules the app keeps
(`SPEC.md` §14): it pins no certificate for the vault service, it trusts user-added certificate authorities on Android,
it declares local network use on iOS, and, where vault requests go through Oblivious HTTP, it offers a setting that
sends them directly.

**What the check can show is limited, and the last section says how.** In short: it rules out an app that leaks by
mistake. It cannot rule out an app built to leak.

## The check

1. **Set up an intercepting proxy,** such as mitmproxy, on a computer, and trust its certificate authority on the
   device:
   - on iOS, install the profile, turn on full trust under Certificate Trust Settings, and turn the app on under
     Privacy & Security, Local Network;
   - on Android, install it as a user certificate.
2. **Plant markers.** In a private list, add items with strings nobody else would use, such as `zebra-q7xk-marker`, a
   long note, and an unusual store name. Give a device an unusual name. A marker needs at least 6 characters. **Make
   one of them lower-case ASCII letters and digits only, with no spaces,** such as `zebraq7xk`: the inspector also
   searches each marker in the forms a client that normalises text leaves it in, and a plain one is the form every one
   of them meets.
3. **Use the app normally.** Let it sync. Pair a second device if you have one.
4. **Export the capture as a HAR, every host in it, and search it for the markers with the inspector's `--marker`.**
   With mitmproxy, record while you use the app (`mitmdump -w capture.flows`, or `mitmproxy -w`), then convert the
   recording: `mitmdump -nr capture.flows --set hardump=capture.har`.

   ```
   python3 tools/inspector.py capture.har --origin vault.aeyo.app \
       --marker zebra-q7xk-marker --marker "<your long note>" --marker "<your store name>"
   ```

   **Do not search the HAR file itself.** A marker is not in it as you typed it. A client may send it as UTF-16 (a zero
   byte between letters, which a HAR writes as the escape `\u0000`), as hex, or inside a longer base64 or base64url
   string, where it is not the base64 of the marker alone, but a different text at each of three alignments. A search
   for the marker in any of those forms finds nothing in a capture that holds it. `--marker` searches each request, to
   every host, in its URL (as sent and decoded), its headers, and its body bytes as the HAR carries them and
   form-decoded, for the marker and its forms: NFC and NFD, lower and upper case, accents stripped, spaces as `-`, `_`,
   `+`, `%20` or none, and JSON-escaped. Each form is searched as UTF-8, UTF-16LE and UTF-16BE, and its UTF-8 as
   SHA-256, SHA-1 and MD5, each as itself, as hex in both cases, and as base64 and base64url at all three alignments.
   - **If you captured no request to the vault service, the check has not run,** and finding no marker means nothing.
     On iOS, an app with its Local Network switch off goes past a proxy on your network, and shows no error. The
     inspector exits with status 2 when the capture holds no request to the vault service, or none to an
     authenticated vault endpoint (a capture of `GET /v1/time` or of the mailbox alone).
   - **A marker in any request to the vault service is a violation** (exit status 1).
   - **A marker in a request to any other host is listed, and not judged:** you may have shared that item, and a
     shared cart's items go to the relay, by design. Read the list.
5. **Read the rest of the inspector's report.** The command in step 4 ran every check, with or without markers. This
   step is how to read what it printed.

   - **Name the vault service's origin, as in the command: `--origin vault.aeyo.app`.** Without it the inspector
     takes the one host that received requests for a vault endpoint. A client that sends to a different host for each
     install defeats that guess, and the inspector would judge the wrong host. The inspector lists every host it
     skipped, with its count: read that list.
   - **What the exit status says.** Exit status 0 says only that the checks which ran found nothing. It does not say
     that every item was checked: each check prints `checked N, violations M, unchecked K`, and `unchecked` is what
     it could not look at, never a pass. **Add `--strict` when nothing may be left unchecked:** the inspector then
     exits with status 3 when it found no violation and left an item unchecked. Exit status 1 is a violation; 2 is a
     check that did not run. A case the inspector does not handle is counted as `unchecked`, with its reason, and
     never ends the run.
   - **Two honest acts leave an item `unchecked`:** a recovery lookup with a mistyped code (answered `404`), and a
     pairing code shown and never scanned (a mailbox `GET` no entry derives). Under `--strict` either makes the
     inspector exit 3; read the reason.
   - **A capture that starts after this device joined** cannot follow its membership in the log, or a cursor and a
     generation from before it. The inspector recovers each device's key from its signatures, and checks every
     signature and device id under it. To leave nothing unchecked, start recording before the device creates its vault
     or pairs, for instance by removing it and pairing it again.
   - **The HAR export.** The inspector accepts a body only when the HAR carries its bytes exactly, which it checks
     against the size the HAR records; a body it cannot trust is counted as unchecked, and never as passed. **The
     exporter tested is mitmproxy 12.3,** in regular proxy mode: over HTTP/1.1 from an iPhone, the way a phone is
     captured, and over HTTP/2 with TLS from `curl`. A phone's HTTP/2 capture is not yet tested. Proxyman and Charles
     are not tested. The inspector reads the entries in the order they started, as HAR 1.2 asks. **A browser's developer tools** write a binary body as
     text, which loses bytes, so most of the vault's requests (every body is binary) come out `unchecked` and the
     check proves little; use mitmproxy.
   - **Python 3.9 or later**, nothing else: `tools/inspector.py` uses only the standard library.

## What the inspector checks

It parses each request by `SPEC.md` §5, §6, §7 and §13, and checks that:

- the clear fields are exactly those `SPEC.md` §3 lists, each with the value `SPEC.md` §13.3 fixes where it fixes one:
  a cursor and a lookup by the device's state, who may sign, the query's order, one `Connection`;
- no value the spec has a device draw fresh is used twice (an envelope's `r`, an encapsulated key, a commitment, a
  signature's `r` under one key), unless the same bytes are resent: one `r` in two envelopes is one key and one
  keystream, and the two XOR to their plaintexts;
- each request carries exactly the headers `SPEC.md` §13.1 fixes, each with the same value on every install, and an
  empty `Accept-Language`;
- every encapsulated key, in a slot or a pairing message, is a valid X25519 public key (`SPEC.md` §4.4). **This is a
  validity check, not a privacy one:** a valid key can still carry a message, so the key's bytes also go to the
  structure tests below;
- each envelope's length is a size class (`SPEC.md` §5.4);
- **each signature it can verify, does:** every request's `Aeyo-Auth` (a device's, under the key the log lists for it;
  the code's, under R), every log entry's signature, and every code proof, by `SPEC.md` §4.5 and §13.2. A signature
  that does not verify is a violation. One whose key the capture does not hold is `unchecked`, and its bytes go to the
  structure tests instead;
- every field the spec makes random passes the structure tests below;
- every other clear field matches by value: ids against the log, numbers, counts, labels, sizes, and what a request
  names against what the capture shows the device was given.

**What it prints.** `unchecked` says why for each: a capture that starts after the log's first entry cannot follow
membership in the log, a code key the capture does not hold cannot verify the code's signatures, and a ciphertext under
32 bytes is not tested. A check that finds nothing in the capture to check says so.

### The structure tests, and their false-alarm rate

Every field the spec makes random is tested alone: each ciphertext, each envelope's `r`, each commitment, each
encapsulated and HPKE key, R and RH, each coordinate of a P-256 key, and any signature the capture could not verify.

- **The run test, on every such field of 31 bytes or more:** the longest run of bytes with the same top bit, which is a
  run of bytes below `0x80` (text, JSON, ASCII) or of bytes from `0x80` up (UTF-8 text in most scripts). Among *n*
  random bytes a run of *r* or more has probability at most (*n* − *r* + 2)·2⁻ʳ. It sees text that fills a small
  part of a field: in a capture of a thousand envelopes, 35 contiguous bytes of it in a 4 KB ciphertext, 29 in an
  81-byte sealed name, 26 in a 32-byte key (32, 26 and 23 in a capture of about 600 p-values; 29, 23 and 21 in one of
  about 130, a phone's few minutes). An X25519 key is tested without its
  last byte, whose top bit `SPEC.md` §4.4 fixes at 0.
- **On every ciphertext, three more:** the balance of its one-bits against a fair coin (Hoeffding's bound, which never
  understates a p-value); Pearson's chi-square on its byte counts, two-sided, when it has 1,280 bytes or more; and
  whether zlib can save 8 bytes from it, which fewer than 2⁻⁵⁵ of all strings allow.
- **An inflate test, on every ciphertext:** compressed plaintext is not 7-bit text, so the run test cannot see it. The
  inspector reads a ciphertext's first byte as raw DEFLATE, zlib and gzip, and asks how unlikely it is that random bytes
  look as much like such a stream. **Bytes inflated are not the test:** random bytes inflate to 64 bytes or more, as raw
  DEFLATE, about once in 120 tries, which would raise a false alarm in any capture of a few hundred ciphertexts. The
  test's p-value is a bound from the probability that random bits decode as a fixed-code block with this many leading
  literals, this many of one top bit, or this many bytes, which is computed exactly, and, for a block of dynamic codes,
  from the rate at which zlib accepts a random header: 4 of 800 million were, which bounds it by 12 in a billion
  (`tools/calibrate.py headers` repeats the count). It sees compressed text of 21 to 27 characters or more at a
  ciphertext's head, as the capture is small or large, and compressed plaintext of any kind in a dynamic-code block,
  in a capture of fewer than about 100,000 p-values.

**The false-alarm rate is stated per capture,** not per test. With *M* p-values computed in a capture, each must fall
below `0.001 / M` (Bonferroni), so **an honest capture of any size raises a false alarm at most once in 1,000 captures**
(`--alpha` changes the rate). A capture of a thousand envelopes computes about 5,000 p-values, so each must fall below
2 × 10⁻⁷.

**The measured rates,** against random strings the size of each field. `tools/calibrate.py` draws random strings
and counts how many have a p-value below each threshold; a valid p-value falls below *t* in at most a fraction *t* of
them. Per million strings:

| p-value, strings | < 10⁻³ (bound 1,000) | < 10⁻⁴ (100) | < 10⁻⁵ (10) | < 10⁻⁶ (1) |
|---|---|---|---|---|
| run, 32 bytes (40 million) | 581 | 62 | 5.9 | 0.5 |
| run, 48 bytes (8 million) | 509 | 58 | 6.3 | 0.5 |
| run, 81 bytes (8 million) | 509 | 58 | 6.8 | 0.8 |
| run, 1,280 bytes (2 million) | 616 | 80 | 9.5 | 1.0 |
| run, 4,096 bytes (4 million) | 992 | 62 | 9.0 | 0.5 |
| inflate, 48 bytes (8 million) | 330 | 43 | 3.4 | 0.1 |
| inflate, 81 bytes (8 million) | 338 | 49 | 6.8 | 1.0 |
| inflate, 1,280 bytes (2 million) | 339 | 52 | 4.5 | 0 |
| inflate, 4,096 bytes (4 million) | 334 | 51 | 4.3 | 0.8 |
| bit balance, 4,096 bytes (4 million) | 103 | 6 | 0.5 | 0 |

Every row is at or under its bound, up to the noise of a count of one or two: the bounds for the run and inflate tests
are union bounds, nearly exact for events this rare, so the rows sit close to them. The chi-square p-value is the
asymptotic one; against 10 million random 4,096-byte ciphertexts, and 3 million each of 1,280 and 8,192 bytes, it fell
below 10⁻⁵ in 101, 33 and 26 of them (the rate predicts 100, 30 and 30), and below 10⁻⁶ in 8, 4 and 3 (10, 3
and 3).
**Whole captures:** of 100,000 random captures with the fields of this repository's fixture (323 random fields and 584
p-values each), 56 raised an alarm, against the at most 100 that the stated rate allows. The two real captures here
raise none: their smallest p-value is 5 × 10⁻⁴, against a threshold of 2 × 10⁻⁶.

### What the tests find, and what they do not

They find the lazy leaks: zeros, a repeated block, plaintext JSON, ASCII or UTF-8 text in a ciphertext or a field,
plaintext compressed at a ciphertext's head, a marker where a signature goes. They **do not find**:

- **keyless whitening:** plaintext mixed with a fixed or public stream before it goes in, which looks random and is not
  encrypted. No test of traffic can tell it from encryption. It is why the section below says *shows*;
- anything the inflate test does not read: compression that does not start at a ciphertext's first byte, a compressed
  stream of fewer than about 25 characters, or compressed binary in fixed codes;
- **text shorter than the run test's reach,** which is the numbers above: under about 35 contiguous bytes inside a
  ciphertext, 26 in a 32-byte field. Text broken into pieces shorter than that is not seen;
- **fields under 32 bytes:** a ciphertext of fewer than 32 bytes is not tested at all, and counts as unchecked;
- what a verified signature can carry: a client that tries a thousand nonces for each signature chooses about ten bits
  of it; one that shares its signing key with the operator carries 256 bits in every signature's nonce, and a capture
  cannot tell a shared key from a hardware one;
- a slight bias in a short ciphertext, such as a 48-byte slot.

## What it shows, and what it does not

- **It shows** that what this device sent, while you watched, held no structure a client that leaks by mistake would
  leave: no plaintext, text or compressed text where the spec says a field is random, no marker, and every signature
  it could check valid. It carried only the metadata `SPEC.md` §3 lists, as far as a capture shows.
- **It rules out an app that leaks by mistake, and not one built to leak.** An app built to leak can mix its data with
  a keyless stream, or choose among valid values (a signature's nonce, a key it generates, when it sends),
  and a traffic capture cannot tell that from honest traffic. The published sealing code covers what a traffic capture
  cannot, including which key a ciphertext is sealed under: data sealed under a key a capture cannot see also looks
  random. Version 1's code was reviewed once, by an AI model given the code and the claim and none of its authors'
  reasoning; no independent firm has audited it. `SECURITY.md` lists the audits Aeyo knows of.
- **It does not show** that the app will send the same tomorrow, or nothing to another host. Repeating the check helps.
- **A HAR cannot cross these limits:**
  - TLS and HTTP/2 framing. A proxy ends TLS and shows each request as the proxy read it; what the app put in the
    handshake, in the framing, or in a connection that did not go through the proxy is not in the file;
  - an app that can tell it is being proxied, for instance by listing the user-installed certificate authorities, which
    Android allows, and sends something else then. The four rules above bind the app not to pin and to accept the
    proxy; nothing a capture holds shows that it sends the same without one;
  - **the metadata the client chooses, which `SPEC.md` §3 lists:** a batch's size class, how many requests it makes,
    their timing, whether a batch read waits, the order of its headers, and the case of an HTTP/1.1 header name. The inspector does not judge
    them, and each can carry a few bits.
- **The check is a snapshot of one device on one day.** Run it again after an update.
