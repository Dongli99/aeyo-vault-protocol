# Check it yourself

This file tells a person how to verify, without the app's source code, that what their device sends to Aeyo's vault
service is ciphertext, plus only the metadata `SPEC.md` §3 lists. It rests on four rules the app keeps (`SPEC.md`
§14): it pins no certificate for the vault service, it trusts user-added certificate authorities on Android, it
declares local network use on iOS, and, where vault requests go through Oblivious HTTP, it offers a setting that sends
them directly.

## The check

1. **Set up an intercepting proxy,** such as mitmproxy, on a computer, and trust its certificate authority on the
   device:
   - on iOS, install the profile, turn on full trust under Certificate Trust Settings, and turn the app on under
     Privacy & Security, Local Network;
   - on Android, install it as a user certificate.
2. **Plant markers.** In a private list, add items with strings nobody else would use, such as `zebra-q7xk-marker`, a
   long note, and an unusual store name. Give a device an unusual name.
3. **Use the app normally.** Let it sync. Pair a second device if you have one.
4. **Search every captured request, to every host, for the markers,** in UTF-8, UTF-16, base64 and hex.
   - **If you captured no request to the vault service, the check has not run,** and finding no marker means nothing.
     On iOS, an app with its Local Network switch off goes past a proxy on your network, and shows no error.
   - They must not appear in any request to the vault service.
   - Anywhere else, they may appear only where you shared them. A shared cart's items go to the relay, by design.
5. **Export the vault requests as a HAR, and run this repo's inspector over it.** The inspector is
   `tools/inspector.py`, a standard-library Python script (3.9 or later), published with the reference implementation:

   ```
   python3 tools/inspector.py capture.har
   ```

   - **The HAR export.** With mitmproxy, record while you use the app (`mitmdump -w capture.flows`, or `mitmproxy -w`),
     then convert the recording: `mitmdump -nr capture.flows --set hardump=capture.har` (tested with mitmproxy 12.3).
     Proxyman, Charles and a browser's developer tools export HAR too. **The inspector accepts a body only when the HAR
     carries its bytes exactly,** which it checks against the size the HAR records; a body it cannot trust is counted as
     unchecked, and never as passed.
   - **It judges only the requests to the vault service's origin,** which it infers when exactly one host received
     requests for a vault endpoint (`--origin HOST[:PORT]` names it otherwise), and it lists each other host it
     skipped, with its count. A capture with no request to the vault service, or none to an authenticated vault
     endpoint (a capture of `GET /v1/time` or of the mailbox alone), has not run the check, and the inspector exits
     with status 2. It reads an HTTP/2 export as well as an HTTP/1.1 one (tested with mitmproxy 12.3, over TLS).

   It parses each request by `SPEC.md` §5, §6, §7 and §13, and checks that:
   - the clear fields are exactly those `SPEC.md` §3 lists;
   - each request carries exactly the headers `SPEC.md` §13.1 fixes, each with the same value on every install, an
     empty `Accept-Language`, and no cookie;
   - every encapsulated key, in a slot or a pairing message, is a valid X25519 public key (`SPEC.md` §4.4);
   - each ciphertext's bytes are statistically indistinguishable from random;
   - each envelope's length is a size class (`SPEC.md` §5.4).

   **The random fields carry nothing, and the inspector checks only their place and length:** each envelope's `r`,
   each log entry's commitment, every encapsulated key, and every signature and code proof. They look random by
   construction. Every other clear field it checks by value: ids against the log, numbers, counts, labels and sizes.

   **What it prints.** Each check prints `checked N, violations M, unchecked K`, and the exit status is non-zero on any
   violation. **`unchecked` is what it could not look at, never a pass:** a capture that starts after the log's first
   entry cannot check device ids against the log, and a ciphertext under 32 bytes is not tested for randomness. The
   list says why for each. A check that finds nothing in the capture to check says so.

   **The randomness test, and its false-alarm rate.** Each ciphertext is tested alone, three ways: the balance of its
   one-bits against a fair coin (Hoeffding's bound, which never understates a p-value); Pearson's chi-square on its
   byte counts, two-sided, when it has 1,280 bytes or more; and whether zlib can save 8 bytes from it, which fewer than
   2⁻⁵⁵ of all strings allow. With *M* p-values computed in a capture, each must fall below `0.001 / M`
   (Bonferroni), so **an honest capture of any size raises a false alarm at most once in 1,000 captures** (`--alpha`
   changes the rate). For a thousand envelopes, *M* is 2,000 and each p-value must fall below 5 × 10⁻⁷. The chi-square
   p-value is the asymptotic one; against 10 million random 4,096-byte ciphertexts, and 3 million each of 1,280 and
   8,192 bytes, it fell below 10⁻⁵ in 101, 33 and 26 of them (the rate predicts 100, 30 and 30), and below 10⁻⁶ in 8,
   4 and 3 (10, 3 and 3). The tests find structure, such as zeros, text, a repeated block or plaintext JSON. A slight
   bias in a short ciphertext, a 48-byte slot for one, is beyond them.

## What it proves, and what it does not

- **It proves** that what this device sent, while you watched, was ciphertext plus the metadata `SPEC.md` §3 lists.
- **It does not prove** that the app will send the same tomorrow, or nothing to another host. Repeating the check
  helps. Nor can a capture show that a random field carries nothing, since data sealed under a key it cannot see also
  looks random, or which key a ciphertext is sealed under. The published sealing code and its independent audit cover
  what a traffic capture cannot.
