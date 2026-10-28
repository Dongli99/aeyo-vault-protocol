# Check it yourself

This file tells a person how to verify, without the app's source code, that what their device sends to Aeyo's vault
service is ciphertext, plus only the metadata `SPEC.md` §3 lists. It rests on three rules the app keeps (`SPEC.md`
§14): it pins no certificate for the vault service, it trusts user-added certificate authorities on Android, and,
where vault requests go through Oblivious HTTP, it offers a setting that sends them directly.

## The check

1. **Set up an intercepting proxy,** such as mitmproxy, on a computer, and trust its certificate authority on the
   device:
   - on iOS, install the profile, then turn on full trust under Certificate Trust Settings;
   - on Android, install it as a user certificate.
2. **Plant markers.** In a private list, add items with strings nobody else would use, such as `zebra-q7xk-marker`, a
   long note, and an unusual store name. Give a device an unusual name.
3. **Use the app normally.** Let it sync. Pair a second device if you have one.
4. **Search every captured request, to every host, for the markers,** in UTF-8, UTF-16, base64 and hex.
   - They must not appear in any request to the vault service.
   - Anywhere else, they may appear only where you shared them. A shared cart's items go to the relay, by design.
5. **Run this repo's inspector** over the vault requests. It is a standard-library Python script, published with the
   reference implementation. It parses each request by `SPEC.md` §5, §6, §7 and §13, and checks that:
   - the clear fields are exactly those `SPEC.md` §3 lists;
   - every encapsulated key, in a slot or a pairing message, is an X25519 public key: its top bit is zero (RFC 7748
     §5), and it lies on the curve;
   - each ciphertext's bytes, and only the ciphertext's, are statistically indistinguishable from random;
   - each envelope's length is a size class (`SPEC.md` §5.4).

## What it proves, and what it does not

- **It proves** that what this device sent, while you watched, was ciphertext plus the metadata `SPEC.md` §3 lists.
- **It does not prove** that the app will send the same tomorrow, or nothing to another host. Repeating the check
  helps. Beyond that, the published sealing code and its independent audit cover what a traffic capture cannot.
