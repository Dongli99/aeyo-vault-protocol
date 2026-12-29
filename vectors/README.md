# Test vectors

JSON, `{"kind", "about", "vectors": [...]}`, with every byte in hex. They pin the sealing code's bytes, so that a
second implementation, such as the vault service, can be held to the same ones. Each vector has a `name`.

- **Where they come from.** `examples/gen_vectors.rs` writes them from fixed, labelled seeds (`tests/common/vecgen.rs`);
  nothing is typed by hand but a few constants of other standards. `tests/regenerate.rs` fails on any difference.
- **No real keys.** Every key is derived from a seed such as `"envelope author key"`, and means nothing.
- **How a vector is read.** A positive vector gives its inputs and the bytes they must produce. A negative vector gives
  an input and the reason it is refused or held: `{"error": "<name>"}`, `{"refuse": "<name>"}`, `{"hold": "<name>"}`,
  where the names are the variants of `Error`, `Refusal` and `Hold` in `src/`. The log's vectors name a state by a log in
  `log.json` and the number of its entries applied; a verdict is `append`, or a status (`410`, `409`, `403`, `400`) with a
  reason, or a member's `apply`, `broken` or `unknown`. Each negative breaks one rule, so its
  reason does not depend on the order in which an implementation checks.

| File | Kind | What it pins |
|---|---|---|
| `generation.json` | `generation` | §4.2: `PRK_g`, `batch_root`, `log_root`, `commit` |
| `object.json` | `object` | §4.3: the per-object key, a sealed object, and each way one fails to open |
| `hpke.json` | `hpke` | §4.4: single-shot HPKE in base and PSK mode, and its refusals |
| `x25519-key.json` | `x25519-key` | §4.4: X25519 key validity, each invalid encoding |
| `sec1.json` | `sec1` | §4.6: SEC1 decompression and validation of a P-256 key |
| `ecdsa-p256.json` | `ecdsa-p256` | §4.5: verification, the low-S rule for entries, normalization |
| `ed25519.json` | `ed25519` | §4.5: the one verification rule, each of its four checks, and Chalkias et al.'s twelve cases |
| `size-class.json` | `size-class` | §5.4: the padded length of an unpadded one |
| `envelope.json` | `envelope` | §5: envelopes end to end, and each refusal and hold |
| `envelope-seal.json` | `envelope-seal` | §5.1, §13.3: the writer's refusals at seal (`n = 0`, a first batch's `prev`), and the 16 MiB boundary |
| `recovery.json` | `recovery` | §8.1, §8.2: typed input to the stored form, and the keys a code derives |
| `entry.json` | `entry` | §6.2: an entry of each kind, end to end: slots, sealed parts, code proof, signature, hash |
| `log.json` | `log` | §6: a log as state after each entry, a full vault of 15, and folds that stop |
| `log-service.json` | `log-service` | §6.4: the service's verdict on an entry, `410` then `409` then `403` then `400`, each rule broken alone |
| `log-member.json` | `log-member` | §6.5, §6.7: a member's verdict, and a removed device's check of its own removal |
| `slot.json` | `slot` | §6.3, §4.2: slots in label order and the cap of 15, the commitment, and the walk back |
| `pairing.json` | `pairing` | §7: the QR payload, the pairing message and the pairing check |
| `anchor.json` | `anchor` | §6.5, §7 step 5, §8.3 step 3: a log trusted only from an anchor the device holds, and a new device's join on its pairing entry |
| `sealed-parts.json` | `sealed-parts` | §6.2: an entry's previous secret and name each open under their own key and under no other |
| `rules.json` | `rules` | §6.4, §6.7: which devices a removal removes, whether the writer stops, whether a rotation is due |
| `request.json` | `request` | §13.2: signed bytes, `Aeyo-Auth`, verification and its special cases |
| `encoding.json` | `encoding` | §13.1: base64url path parameters and decimal query parameters, strict |
| `wire.json` | `wire` | §13.3: the bodies the endpoints name, written and read both ways, and each body a parser refuses |
| `qr-text.json` | `qr-text` | §7: the QR payload as the text a scanner returns, with its link prefix, at its longest, and each text refused |

**Format 2's files** (`CART.md`) are named `cart-*.json`; their sections are `CART.md`'s. Its log's vectors name a state
by a log in `cart-log.json` and the number of its entries applied. One check needs more than 32 seats before the entry,
which no vector file holds: the 4,096 bytes (`tests/cart_log_vectors.rs`).

| File | Kind | What it pins |
|---|---|---|
| `cart-keys.json` | `cart-keys` | §4.2 to §4.4: the account root, the join value in each of its three contexts, the membership's and invite's keys and ids, the vault id, and the draws of `s` and a lane |
| `cart-generation.json` | `cart-generation` | §4.5, §6.3: a generation's derivations, the object key, the previous secret's key, a slot's `info`, lane tags |
| `cart-root.json` | `cart-root` | §4.3: the generation the latest root entry starts, over version 1 logs, one per rule and its negatives |
| `cart-request.json` | `cart-request` | §9.2: signed bytes, `Aeyo-Auth` for each authoriser, verification and each refusal |
| `cart-link.json` | `cart-link` | §7.4: the link and its text, at its longest, a name cut, and each thing a writer or reader refuses |
| `cart-envelope.json` | `cart-envelope` | §5: envelopes end to end, and each refusal and hold, the lane seen under another membership included |
| `cart-snapshot.json` | `cart-snapshot` | §5.4: snapshot parts and coverage, end to end, each coverage and part refusal of a reader, and each of a writer |
| `cart-envelope-seal.json` | `cart-envelope-seal` | §5: the writer's refusals at seal, the 16 MiB boundary, and a reseal under a later generation after a re-key |
| `cart-entry.json` | `cart-entry` | §6.2: an entry of each kind, end to end: fields, slots, sealed previous secret, proof, signature, hash; verification under a key; and the key `POST /v2/carts` reads from a genesis |
| `cart-entry-parse.json` | `cart-entry-parse` | §6.2: each thing a reader refuses as an entry, whatever its log says |
| `cart-slot.json` | `cart-slot` | §6.3: slots in label order, an entry's secrets opened and checked against its commitments, and the walk back |
| `cart-log.json` | `cart-log` | §6: logs as state after each entry, a full cart of 32 seats, the drop rules, the key a batch of a generation verifies under, and an invite's standing |
| `cart-log-anchor.json` | `cart-log-anchor` | §6.5, §7.5: a log trusted only from each of the four anchors, each anchor refused, and folds that stop |
| `cart-log-service.json` | `cart-log-service` | §6.4: the service's verdict on an entry, `410` then `409` then `403` then `400`, each rule broken alone and the order with two |
| `cart-log-member.json` | `cart-log-member` | §6.5: a member's verdict with what it opens, and a removed member's check of its own removal |
| `cart-rules.json` | `cart-rules` | §6.1, §7.7: which memberships a removal removes, whether the writer stops, whether a rotation is due, which invites have expired |
| `cart-wire.json` | `cart-wire` | §9.3: the lookup's request body, written and read both ways, and each body a parser refuses |
| `version3.json` | `version3` | `SPEC.md` §4.2, §5.1, §6.2, §7, §13.3: what version 3 adds, from the two derivations to an assistant's link |
| `cart-version3.json` | `cart-version3` | `CART.md` §4.3, §5.1, §6.2, §6.3: the two roots, the assistants' keys and id, each yes, an answer of none, and an assistant's envelope, in its own lane and in one that is not its assistants' id's |

**Two conventions.** An X25519 secret is given as RFC 7748 §5 clamps it; RFC 9180 Appendix A lists the same scalar
before clamping, and the two behave the same in X25519. A signature is the 64 bytes `r ‖ s`.
