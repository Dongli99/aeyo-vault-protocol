# Aeyo vault protocol

**Draft 0.1.** A design for review, with no implementation yet. Sections 2 and 3 settle the two questions everything
else depends on: who is trusted for what, and what the vault service may know. Sections 4 to 14 build on them.
Decisions that belong to the project's owner are open and collected in §15. A reference implementation and its test
vectors come next, against this design as it is ruled.

## 0. Reading this spec

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are used as described in BCP 14 (RFC 2119, RFC 8174), and only
when they appear in capitals.

| Term | Meaning |
|---|---|
| **the person** | The one person a vault belongs to. |
| **vault** | One person's private data, held by the vault service as ciphertext. One vault per person. |
| **device** | One install of the app on one phone, tablet or computer. Each has its own keys. |
| **member** | A device that is in the vault's current membership. Every member belongs to the person. |
| **removed device** | A device the membership log has removed. It may be lost, sold, retired, or in a thief's hands. |
| **the vault service** | The server that stores a vault's ciphertext and orders a few events in it. Aeyo runs it. |
| **the relay** | Aeyo's shared-cart relay, a separate service run by the same company. It carries shared carts between people. It is not part of this protocol, and this protocol gives it nothing. |
| **the merge layer** | The code on each device that merges a vault's contents once they are opened. It is closed source and not part of this spec. This spec states only what it needs from this layer (§1.3). |
| **batch** | The unit the merge layer hands to this layer: opaque bytes, written by one member. |
| **generation** | A numbered period of the vault's keys. Each membership change begins a new one (§3.4). |
| **the recovery code** | A code the person keeps, which can act for the vault when no device can (§3.6, §8). |

**Notation.**
- Integers in this layer's own formats are unsigned and big-endian: `u8`, `u16`, `u32`, `u64`. Roughtime's messages
  keep RFC 10049's own byte order.
- `||` is concatenation.
- `H` is SHA-256.
- A label such as `"aeyo-vault/1 batch"` is its ASCII bytes, with no terminator.
- HKDF is RFC 5869 HKDF with SHA-256.

**A decision marked "Open: the owner's call"** belongs to the project's owner, not to this spec's author. Each carries
its options and a recommendation, and §15 collects them.

## 1. What this protocol does

### 1.1 Its job

A person's devices keep their private data in sync through a server that can read none of it. This protocol defines:
- what leaves a device;
- how it is sealed;
- which keys seal it, and who holds them;
- how devices join and leave a vault;
- how a person recovers a vault after losing every device;
- what the vault service stores, what it is told, and what it can work out.

### 1.2 Two layers, one boundary

```
 device                                                                 vault service
┌───────────────────────────────────────────────┐                     ┌────────────────────┐
│  merge layer (closed)                         │                     │  stores ciphertext │
│     │ batch: opaque bytes, with author d and   │                     │  orders the log    │
│     │ number n                                 │                     │  attests the time  │
│     ▼                                         │   sealed envelopes  │                    │
│  this layer: keys · sealing · membership ·    │ ──────────────────► │                    │
│  pairing · recovery · time · fetch            │ ◄────────────────── │                    │
└───────────────────────────────────────────────┘                     └────────────────────┘
```

The merge layer hands this layer a batch as **opaque bytes**. This layer relies on two facts about a batch and no
others:
- **`d`, its author:** the 16-byte id of the device that wrote it;
- **`n`, its number:** 1 for the author's first batch, then contiguous.

This layer carries `d` and `n` in the sealed envelope, as fields of its own, and never reads the batch's bytes.

### 1.3 What the merge layer requires of this layer

These are requirements, stated as interfaces. Later sections cite them as M1 to M13.

- **M1. Sealing and opening a batch.**
  - Sealing takes a batch's bytes as opaque, and opening gives them back intact or refuses them.
  - Opening authenticates the author `d` as a member of the vault at the time the batch was written. The merge
    layer never trusts a `d` that this layer has not verified.
  - **A removed device's later batches are refused.** This spec says which party refuses, and by what order.
  - The order cannot come from inside a batch. A removed device keeps every key it ever held, so it can seal a new
    batch under an old key, while members must still open every batch sealed under that key before the removal.
- **M2. Device ids.**
  - 16 random bytes per device, fixed for its membership and never reused.
  - Every member knows every member's id through the membership log.
  - A restored or cloned install is a new device: it pairs, and gets a new id.
  - The merge layer reports a batch under a `(d, n)` it has already seen that holds other bytes. This layer says what
    a device does with that report.
- **M3. Attested time.**
  - A time in milliseconds that the vault service attests.
  - How a device verifies that the service stated it and that it is fresh.
  - A guarantee that a device holds an attestation which passed M10's check before its first write, through pairing
    or recovery.
- **M4. No key for identifiers.** The merge layer needs no secret from this layer beyond what sealing uses.
- **M5. Filling a gap.**
  - A way to fetch author `d`'s batch `n`, so a device can fill a gap in an author's numbers.
  - A way for a device to see that the vault service withheld or rolled back a batch.
  - M9 bounds what the fetch may expose.
- **M6. Snapshots.** Where a snapshot is kept, and when a device may start from one instead of every batch. A snapshot
  is a batch like any other to this layer, and M8 pads it.
- **M7. The vault's own life:**
  - adding and removing a device;
  - recovery;
  - erasing everything. **Devices wipe on an authenticated erase, and never on a missing vault.**
- **M8. Padding.** Every batch, not only a snapshot, is padded to a size class before sealing. An AEAD ciphertext is
  its plaintext's length plus a constant, so an unpadded batch tells the service what it holds.
- **M9. What the gap fetch may expose.**
  - The vault service may hold only a handle that names a batch without naming its author or its number to anyone
    outside the vault.
  - The service still learns how many batches there are, and when they arrive.
- **M10. An independent check on the attested time.**
  - The attestation is checked against a time source the vault service does not control. The check is required for
    every use of the attestation.
  - A device keeps the last attestation that passed.
  - An attestation that fails the check, by differing from the independent source by more than the slack, is never
    used. So is one that could not be checked.
- **M11. Timing across the two transports, both ways.**
  - Joining the relay's log with the vault service's arrivals would link a vault to a relay account.
  - A vault upload that a relay delivery causes MUST NOT be timed by that delivery.
  - A relay message that a vault delivery causes MUST NOT be timed by that delivery.
  - No vault fetch is begun because the relay delivered something.
  - Some single acts write to both transports at once.
  - This layer chooses the remedy, for all of them.
- **M12. What a snapshot carries besides its contents.** Two things:
  - the record of which batches of each author it reflects;
  - every batch the merge layer holds unapplied.

  A snapshot either carries both, or this layer keeps both beside it. Otherwise a device that starts from a pruned
  log cannot tell a pruned batch from a withheld one.
- **M13. The horizon report.** The merge layer can stop taking a device's writes and report it. The report MUST reach
  the person, not only a log.

### 1.4 Constraints on the design

- **Standard primitives only.** Constructions specified by an RFC or by NIST, in widely deployed libraries. Nothing
  bespoke where a standard exists.
- **One sealing implementation.** One Rust crate serves iOS, and later Android. Every primitive this spec names MUST
  exist in a Rust library that is fit for that crate, or the spec says what follows when it does not (§4.7).
- **An independent audit** of this spec and the sealing crate comes before launch.
- **Settled premises, which this spec does not reopen:**
  - one vault per person, whose members are that person's own devices;
  - pairing by QR code, with no help from Apple or Google;
  - a recovery code, escrowed in iCloud Keychain or Android's Block Store wherever the platform makes that
    available.

## 2. Threat model

### 2.1 What is protected

1. **Content:** every batch and snapshot, and the membership log's private part.
2. **Authorship:** which member wrote which batch, and how many batches each member wrote.
3. **Integrity and completeness:** no member applies a batch that a member did not write, a batch that was altered,
   or a removed device's later batch. A device can detect a batch that was withheld from it.
4. **Control:** only the person can change who belongs to their vault, or erase it.
5. **Time:** no device writes under a time that only the vault service vouches for.
6. **Unlinkability from other Aeyo services:** the vault is not linked to the person's relay account, or to anything
   else Aeyo holds about them.

### 2.2 Who is trusted for what

| Party | Trusted for | May learn | Promised against it | Not promised |
|---|---|---|---|---|
| **The person's own devices** (members) | Everything. They hold the keys and the plaintext. | Everything in the vault. | A member cannot write as another member, and cannot remove the recovery code's authority (§3.6). | Protection from a member's own writes. A faulty or hostile member writes like any other, and what it writes stands. M13 is how the person hears that the vault stopped taking writes. |
| **The vault service operator** (Aeyo, anyone who breaches the service, anyone who compels its operator) | Storing and serving ciphertext. Ordering the membership log (§3.4). Attesting a time, which is checked independently (M10). | §13.4's table and nothing more: no content, no author, no number, no device count. | §2.3's list. In short: it cannot read, forge, alter, misattribute, or let a removed device back in for a member that holds the removal. It cannot set a device's time alone. A withheld, rolled-back or forked view is detected when devices' views meet. | Availability. Deletion: an erase removes ciphertext only as far as the operator honours it (§3.7). Hiding a request's network address and timing (§11). A lone device cannot prove it saw everything (SUNDR §3.2). |
| **The network** (anyone on the path) | Nothing. | That a device talks to the vault service, and when, and how much. Nothing more while TLS holds, and only §13.4's table if TLS fails. | The same as against the vault service. No guarantee of content or authorship rests on TLS. | Hiding the person's network address. |
| **The relay operator** (the same company) | Nothing, as far as this protocol is concerned. | Nothing from this protocol. No vault id, key, credential or handle ever reaches the relay, and no relay identifier reaches the vault service. | That the two services share no identifier. | Unlinkability by network address and timing. One operator can hold both logs. M11's remedy, and what it lets Aeyo claim, is open (§11, O5). |
| **A removed device** | Nothing, from its removal on. | What it held before its removal. Nothing written after. | Every member that holds its removal refuses its later batches. It cannot rewrite its own earlier batches, read anything sealed after its removal, or change the membership (§3.4, §3.5). | Taking back what it already held: no protocol can make a device forget. Undoing what it wrote while a member: those writes stand. |
| **A stolen device, unlocked, before its removal** | Whatever its thief can reach through it. | Everything in the vault, as any member does. | Without the device owner's authentication (biometry or passcode), it can change neither the membership nor the recovery code, and cannot erase. Where the device has biometry set up, the code cannot be shown or used without biometry (§8.4). With the owner's authentication, it can remove the person's other devices, but not for good while the thief lacks the code: the recovery code outranks every device (§3.6). | Its ordinary writes until it is removed: they stand. So a thief who knows the passcode can destroy the person's data, by deleting it or by erasing the vault, and the code cannot undo either (§3.7). On a device with no biometry, the passcode also shows the code. Where the platform's theft protection is off (Stolen Device Protection on iOS, Identity Check on Android), the passcode alone can take the person's platform account, and with it the escrowed code (next row). |
| **Apple or Google as escrow hosts** | Holding the escrowed recovery code end to end encrypted, where the platform states that it does. | Nothing, while their end-to-end encryption holds. That an item exists. | This layer escrows only where the platform states end-to-end encryption: iCloud Keychain, which Apple lists as end to end encrypted under standard data protection, and Block Store only when it reports end-to-end encryption as available (§8.4). | Protection from anyone who controls the person's platform account and a device passcode. Escrow puts the code's authority inside the platform's own account security. A device passcode alone can be enough to take the account where the platform's theft protection is off: Apple recovers an escrowed keychain with the Apple Account and a device passcode. |
| **The independent time sources** (§9) | Checking the attested time, together with the vault service. | That a device asked for the time, and when, and from which network address. | A wrong source alone makes the check fail, so the device keeps its last good time. It never makes the device use a wrong one. | Protection when the vault service and enough of the sources are wrong together. |

**What the person trusts beyond this table.** Two things sit outside any protocol:
- **The app on their device**, which is closed source. It sees the plaintext. A protocol cannot stop the app from
  sending plaintext elsewhere. What this spec makes checkable is narrower: the sealing code is published, it is
  audited, and anyone can check that what their device sends is ciphertext (§14).
- **The device's operating system and hardware**, including the Secure Enclave or Android Keystore that holds the
  device's keys.

### 2.3 The requirements, and the threat behind each

| Requirement | The threat it answers | What this protocol promises |
|---|---|---|
| **M1:** refuse a removed device's later batches | **A removed device.** It keeps every key it ever held, and keeps writing. The person removed it because it was lost, sold or stolen, so its later writes are not the person's. | Every member that holds the removal refuses them. An honest service stores none of them, because it refuses the retired credential. A dishonest service can show one to a member only by also hiding the removal from that member, which is a fork: detected, not prevented (§3.4, §3.5, §10). |
| **M5:** fill a gap; see withholding | **The vault service withholding, rolling back, or forking.** It decides what each device is shown. | A device detects a gap in an author's batches, a batch replaced, and a fork, as soon as its view meets another device's. **It cannot prove that it saw everything while it is alone.** No construction can: SUNDR shows that a server can discard a client's changes undetectably whenever the other clients have no other evidence of its activity, and calls fork consistency *"the strongest notion of integrity possible without on-line trusted parties"* (Li et al., OSDI 2004, §3.2). MLS states the same of its delivery service (RFC 9420 §16.9). |
| **M9:** the fetch names no author or number | **The vault service profiling the person's devices:** which device wrote each batch, how often each is used, and when each is active. | Nothing this protocol sends names a batch's author or number to the service (§3.4, §10.1). **The network address is a side channel this protocol does not close by itself.** Requests from one phone on one network share an address, so the service can group them. §11's Oblivious HTTP remedy closes it, and is open (O5). |
| **M10:** check the attested time independently | **The vault service lying about the time.** A time in the past held to one device makes that device's writes lose. A time in the future makes them win, and drags every device that learns them forward. | No device uses an attestation that independent sources contradict by more than the slack. The service and the independent sources have to be wrong together (§9). |
| **M11:** no transport timed by the other | **One operator joining two logs.** The relay knows which relay account a message went to. The vault service sees a batch arrive seconds later. Joined, they link a vault to a relay account, which is a platform user identifier. | No upload is timed by the other transport (§11.1). Unlinkability is not promised: what Aeyo may claim depends on the remedy chosen (O5). Loopix gets its anonymity from cover traffic and brief delays, and defines it against other senders who are online at the same time (Piotrowska et al., USENIX Security 2017, Abstract and §2). Delay alone, and one person's traffic alone, give neither. |

### 2.4 Outside this threat model

- **Denial of service.** The vault service can delete, withhold or refuse anything. Devices keep working offline, and
  never wipe because the vault is missing (M7).
- **Metadata below §13.4's table:** the network address and timing of each request (unless O5 adopts Oblivious HTTP),
  and the size class of each batch (§5.4).
- **Side channels on the device**, and a compromised operating system.
- **Content read after a member is compromised.** Members keep every generation's key, so that a device can read the
  vault's history. So a member compromised later reveals everything written before. Removal and rotation protect what
  is written after a removal. Nothing protects what came before.
- **Quantum adversaries.** The primitives in §4 are classical. A recorded vault's confidentiality against a future
  quantum computer is not promised.

## 3. What the vault service may know

### 3.1 The question

The vault service must refuse a removed device's later uploads (M1), and accept an erase only from the person (M7).
It must not learn which device wrote a batch, or the batch's number (M9).

These pull against each other:
- **To refuse, the service has to recognise something.** Every surveyed system that refuses uploads gives its server
  something that identifies the writer: an account (1Password, Keybase), a device list (WhatsApp), or a credential
  policy (MLS, RFC 9420 §16.11).
- **A blind server that refuses has no precedent.** Signal's sealed sender hides the sender, but only by giving up
  sender authentication.
- **What the service recognises, it can count.** A credential per device, checked on every upload, tells the
  service each batch's author and, by counting, its number.

### 3.2 Four facts every design faces

1. **Until a removal is ordered, the device being removed is a member.**
   - Whatever the service knows, that device's uploads before the removal are a member's uploads.
   - Where a member may remove a member, it can also race the removal with a membership change of its own.
   - That race belongs to the authority rules (§3.6), not to what the service knows. No option below removes it.
     §3.5 bounds it.
2. **Members cannot tell when a batch was written.**
   - A removed device writes whatever it likes inside its own batches, including any time.
   - It seals them under keys members still need for older batches.
   - So in any design where members simply trust the service's order, a dishonest service can accept a removed
     device's batches indefinitely. **Members need an order of their own, which the service cannot extend.**
3. **No candidate AEAD commits to its key** (Albertini et al., USENIX Security 2022, §3.4).
   - A batch's generation MUST be named in its header and bound as associated data, never inferred from which key
     opens it (§4.4).
4. **A dishonest service can always fork.**
   - Whatever it is told, it can show two devices two different histories.
   - The design can make a fork the only way to cheat, and make it visible when views meet (§10). It cannot prevent
     one.

### 3.3 The options

| | What the service learns | What it can refuse | What it cannot refuse | Standard primitives? | Verdict |
|---|---|---|---|---|---|
| **A. Per-device keys the service knows** | Which device made every upload and fetch. By counting, each batch's number. | Every request from a removed device, the moment its removal lands. | Nothing a member does. | Yes: signatures. | **Fails M9.** |
| **B. A credential per generation; the service checks each rotation against members' keys** | Every member's public key, so the device count, and which member changed the membership, and when. Not who uploaded. | Uploads under a retired generation. A rotation not signed by a member's key. | A dishonest service's own acceptance of old-generation batches, unless members hold a cutoff (fact 2). | Yes. | Works, but learns more than E for nothing E lacks (below). |
| **C. A signature that proves "some current member signed" and hides which** (ring or group signature) | The member set's public keys, so the device count. Not who signed. | Any request not signed by a current member, with no shared secret. | The same as B, without a cutoff. | **No.** No RFC or NIST ring or group signature exists. BBS, the nearest, is an IRTF Internet-Draft (draft-irtf-cfrg-bbs-signatures-13, October 2026) on BLS12-381, a curve neither phone platform keeps keys for in hardware. | **Excluded** by §1.4. Worth revisiting if one is standardised. |
| **D. One-use anonymous tokens** (Privacy Pass issuance, RFC 9578), issued to each device and spent once per upload | Each device's issuance count, which is close to its batch count unless issuance is padded. | Issuing to a removed device. | Tokens already issued, until they expire. Bounding that ties expiry to a generation, which is E plus an issuance protocol. | Yes, but it adds blind RSA or a VOPRF. | Two more primitives buy nothing E lacks. |
| **E. A credential per generation, checked by the service alone; authority and a removal cutoff, checked by members** | The vault's id, its current generation and that generation's public credential, the recovery code's public key, when the membership changes, and §13.4's batch metadata. **Not the device count, which member did anything, or any batch's author or number.** | Uploads, fetches and log appends under a retired generation. Anything from a party holding neither the current credential nor the recovery code. | The same as B. Here, though, members hold a cutoff, so what a dishonest service accepts anyway is refused by every member that holds the removal. | Yes: signatures, a hash, HPKE (RFC 9180), and an AEAD. | **Recommended.** |
| **F. The service knows only handles**, the sealed-sender shape | Nearly nothing. | Nothing. Any client can write anywhere. | Everything, including an erase it cannot authenticate. | Yes. | **Excluded.** It fails M1 and M7 at the service. |

**Why B buys nothing over E.**
- B's service can tell a member's rotation from one signed only with the shared generation credential.
- Only members hold that credential. So the difference matters only to an attacker who has a member's credential but
  not that member's own key: code running inside a member.
- That attacker can already write anything as the member, which is worse than anything a rotation can do.
- Meanwhile B tells the service the device count, and which device acted, on every membership change.

**The shared credential, examined.** A shared per-generation credential looks weak because the removed device holds
it too. That is not where it fails:
- Before the rotation, the device is a member under every option (fact 1).
- After it, the old credential is retired, so the device can no longer use it.

What a credential alone cannot do is stop a dishonest service from accepting old-generation batches after the
removal (fact 2). §3.4's member-held cutoff closes that, and A, B and C would need it as well.

### 3.4 The recommendation: E, in full

**What the service holds for each vault:**

| Held | In the clear | Why |
|---|---|---|
| The vault id | Yes: 16 random bytes, chosen by the device that creates the vault | Naming the vault. |
| The recovery code's public signing key | Yes | Accepting the code's acts when no device can act (§3.6). |
| The current generation number, and every generation's credential public key | Yes | Refusing every generation but the current one. |
| The membership log | Each entry's public header in the clear, and its body sealed (§6) | Ordering membership changes, and verifying who authorised each one. |
| The batches | Each one's generation, handle, padded ciphertext, arrival time and arrival sequence (§5) | Storing and serving. |

**The generation credential.**
- Each generation has a secret, which every member holds and no one else does.
- A signing key pair is derived from that secret (§4.2). Its public half is in the log, and the service holds it.
- Every upload, fetch and log append carries a signature under the current generation's credential, or under the
  recovery code's key.
- So the service knows that a member made a request, and never which member.

**A membership change is two log entries,** a **closing entry** and then a **settling entry**:
- **The closing entry** starts a new generation. It carries the new generation's secret, wrapped to each remaining
  member and to the recovery code. It also names who is added and who is removed, sealed.
- **The settling entry** follows in that new generation. It names each removed device's **final heads**: its newest
  batch number and hash. For an add it names none.
- Every change has the same two-entry shape, adds included, so the service cannot tell an add from a removal. If it
  could, it would learn the device count by counting from the vault's first entry.

**The service's rules for appending to the log.** Every entry MUST continue the log's head: its index is the head's
plus one, and it names the head's hash. Beyond that:

| Entry | Authorised by | Accepted when |
|---|---|---|
| **Closing** (or erase, §3.7) | The current generation's credential | No closing or erase entry authorised by a credential has landed in the last **T = 60 seconds**. |
| **Closing** (or erase) | The recovery code's key | At any time. |
| **Settling** | The current generation's credential, or the code's key | No settling entry has landed for this generation. At most one per generation. |

**When a closing entry lands, the service, in one step:**
- appends it;
- makes its generation current;
- retires the generation before it.

From then on:
- **A retired credential can read the log up to and including the entry that retired it, and nothing else.** That
  entry is how a member that was offline finds its new key, or learns it was removed.
- **Every other request under a retired credential is refused.** That includes a member's own upload that was in
  flight across the rotation. That member reads the log, takes its new key, reseals the same signed batch under the
  new generation, and uploads it again. The `(d, n)` and the signed content are unchanged, so nothing reads as a clone
  (§5.3).

**Batch uploads never affect the log.** No append waits on them, or fails because of them.

**At members, each author's batches form a chain, and the settling entry pins the removed device's chain.**
- Inside the sealed envelope, every batch names the hash of its author's previous batch (§5.3). An author's newest
  batch is therefore a signed head, which pins everything before it.
- **A member accepts a batch from `d` only if:**
  - its author signature verifies under the key the log lists for `d`; and
  - either `d` is a current member, or the batch is one of `d`'s final heads, or a batch one of those heads pins.
- **Between a closing entry that removes `d` and the settling entry that follows it, a member applies none of `d`'s
  batches it has not already applied.** Once the settling entry lands, the member applies those the final heads pin
  and refuses the rest.
- **A member applies a fetched batch only after it has applied every log entry up to the log head the service served
  with that fetch.** A member needs the current generation's key to open new batches anyway.

**How the cutoff becomes exact.**
1. When the closing entry lands, the old generation's set of batches is **closed**: the service accepts nothing more
   under it.
2. The device that closed fetches every batch, opens them, and reads each removed device's heads over that closed set.
3. It writes the settling entry.

Nothing can race the settling entry's content, because the set it describes no longer changes. If the closing device
stops before step 3, any member of the new generation, or the code, writes the settling entry instead. Under an honest
service, any device that writes it computes the same heads.

So with an honest service:
- every batch of `d` that any member applied before seeing the closing entry is in the closed set, and is pinned;
- every batch of `d` the service could serve after the closing entry is refused at upload;
- **every member makes the same call on every batch.** The merge layer needs exactly that, since it converges only on
  equal inputs.

**So, for M1:**
- **Members refuse, by the membership log's order.**
- The closing entry fixes that order against batch arrivals, by closing the old generation's set at the moment it
  lands.
- The service's own refusal of the retired credential is what keeps an honest service from storing anything members
  would refuse.

### 3.5 The race, worked through

| Moment | What a removed device, or any hostile member, can do | Why |
|---|---|---|
| Before the closing entry lands | Upload batches. They fall in the closed set, the final heads pin them, and every member accepts them. | It is a member (§3.2, fact 1). |
| Racing the closing entry | Land a closing entry of its own first, such as one that removes the device removing it. If it wins, the person's other devices may now be the removed ones. | Any member may remove any member (§3.6). |
| Delaying the removal | Only by landing entries itself. Uploads delay nothing. An unmodified app appends an entry only on its owner's confirmed act (§3.6), so it cannot. A modified client can win the race at every T boundary, indefinitely. | **Why this cannot be prevented:** the service cannot prefer the honest member's entry without telling members apart, and E exists so that it cannot (M9). Even a service that could tell them apart could not tell which one is honest: both are members. The one authority it can recognise and prefer is the recovery code. |
| Blocking the recovery code | **Nothing.** Within T of any credential-authorised closing entry, at most one settling entry can land, and the code's entry needs only the log's head. So the code lands on its first or second try, provided two round trips fit in T. If its first try starts after T has run out, a race begins a new window, and the code lands inside it. | §3.4's rules. The code is exempt from T. |
| After a bricking entry (below) | Nothing that stops the code, for the same reason. | The same. |
| After the closing entry lands | Nothing more is stored: its credential is retired. Its batches that are not yet applied wait at every member for the settling entry. | Rotation, and the pending rule. |
| After the settling entry | Nothing. Every member refuses its batches beyond its final heads. | The heads are member-signed, inside the log. |
| Rewriting its own past | Nothing. A different batch at an old number does not hash to what its successor names. | The per-author chain, pinned by the final heads. |
| Reading what follows | Nothing sealed after the closing entry. | The generation rotated, and it has no slot in the entry. |
| With a dishonest service's help | Have one member apply a batch beyond the final heads. That needs the service to also hide the closing entry from that member, which is a fork. When it comes to light, that member rebuilds its state without the refused batch (§10.4). | A dishonest service can always fork (§3.2, fact 4). MLS states the same of its delivery service, including suppressing the commit that would lock an attacker out (RFC 9420 §16.9). |

**What E leaves open, stated as limits:**
- **A hostile or faulty member can brick the vault.**
  - It does so with a closing entry whose new secret it wraps to no one else. The service cannot check the sealed
    slots, and could not under B either.
  - Members detect it, because they find no usable slot, and the recovery code repairs it.
  - MLS has the same property: a malformed commit can lock members out (RFC 9420 §16.12).
- **A member can omit the recovery code's slot.**
  - Members can check that the slot is present and well formed, but not that it opens.
  - The code then keeps its authority, but cannot read that generation.
  - What was written in a generation that neither a remaining member nor the code can open is lost with it.
- **A hostile member that keeps appending makes the log grow,** by at most one closing entry per T, until the code
  removes it.

### 3.6 Who may change the membership, and the recovery code's authority

**The recovery code is the vault's root.**
- Two keys are derived from the code (§8.2):
  - a signing key, whose public half is in the vault's first log entry, and which the service holds;
  - an HPKE key pair, to which every generation's secret is wrapped.
- **The code may:**
  - add a device;
  - remove any device;
  - start a new generation;
  - erase the vault;
  - replace itself.
- **The service accepts the code's entries at any generation, and they are exempt from T.** So no member can keep them
  from landing (§3.5).
- **No device may replace the code's key or remove it, whatever authentication the device presents.** That is what
  makes a device's eviction of the others temporary: the code can always undo it.
- **Devices do not keep the code.** It is shown once, when the vault is created. Otherwise it is held in escrow,
  which is automatic wherever the platform makes it available (§8.4), or by the person, on paper.

**Members, with the device owner's authentication.**
- A member may add a device, remove any member including itself, and erase.
- Each of these acts MUST be confirmed by the device owner's authentication at the moment of the act: biometry or the
  device passcode.
- Both platforms provide it:
  - On iOS, a Secure Enclave key can be created so that it is usable only when the system can authenticate the user
    with Touch ID or Face ID, or the fallback passcode (Apple, *Protecting keys with the Secure Enclave*;
    `SecAccessControlCreateFlags.userPresence`).
  - On Android, `KeyGenParameterSpec.Builder.setUserAuthenticationRequired` makes a key usable only after the user has
    authenticated.
- §4.1 settles how a device applies it.
- **What this means for a stolen phone:**
  - A phone snatched while unlocked cannot change the membership or erase without its owner's authentication.
  - A thief who knows the passcode can remove the person's other devices, but only until the code removes the thief.
    That holds while the thief cannot reach the code, which on a device with biometry set up needs biometry (§8.4).
- **A device that removes itself** creates the new generation, so it knows that generation's secret. To be rid of a
  device that cannot be trusted to forget, remove it from another device.

**Ruled by the owner, 2026-10-26: (a). Who may remove whom (O3).**
- **(a) Any member may remove any member, and so may the code.** A lost phone is removed from any remaining device, at
  once.
- **(b) Only the code removes a device, and a member may remove only itself.** A thief can then evict no one. But
  removing a lost phone needs the code at the moment it matters most, and a thief who reaches the escrowed code
  (§8.4) holds its authority anyway.
- **Recommended: (a).** The code already bounds what (a) allows. (b)'s protection disappears wherever a thief can reach
  the escrow, and it costs every person who loses a phone.

**Ruled by the owner, 2026-10-26: (a). Replacing a lost code (O2).**
- **(a) Only the code replaces the code.**
  - A person who lost the code, and has no escrow, keeps using the vault, but has no recovery.
  - Their way back to a recovery code is to start a new vault from one of their devices, and pair the others to it
    again. That needs nothing new in the protocol.
- **(b) A member may replace the code with the owner's authentication, taking effect after a delay that the old code
  can cancel.**
- **(c) A member may replace the code with the owner's authentication, at once.**
- **Recommended: (a).** It is the only rule under which the code stays the root against every device.
  - (c) lets a thief who knows the passcode take the vault for good.
  - (b) brings back the race the root exists to end, and adds a pending state.
  - With escrow on, a device can read the code and replace it under (a) anyway. So (a) costs only the person who lost
    both the paper and the escrow.

### 3.7 Erase

**An erase is a log entry.** So it is ordered, cannot be replayed, and is authenticated twice:
- **At the service,** by the current generation's credential, under the same T rule as a closing entry, or by the
  code's key. So a removed device cannot erase.
- **At members,** by a member's signature made with the owner's authentication, or by the code.

**After an erase:**
- The service keeps the log, ending in the erase entry, as the vault's tombstone.
- A device that later reaches the vault reads the erase entry and verifies it against the log it holds. It then
  wipes at once, as O1 below rules.
- **A device that finds the vault missing, with no verifiable erase entry, does not wipe** (M7). It reports a missing
  vault. The service cannot forge an erase, since it holds neither a credential's secret nor the code.
- **Deleting ciphertext is a promise the operator keeps, not a cryptographic property.** A dishonest operator can keep
  ciphertext after an erase. It still cannot read it.

**An erase by the code** empties the service at once, and every device that verifies it wipes at once.

**Ruled by the owner, 2026-10-27: (a). How final a member's erase is (O1).** §3.7 above describes (a). The case that
mattered: a thief who knows a device's passcode erases the vault.

- **(a) Final at once.**
  - The service drops every batch, and every device wipes on seeing the entry.
  - The thief's erase is final, as the thief's deletions already are.
- **(b) The service keeps the ciphertext for N days, and every device wipes at once.**
  - The code alone can undo the erase within N days, and the person's devices then rejoin by pairing or recovery.
  - It protects a person who holds the code.
  - It costs a disclosure: Aeyo's servers delete the unreadable copy within N days, not at once.
- **(c) The service drops every batch at once, and the erasing device wipes at once.**
  - The person's other devices show the erase. Each wipes after N days, or at once if its own owner confirms on it.
  - Until then, the device can start a new vault from its copy.
  - It protects a person who has a second device, with or without the code.
  - It costs this: an erase-everywhere is not instant on the other devices.
- **Recommended: (a).** (c) was recommended first, and withdrawn after the cold design pass. A wait on the erase
  guards one route to a loss that has others:
  - The thief's ordinary writes stand (§2.2), so deleting the data needs no erase at all.
  - Removing the person's other devices reaches the same loss (§6.6), and so does erasing with the escrowed code.
  - Platforms do no more for their own apps' data. A passcode holder's deletions in Apple's Reminders reach every
    device at once. What platforms guard is the account, with biometry and a delay, and this spec does the same for
    the code (§8.4).
  - (b) would cost a disclosure, and (c) a pending state on every device, to guard that one route.

### 3.8 What the vault service learns

§13.4 publishes the full table of what the service stores and learns, as the claim. Under E, in short:
- **It learns:**
  - that a vault exists;
  - when its membership changes, but not whether a change adds or removes a device;
  - when the recovery code acts;
  - that a vault was erased;
  - how many batches there are, and each one's size class, generation, handle and arrival time;
  - when devices fetch;
  - the network address and timing of every request, unless O5 adopts Oblivious HTTP.
- **It does not learn:**
  - any content;
  - a batch's author or number;
  - how many devices the vault has;
  - which device made any request;
  - device names or device public keys;
  - anything that links the vault to the relay or to another Aeyo service, except by network address and timing (§11).

## 4. Keys and their schedule

### 4.1 Device keys

Each device holds two key pairs and a little state.

| Key | Algorithm | Where | What it does |
|---|---|---|---|
| **Signing key** | ECDSA on P-256 with SHA-256 (FIPS 186-5). The signature is the fixed 64-byte `r ‖ s` encoding. | Hardware where the platform has it: the Secure Enclave on iOS; StrongBox, or else the TEE, through Android Keystore. Never exportable. On iOS, `ThisDeviceOnly`. | Signs every batch the device writes, and every log entry it makes as a member. |
| **HPKE key** | X25519 (DHKEM(X25519, HKDF-SHA256), RFC 9180) | Software. Generated at random and stored in the platform keychain or keystore, `ThisDeviceOnly` and outside backups. | Receives each new generation's secret through its slot (§6.2). |

**Why P-256 for the signing key.**
- The Secure Enclave works only with NIST P-256 keys (Apple, *Protecting keys with the Secure Enclave*).
- StrongBox supports P-256 and no other curve for signing.
- So P-256 is the one curve whose keys can be hardware-bound on both platforms. Ed25519 would mean software keys.
- Hardware binding buys two things:
  - malware cannot copy the key off the device;
  - a restore onto another phone cannot carry it.
- The signature is made by the platform, and the sealing crate passes it the bytes to sign. The crate verifies P-256
  signatures itself.

**Why the HPKE key is software.**
- It protects a generation secret that the device must hold in memory anyway, to seal and open batches.
- Binding it to hardware would move no secret out of reach.
- It would split HPKE across the platform boundary.

**The device's state:**
- its device id `d`;
- its next batch number;
- the unacknowledged signed batches it may need to reseal (§3.4);
- its last attestation that passed (§9).

This state lives in storage excluded from every backup. **A device that finds its keys without its state, or its
state without its keys, discards both and pairs as a new device.**
- Apple documents that a `ThisDeviceOnly` item does not migrate to a new device. That is narrower than "never comes
  back": it can come back when a device is restored from its own backup.
- So this rule, and not the keychain, is what stops a restored install from reusing an old batch number under its old
  id (M2).

**The owner's authentication for authority acts (§3.6)** is required by the app at the moment of the act, before the
signing key signs.
- A second, presence-bound signing key would enforce it in hardware.
- What that would add is protection against modified code running on an unlocked member. That code could already
  write anything as the member. So the extra key buys nothing, and this spec does not add one.

### 4.2 The generation secret, and what is derived from it

A generation's secret `G_g` is 32 bytes from the closing device's CSPRNG. Everything else in the generation is derived
from it:

```
PRK_g        = HKDF-Extract(salt = vault_id, IKM = G_g)
cred_seed_g  = HKDF-Expand(PRK_g, "aeyo-vault/1 credential" || u32(g), 32)   → Ed25519 seed (RFC 8032 §5.1.5)
batch_root_g = HKDF-Expand(PRK_g, "aeyo-vault/1 batch"      || u32(g), 32)
log_root_g   = HKDF-Expand(PRK_g, "aeyo-vault/1 log"        || u32(g), 32)
handle_key_g = HKDF-Expand(PRK_g, "aeyo-vault/1 handle"     || u32(g), 32)
```

- **The credential** is the Ed25519 key pair whose seed is `cred_seed_g`. The service holds its public key (§3.4).
- **Old generations stay readable.** Each closing entry's sealed body carries the previous generation's secret
  (§6.2), so a member holding `G_g` can walk back to every earlier generation. This is the same shape as Keybase's
  per-user keys, where the previous seed is encrypted under the next generation's key. It is what lets a device added
  later read the vault's whole history.
- **A removed device** holds every secret up to its removal, and none after.

### 4.3 What rotates at a removal, and what does not

| Rotates with each closing entry | Does not rotate |
|---|---|
| The generation secret, and so the credential, the batch and log keys, and the handle key | Device keys |
| | The recovery code's keys, which only the code replaces |
| | Batches already sealed. They stay under their own generation, and members keep every generation's secret. |

**Nothing is resealed at a rotation.** Old batches are already readable to the removed device. Resealing them would
take nothing back, and would make every member re-upload the whole vault.

### 4.4 The AEAD, and why it can use a fixed nonce

Every sealed object uses a **fresh key, derived for that object alone:**

```
r      = 32 random bytes, carried in the object's clear header
K_obj  = HKDF(salt = r, IKM = batch_root_g (or log_root_g), info = "aeyo-vault/1 object key", L = 32)
seal   = ChaCha20-Poly1305 (RFC 8439), key K_obj, nonce = 12 zero bytes, AAD = the object's clear header
```

**Why this shape.**
- **The usual problem** is many devices sharing one key with random nonces.
  - NIST SP 800-38D §8.3 caps random-nonce AES-GCM at 2³² invocations per key, across every device that shares it.
  - The usual fixes are XChaCha20-Poly1305, with its 192-bit nonce, or AES-256-GCM-SIV.
- **Deriving a key per object removes that problem.**
  - Each key seals one object, so a nonce is never reused under a key.
  - A collision needs two equal 256-bit salts.
  - The AEAD can then be RFC 8439's ChaCha20-Poly1305, which every candidate library offers with its 96-bit nonce.
  - It is the same idea as HPKE's key schedule, which derives each context's AEAD key with HKDF (RFC 9180 §5.1).
- **The alternatives, and why not:**
  - **XChaCha20-Poly1305** has no RFC. Its draft, draft-irtf-cfrg-xchacha-03 (January 2020), has expired.
  - **AES-256-GCM-SIV** (RFC 8452) is RFC-specified. But its RustCrypto crate (0.12.1) states: *"No security audits
    of this crate have ever been performed."*

**The generation sits in the clear header, which is the AEAD's associated data.** Members choose the key by it, and
never by trying keys until one opens (§3.2, fact 3).
- The object key depends only on the generation and on `r`, and both are in that header.
- So every member derives the same key for a given object.
- So the AEAD's lack of key commitment cannot make two members read two different plaintexts from one ciphertext.

### 4.5 HPKE

- **Suite:**
  - KEM `0x0020`, DHKEM(X25519, HKDF-SHA256);
  - KDF `0x0001`, HKDF-SHA256;
  - AEAD `0x0003`, ChaCha20Poly1305 (RFC 9180 §7).
- **Base mode** wraps a generation secret into a slot (§6.2).
- **PSK mode** seals the pairing message (§7). RFC 9180 §5.1.2 requires a PSK with at least 32 bytes of entropy; the
  pairing secret has exactly that.

### 4.6 The key derivations, collected

| Derived | From | How |
|---|---|---|
| A generation's credential, batch root, log root and handle key | `G_g` | §4.2 |
| An object's key | the batch root or log root, and the object's `r` | §4.4 |
| A batch's handle | `handle_key_g`, `d` and `n` | §10.1 |
| The recovery code's signing key and HPKE key pair | the code | §8.2 |

Every derivation is HKDF, or a key generation the RFCs define from a seed: RFC 8032 §5.1.5 for Ed25519, and RFC 9180
§7.1.3 `DeriveKeyPair` for X25519.

### 4.7 The Rust libraries, and what follows from them

| Primitive | Library | Audit status as found |
|---|---|---|
| SHA-256, HKDF, ChaCha20-Poly1305, Ed25519 (from a 32-byte seed), ECDSA P-256 verification | `ring` 0.17. Its AEADs are AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305, all with 96-bit nonces. Ed25519 key pairs are built from a seed with `from_seed_and_public_key`. | Not established by this draft. It is to be confirmed for the pre-launch audit. |
| HPKE (RFC 9180) | `rust-hpke` or `hpke-rs` | **Neither has a published audit.** `rust-hpke`'s README: *"To the authors' knowledge, nobody has performed a paid audit of this crate."* `hpke-rs` describes only its libcrux backend as formally verified. |

**What follows:**
- The crate takes HPKE from one of these, holds it to RFC 9180 Appendix A's published test vectors, and puts it inside
  the pre-launch audit's scope.
- The alternative is to compose RFC 9180's base and PSK modes from `ring`'s primitives. That means writing the RFC's
  key schedule by hand, which is bespoke code where a library exists.

## 5. The sealed batch envelope

### 5.1 Layout

A batch, and a snapshot (§10.5), travel as one envelope.

**The clear header** is 70 bytes, and is the AEAD's associated data:

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | format version, `1` |
| 1 | 1 | object kind, `1` for a batch-store object |
| 2 | 16 | vault id |
| 18 | 4 | generation, `u32` |
| 22 | 16 | handle (§10.1) |
| 38 | 32 | `r`, the object key's salt (§4.4) |

**Then:** the ciphertext of the padded inner plaintext, followed by the 16-byte tag.

**The inner plaintext**, in order:

| Field | Size | Meaning |
|---|---|---|
| inner version | 1 | `1` |
| inner kind | 1 | `1` batch, `2` snapshot (§10.5) |
| `d` | 16 | author device id |
| `n` | 8 | batch number |
| `prev` | 32 | hash of the author's batch `n − 1` (§5.3); 32 zero bytes when `n = 1` |
| log head seen | 8 + 32 | the index and hash of the newest log entry the author had applied |
| view | 2 + 56·k | the author's view: `k` entries of (author id 16, highest contiguous batch number applied 8, that batch's hash 32) (§10.3) |
| coverage, unapplied | variable | snapshots only (§10.5) |
| payload length | 4 | |
| payload | variable | the merge layer's batch: opaque bytes |
| signature | 64 | the author's ECDSA P-256 signature (§5.2) |
| padding | variable | zero bytes, up to the size class (§5.4) |

A member MUST refuse an envelope whose padding is not all zero bytes, or whose fields overrun its length.

### 5.2 What is signed, and what is secret

```
M          = "aeyo-vault/1 batch" || vault_id || (inner plaintext from inner version through payload)
signature  = ECDSA-P256-SHA256(signing key of d, M)
batch hash = H(M)
```

| Part | The service sees | Members check |
|---|---|---|
| Clear header | Everything in it | The generation picks the key, and the vault id must match. |
| Ciphertext | Its length, which is a size class | The AEAD opens it under the generation's object key. |
| `d`, `n`, `prev`, view, log head, payload | Nothing | The signature verifies under `d`'s key from the log. `d` is accepted (§3.4). The chain holds (§5.3). |

**The signature is inside the ciphertext,** so the service cannot link batches to an author through it. The merge
layer's own copy of `d` and `n`, inside its payload, MUST equal the envelope's. A member that finds them different
refuses the batch.

### 5.3 The chain, and resealing

- Each batch's `prev` is its author's previous batch hash, so an author's batches form a chain, and a head pins it.
- The batch hash covers neither the generation nor the signature. So a batch resealed under a new generation stays on
  its chain.
- ECDSA signatures are randomised, and the hash covers no signature, so a fresh signature changes nothing either.
- **An author MUST NOT write the signed content of a batch twice.**
  - It keeps every signed batch until the service acknowledges it.
  - It reseals that same signed content when a rotation refuses it (§3.4).
  - Two different signed contents under one `(d, n)` are a fork in the author's chain. That is the evidence of a
    clone (§6.4).

### 5.4 Padding to a size class

Before sealing, the inner plaintext is padded with zero bytes so that the whole envelope's length is a size class:

```
F = 4096 bytes
class(L) = F                                   if L ≤ F
class(L) = Padmé(L)                            otherwise
Padmé(L): E = ⌊log2 L⌋;  S = ⌊log2 E⌋ + 1;  z = E − S;  m = 2^z − 1;  return (L + m) & ~m
```

This is Padmé, Algorithm 1 of Nikitin et al., *Reducing Metadata Leakage from Encrypted Files and Communication with
PURBs*, PETS 2019.

**The trade:**

| | Below F | Above F |
|---|---|---|
| **What the size tells the service** | Nothing. Every ordinary batch looks the same. | O(log log M) bits of the length (the paper's bound), so roughly how large a snapshot or a bulk change is. |
| **Overhead** | Up to F per batch. A small batch of a few hundred bytes becomes 4 KiB. | At most 12%, and less as size grows (the paper's bound). |

**Why this and not the alternatives.**
- **Padmé alone, from the first byte,** rounds a 570-byte batch to 576. That still tells one kind of small change from
  another.
- **Coarse classes everywhere**, such as powers of four, would hide snapshot sizes too, at up to 300% overhead on large
  objects.
- **A floor plus Padmé** hides what matters most at small sizes, which is which act was made, at a bandwidth cost that
  stays small for one person. At hundreds of acts a day, it is a few megabytes a day.
- **F should be set from the batch sizes the reference implementation measures.** 4096 is the starting value.

**What padding does not hide:** how many batches there are, and when they arrive (M9). That is timing, which §11
covers.

## 6. The membership log

### 6.1 Entries and their order

The log is a hash chain of entries. Each entry names its predecessor's hash, so an entry's index and hash pin every
entry before it.

| Kind | Code | Authorised by | Starts a generation? | Follows |
|---|---|---|---|---|
| **Genesis** | 1 | The code's key | Yes: generation 1 | Nothing. It is index 0. |
| **Closing** | 2 | The current generation's credential, or the code | Yes | Any entry. |
| **Settling** | 3 | The new generation's credential, or the code | No | Its generation's closing entry, at most once (§3.4). |
| **Erase** | 4 | The current generation's credential, or the code | No. It ends the log. | Any entry. |

### 6.2 Layout

**The clear header** is what the service reads and checks:

| Field | Size | Meaning |
|---|---|---|
| format version | 1 | `1` |
| kind | 1 | §6.1 |
| vault id | 16 | |
| index | 8 | `u64` |
| `prev` | 32 | `H` of the previous entry's full bytes; zeros for genesis |
| generation | 4 | the generation whose credential authorises this entry; `1` for genesis |
| authoriser | 1 | `1` that generation's credential, `2` the recovery code |
| new credential | 32 | the new generation's Ed25519 public key (genesis and closing), else zeros |
| new recovery key | 32 | the code's new public signing key (genesis, or a closing entry by the code that replaces it), else zeros |
| `r` | 32 | the body key's salt |
| slot count | 1 | 16 for genesis and closing, else 0 |
| slots | 80 each | §6.3 |
| body length | 4 | |
| body | variable | sealed (below) |
| authoriser signature | 64 | Ed25519 by the authoriser over `"aeyo-vault/1 log" ‖` every byte above |

**The body** is sealed with ChaCha20-Poly1305. Its key is derived as in §4.4, from the log root of the generation the
entry starts (genesis, closing) or is part of (settling, erase). Its associated data is every clear byte before the
body. Its plaintext is padded with zero bytes to 2048 bytes, so every entry's body has the same size:

| Kind | Body plaintext |
|---|---|
| **Genesis** | the first device: its id, its P-256 public key (65 bytes, SEC1 uncompressed), its HPKE public key, and a name of at most 64 bytes of UTF-8; the code's HPKE public key |
| **Closing** | the actor; the previous generation's secret `G_g`; the device added, if any, as in genesis (a closing entry adds at most one device); device ids removed; the code's new HPKE public key, if replaced |
| **Settling** | the actor; for each device the generation's closing entry removed, every final head, as (device id, `n`, batch hash) |
| **Erase** | the actor |
| **Every kind** | **if the actor is a member:** its ECDSA signature over `"aeyo-vault/1 log member" ‖` the associated data `‖` the body plaintext before this signature. That signature is made after the owner's authentication (§3.6). |

The actor is `u8` (1 member, 2 the code), followed by the member's device id, or 16 zero bytes for the code.

### 6.3 Slots

- **Each genesis or closing entry carries 16 slots.**
  - One holds the new generation's secret for each remaining or added member, and one holds it for the code.
  - The rest are 80 random bytes.
- **A slot** is HPKE base mode to a recipient's HPKE key, with:
  - `info = "aeyo-vault/1 slot" ‖ vault_id ‖ u64(index) ‖ u32(new generation)`;
  - plaintext `G_{g+1}`;
  - so 32 bytes of encapsulated key and 48 bytes of ciphertext.
- **Slots are in random order and carry no recipient hint.** A recipient tries each one, at most 16 HPKE opens.
- **So a vault has at most 15 member devices.** A closing entry that would exceed 15 MUST NOT be written.

### 6.4 Device ids, and what a device does on a clone report (M2)

- **A device id** is 16 bytes from the device's CSPRNG, made when it pairs and never reused. A device that pairs again
  gets a new one.
- **A clone** is two installs writing under one `d`:
  - With hardware-bound signing keys, a restore onto another phone cannot carry the key (§4.1).
  - So a clone is rare. It needs a software fault, or a restore of a device onto itself that §4.1's rule fails to
    catch.
  - It shows as two different batch hashes at one `(d, n)`, both validly signed by `d`.
- **A member accepts both branches of a current member's forked chain.** The merge layer applies both and reports the
  clone (M2). If sealing refused one branch, members that received the branches in different orders would hold
  different batches.
- **What a device does with the report:**
  - **If the clone is of itself,** meaning a batch under its own `d` that it did not write, it stops writing under
    `d`. It tells the person that this device needs to pair again, and pairs as a new device once a member removes
    `d`.
  - **If the clone is of another device,** it tells the person that the device appears to be running twice, names it,
    and offers to remove it.
- **Removing a cloned device:** the settling entry names every head of every branch, so both branches are pinned and
  nothing more is accepted.

### 6.5 Adding a device

1. The new device pairs (§7). The member that scanned it, with its owner's authentication, writes a closing entry that
   adds the new device, with a slot for it.
2. The same member writes the settling entry, which names no heads.
3. The new device opens its slot and derives the credential. It walks back the generations (§4.2), fetches the log and
   the batches, and passes a time check (§9) before its first write (M3).

### 6.6 Removing a device

1. A member, with its owner's authentication, or the code, writes a closing entry that names the devices removed.
   Every other member and the code gets a slot.
2. Once it lands, that writer fetches every batch and computes each removed device's final heads over the closed set
   (§3.4). Under snapshots and pruning (§10.5), a head is the newer of what the batches show and what the newest
   snapshot's coverage records.
3. It writes the settling entry. If it stops before doing so, any member of the new generation, or the code, writes
   it.
4. **A device that reads the closing entry and finds no slot of its own** has been removed. An honest app then deletes
   its copy of the vault, and tells its user why.

### 6.7 Checks every member makes on every entry

- The chain: the index, and `prev`.
- The authoriser's signature, under a credential the log has installed or the code's current key.
- The generation and the kind follow §6.1.
- The body opens.
- The member signature verifies under a key that the log lists for a device that was a member at the previous entry.
  The code's entries need none.
- A closing entry carries a well-formed slot that this member can open, unless it removes this member.

**A member that finds an entry the service accepted but these checks reject** treats the vault as bricked (§3.5). It
tells the person, and offers recovery with the code. A closing entry the code writes on top of the bad entry repairs
the vault. Members then skip the bad entry's content, but keep it in the chain.

## 7. Pairing by QR code

**The new device shows the code, and a member scans it.**

1. **The new device generates:**
   - its signing key, HPKE key and device id (§4.1);
   - a 32-byte pairing secret `s`;
   - a 16-byte mailbox id `m`.
2. **It shows a QR code carrying,** in binary:
   - version `1`;
   - its device id (16);
   - its P-256 public key (33, compressed);
   - its HPKE public key (32);
   - `s` (32);
   - `m` (16);
   - a device name of at most 24 bytes.

   That is at most 154 bytes, within a version-10 QR code in byte mode.
3. **The member scans it.** It shows the device's name, asks for its owner's authentication, and writes the closing
   entry that adds the device (§6.5), then the settling entry.
4. **The member deposits a pairing message at mailbox `m` on the vault service:**
   - sealed with HPKE in **PSK mode** to the new device's HPKE key, with `psk = s` and
     `psk_id = "aeyo-vault/1 pairing" ‖ m`;
   - holding the vault id, the closing entry's bytes, and the member's device name.
5. **The new device collects the message from `m` and opens it with `s`.** It checks that the closing entry adds it,
   then opens its slot. It joins as §6.5 step 3 says, and shows "Joined <member's name>'s vault".

**Why a vault service that relays the message cannot sit in the middle:**
- The member took the new device's keys from the screen, a channel the service never sees. So the service cannot slip
  in keys of its own.
- The pairing message opens only for someone who holds `s`, which only the QR code carried. So the service can neither
  read the message nor forge one.
- The new device checks that the closing entry it was sent is in the log the service serves, at the index and hash
  given. A service that showed it a different log would be forking it from the member, which is detected when their
  views meet (§10).

**What remains:**
- **The service can drop the message.** Pairing then fails, and the person tries again.
- **Someone who photographs the QR code within its 10 minutes** could deposit a message that joins the new device to a
  vault of their own, not the person's.
  - Showing the joining member's name in step 5 is the check.
  - The mailbox accepts one message, and the new device discards `s` after 10 minutes.
- **A new phone whose only member is a computer without a camera** cannot pair this way. It recovers with the code
  instead (§8). A second flow, with the member showing the code, would need its own confirmation step. It is left out
  until it is needed.

## 8. Recovery

### 8.1 The code

| Property | Value |
|---|---|
| **Alphabet** | Crockford's Base32: `0123456789ABCDEFGHJKMNPQRSTVWXYZ`. I, L, O and U are left out, so no symbol is confused with 1, 0 or another. |
| **Length** | 25 symbols, shown as five groups of five: `XXXXX-XXXXX-XXXXX-XXXXX-XXXXX` |
| **Entropy** | 125 bits, every symbol drawn from the CSPRNG |
| **Typing** | Upper and lower case are the same. O reads as 0, and I and L as 1. Hyphens and spaces are ignored. |
| **Check symbol** | None. A mistyped code finds no vault (§8.3), and the person is asked to check it. |

**Why 125 bits, and no stretching.**
- The code is not a password: it is fully random, so no slow hash is needed.
- An attacker who holds every vault's public key can test a guess against all of them at once. Even then, a million
  vaults leave about 2¹⁰⁵ guesses of work.

### 8.2 What the code derives, and what it unlocks

```
c          = the 125-bit value, as 16 bytes, big-endian
PRK_r      = HKDF-Extract(salt = "aeyo-vault/1 recovery", IKM = c)
sign_seed  = HKDF-Expand(PRK_r, "aeyo-vault/1 recovery signing", 32)  → Ed25519 key pair R
hpke_ikm   = HKDF-Expand(PRK_r, "aeyo-vault/1 recovery hpke", 32)     → DeriveKeyPair (RFC 9180 §7.1.3) → X25519 key pair RH
```

**The code unlocks everything:**
- **R** is the vault's root authority (§3.6). The service holds its public key.
- **RH** has a slot in every genesis and closing entry. So the code opens every generation's secret, and through it
  every batch.

### 8.3 Recovering

1. The person enters the code on an install that has no vault. The device derives R and RH.
2. It asks the service which vault has R's public key, signing the request with R (§13.2). A mistyped code finds none.
3. It reads the log, authenticated with R. It opens the code's slot in each generation and walks the secrets back.
4. It fetches the batches, and passes a time check (§9).
5. It writes a closing entry signed by the code, which adds itself. It removes any device the person chooses, such as
   the lost ones. Then it writes the settling entry.
6. The person's other devices that are still members carry on.

### 8.4 Escrow

| Platform | What is stored, and how | When escrow is unavailable |
|---|---|---|
| **iOS, iPadOS, macOS** | The code, as a keychain item marked synchronizable (`kSecAttrSynchronizable`). Apple requires a synchronizable item to use an accessibility class without `ThisDeviceOnly`, and to carry no access-control requirement. Apple lists Passwords and Keychain as end-to-end encrypted under standard data protection. | iCloud Keychain is off, or there is no Apple Account. **This spec found no documented way for an app to learn whether the item is syncing.** It is confirmed only when another of the person's devices reads it. |
| **Android** | The code, in Block Store, with cloud backup asked for only when `isEndToEndEncryptionAvailable()` is true. That needs Android 9 or later and a screen lock. Block Store holds up to 16 entries of 4 KB each, ample for the code. | No screen lock, or Android 8 and earlier. Block Store would then keep it for device-to-device restore only, which is no escrow against losing the phone. |

**Escrow is automatic.** The app escrows the code wherever the table above says escrow is available, with nothing for
the person to turn on (ruled by the owner, 2026-10-27).

**Showing or using the escrowed code** on a device needs biometry wherever the device has biometry set up, and the
device passcode only on a device with none. Using it covers every act the code signs: replacing it, removing a
device, erasing, and recovering. This is the rule Stolen Device Protection applies to saved passwords on iOS, and the
reason is the same: the code is a saved secret holding the vault's whole authority.
- **On iOS,** `LAPolicy.deviceOwnerAuthenticationWithBiometrics`, which offers no passcode fallback. The gate is the
  app's, because a synchronizable keychain item cannot carry an access-control requirement.
- **On Android,** `BiometricPrompt` allowing only `BIOMETRIC_STRONG`, where a Class 3 biometric is enrolled. Otherwise
  the device credential.
- **What it protects.** Where the platform's theft protection is on, the platform blocks a thief who knows the
  passcode from taking the account. The gate closes the remaining route, through the app.
- **What it cannot protect.** Where the platform's theft protection is off, a thief who knows the passcode can take
  the account, and with it the escrow (§2.2). A device with no biometry gives the passcode holder the code, as the
  platform gives that person no theft protection either.

Escrow holds the code's whole authority, and the person's platform account security then guards it (§2.2).

**Ruled by the owner, 2026-10-26: (b). What happens where escrow is unavailable (O4).** The vault is on by default for everyone,
so any gate here stops someone's sync.

- **(a) A gate.** The vault does not start until the person confirms the code, by typing a group of it back.
- **(b) No gate, and a calm ask.**
  - The vault starts at once, and the code is shown.
  - Where escrow is unavailable, the app asks once to save the code and confirm it.
  - It repeats the ask calmly, never blocking, until the person confirms it or pairs a second device.
- **(c) No gate, and no ask.** The code is shown once.
- **Recommended: (b).** Total loss needs every device lost and no code. A second device removes that single point of
  failure, and so does a confirmed code. A gate contradicts "on by default". Silence leaves the one exposed person
  unwarned.

## 9. Time

### 9.1 The vault service's attestation (M3)

- **Every request carries a 16-byte client nonce** (§13.2).
- **Every response carries:**
  - `t`, the service's time in milliseconds since 1970-01-01T00:00:00Z, as a `u64`;
  - an echo of the request's nonce.
- **What establishes each property:**
  - that the service stated it: TLS, or Oblivious HTTP's encapsulation where O5 adopts it;
  - that it is fresh: the echoed nonce.
- **How the device uses it:**
  - It measures the round trip on a monotonic clock that keeps counting during sleep: `mach_continuous_time` on Apple
    platforms, and `SystemClock.elapsedRealtime` on Android.
  - It takes `t` as the time at the response's arrival, uncertain by the round trip.
  - A response whose round trip exceeds 5 seconds is not used.
- **The device stores each attestation that passes §9.2** with its monotonic instant. It counts elapsed time from
  there, and never uses one that did not pass.

### 9.2 The check against Roughtime (M10)

**A check runs:**
- at pairing and at recovery, before the first write;
- when the app becomes active, if the last attestation that passed is more than an hour old.

**The check:**
1. Take a fresh attestation `t` from the vault service.
2. Pick at least 3 servers at random from the pinned list (§9.3), from at least 3 different operators.
3. Query them in sequence with **Roughtime version 1** (RFC 10049), each request carrying the server's `SRV` tag:
   - over UDP to port 5319, falling back to TCP as the RFC advises;
   - chaining the nonces as §8.2 of the RFC says: the first is random, and each next one is `H(previous response ‖ rand)`.
4. Validate each response as §5.4 says. Check every pair for causal consistency as §8.2 says. Discard any response
   whose round trip exceeds 5 seconds.
5. **The attestation passes if at least 2 valid, consistent responses each agree with it:**
   `|t/1000 − (MIDP + elapsed since that response)| ≤ RADI + S`, with **slack S = 10 seconds**.

**Why these numbers.**
- RFC 10049 §8.1 asks for at least three servers not run by the same parties.
- Two agreeing out of three tolerates one server that is wrong or down.
- A service that wants to shift a device's time must then also control two independent operators' signing keys.
- Within the check, a dishonest service can shift a device's time by at most RADI + S, roughly 13 seconds with
  today's 3-second radii. That stays inside the 60-second slack the merge layer already allows for an honest clock.

**When the responses are inconsistent** (malfeasance in §8.2's sense):
- The device keeps the malfeasance report, in the RFC's §8.4.1 format.
- It sends the report to the list's reporting URL, with the RFC's back-off. A report contains only Roughtime packets.
- It stops using those servers until the list next changes.

### 9.3 The pinned server list, and how it is maintained

**The list lives in this repo** as `roughtime-servers.json`, in RFC 10049 §8.3's format. The app ships the list
current at its build.

**Rules for maintaining it:**
- It holds servers of at least 3 operators, none of them Aeyo. A time source the vault service's operator runs is not
  independent.
- **A server is added** after a probe shows it answering version 1 with a valid signature, and 30 days of answers
  consistent with the other listed servers.
- **A server is removed** on any malfeasance report that verifies, or after 30 days of no answer.
- Every change is a public commit to this repo. RFC 10049 §9.6 leaves list maintenance and adjudication to whoever
  publishes a list, so this repo owns both.

**The state of the field on 2026-10-26.** A probe sent version-1 requests, with no `SRV` tag, to nine public hosts
on ports 5319 and 2002. It parsed the replies without verifying signatures.
- **One host, `time.txryan.com`, answered version 1** on both ports, with VER 1, a MIDP in seconds, a 3-second radius,
  and the RFC's response tags.
- **Netnod's three hosts answered on port 2002 in a pre-RFC format.** Their replies had a top-level VER, no TYPE, and
  a MIDP in another encoding. That is not version 1.
- **The others did not answer.**

So the three-operator quorum cannot be met today. The RFC was published this month, and operators may move to
version 1.

**Until the quorum can be met, the fallback is HTTPS `Date`:**
- The source is the `Date` header (RFC 9110 §6.6.1) of 3 pinned HTTPS origins run by 3 different operators, none of
  them Aeyo, fetched over TLS 1.3 with the certificate validated.
- The pass rule is the same, at 1-second granularity: at least 2 must agree with `t` within 1 + S seconds, after
  allowing for each fetch's round trip.
- It is weaker than Roughtime: there is no proof of malfeasance, and it trusts the web's certificate authorities.
- The device records which source passed each check.
- The fallback is retired once the Roughtime quorum holds.

**Both sources see the device's network address**, and that it checks the time. Neither sees a vault id.

### 9.4 When no attestation passes

| Device | What it does |
|---|---|
| **Holds one that passed before** | Keeps it, and keeps writing with elapsed time counted from it. After a reboot it cannot know the elapsed time, and the merge layer handles that. It retries the check with RFC 10049 §5's back-off. |
| **Has never held one** (pairing, recovery) | Does not finish joining. It shows that it is finishing setup by checking the time, and retries. It never writes before a pass (M3). |
| **Its clock is so far off that TLS fails** | Can do neither. It asks the person to set the date and time automatically. |

## 10. Gaps, withholding and snapshots

### 10.1 The handle (M9)

```
handle = first 16 bytes of HMAC-SHA256(handle_key_g, "aeyo-vault/1 handle" || d || u64(n))
```

Here `g` is the generation the batch is sealed under.

- **The service stores the handle,** and can look a batch up by it. It cannot tell from a handle who wrote the batch
  or its number.
- **At a rotation,** new batches take handles under the new key. Old handles stay as they are, and members keep the
  old keys.
- **A batch resealed under a new generation gets a new handle.** If the old upload was stored too, both copies exist,
  with one signed content.
- **A removed device cannot compute any handle made after its removal.** Without that, a service in collusion with it
  could map handles to authors.
- **A gap fetch for `(d, n)` sends the handles for every generation that batch could be under,** at most 16 in one
  request. Those are the generations from the one `d`'s previous batch is under, to the current one. Only one of them
  can match.

### 10.2 Routine sync, and filling a gap (M5)

- **Routine sync** fetches every batch after the device's cursor, in the service's arrival order (§13.3). The service
  returns its log head with each page. The device applies the log up to that head before any batch (§3.4).
- **Filling a gap:** a device that holds `(d, n)` but not `(d, n − 1)`, or that sees `(d, n)` named in another
  batch's view, fetches it by handle.

### 10.3 What a device can detect, and what it cannot

Every batch carries:
- its author's chain link;
- its author's **view**: for each author, the highest contiguous batch number applied, and that batch's hash;
- the newest log entry its author had applied.

This is a version vector carried in every batch, with signed per-author heads. For one to fifteen writers, the sources
surveyed found nothing cheaper that still detects across authors.

| What a device sees | What it means | What the device does |
|---|---|---|
| A view names `(a, n, h)`, it holds `(a, n)`, and the hash differs | Two batches signed by `a` at one number: a clone | §6.4 |
| A view names `(a, n)`, and the service cannot produce it for 24 hours | Withheld, or lost | Tells the person (§10.6) |
| A view names a log entry it does not hold, or a different hash at that index | The log is forked, or behind | It fetches the log. If the entry is still missing, or differs, it tells the person (§10.6). |
| A batch's `prev` does not match its predecessor's hash | A forged or substituted batch | Refuses it. Only a member's key can sign a batch, so this needs a bad author. |
| Nothing new from another member for a long time | **Nothing.** The member may simply be idle. | Nothing |

**A device alone cannot prove that it has seen everything.**
- A service that discards a member's batches before any other member sees them, and shows each device a consistent
  world, is undetectable until the person's devices see each other's later batches.
- SUNDR §3.2 shows this holds for any design without an online trusted party.
- The protocol therefore promises detection when views meet, and never a lone device's completeness. Comparing views
  outside the vault service, for example between two devices on one network, would raise this bound. This draft does
  not specify it.

### 10.4 Rebuilding after a fork

A member can find that it applied a batch that a settling entry's heads exclude. That happens only under a fork (§3.5).
It then rebuilds its state from the vault:
1. It drops its merged state.
2. It folds again, the way a newly paired device does: from a snapshot (§10.5) whose coverage includes no excluded
   batch, then every batch after it, excluding the ones beyond the heads.
   - **A snapshot made by a member that had applied an excluded batch is tainted.** Its coverage record shows it,
     because it names that batch. The rebuild skips it and uses an older one, or none.
3. It keeps its own signed batches, and uploads any the service lacks.

The rebuild runs only on a detected fork. It is the fold the merge layer already performs for a new device, so it
asks nothing new of the merge layer.

### 10.5 Snapshots (M6, M12)

**A snapshot is a batch of inner kind 2, in its author's own sequence.** Its payload is the merge layer's snapshot
batch, which is the held ops. Beside the payload it carries:

| Field | Meaning |
|---|---|
| **Coverage** | For every author: the batch numbers the snapshot reflects, as ranges, and the hash of that author's newest covered batch. |
| **Unapplied** | Every batch the merge layer holds unapplied, each as its full signed inner content, so each can still be verified against its author's key. |

**Who writes one, and when:**
- Any member MAY write a snapshot once 1000 batches have arrived since the last one, or before pruning.
- **A new device, or a rebuild, MAY start from the newest snapshot** that meets all three conditions:
  - its author was a member when it was written;
  - it verifies;
  - it is not tainted.

  The device then fetches every batch the coverage does not include.

**Pruning:**
- A member MAY ask the service to delete batches a snapshot covers. It may ask only once every current member has
  written a batch whose view covers that snapshot.
- A device that started from a snapshot reads a missing batch inside the coverage as pruned, not withheld (M12).
- A missing batch outside the coverage is a gap (§10.2).
- The service learns which handles were pruned.

### 10.6 What the person sees

**A detected clone, withholding, or fork is told to the person on the device that found it.** The notice:
- is calm;
- names the device, where one is known;
- does not block the app.

Detection never wipes anything, and never stops sync.

## 11. Timing across the two transports (M11)

### 11.1 The floor, which M11 requires

**Each device runs a routine sync tick that no delivery triggers.** While the app is active:
- every 5 to 15 minutes, with each interval drawn at random;
- once, at a random moment 10 to 60 seconds after the app comes to the foreground.

**Then:**
- **Anything one transport's delivery causes on the other waits for the other transport's next routine tick.**
  - A vault upload a relay delivery causes rides the next vault tick.
  - A relay message a vault delivery causes rides the device's next relay activity that no vault delivery caused, or
    a random delay of the same range.
- **No vault fetch starts because the relay delivered something.**
- **An act that writes to both transports at once** sends its relay half at the act, because the person expects their
  household to see it. Its vault half rides the next vault tick.

### 11.2 The remedies, and what each lets Aeyo honestly claim

| Remedy | What it changes | Cost | What Aeyo may then claim |
|---|---|---|---|
| **(a) The floor alone** (§11.1) | No vault upload lands seconds after a relay delivery, and the reverse. | Batches reach the person's other devices up to about 15 minutes later. | *"The vault service and the shared-cart relay are separate services that share no identifier, and vault traffic is never sent at the moment shared-cart traffic arrives."* **Nothing about linking.** Both services see the device's network address, so the operator could link them by address alone. Not doing so would be a policy, not a property. |
| **(b) (a), plus Oblivious HTTP** (RFC 9458, Proposed Standard) for every vault request, through a relay run by an operator other than Aeyo | RFC 9458: the gateway *"never sees the Client's IP address"*, and does not learn *"which of the requests it receives are from the same Client"*. It also closes §2.3's M9 side channel, since the vault service can no longer group a device's requests by address. | A contract with a relay operator, and a dependency on it. At least two HTTP requests per request, more bytes, and more computation (RFC 9458 §2.1). The relay operator must not collude with Aeyo. "Check it yourself" loses direct sight of each request, so the app needs a direct mode (§14). | *"The vault service never sees your network address: an independent relay hides it. Vault traffic is not timed by shared-cart traffic. At Aeyo's current scale, timing alone could still let Aeyo link the two, and we say so."* |
| **(c) (b), plus cover traffic** | One padded exchange with the vault on every tick, real or dummy. Dummies are a sealed inner kind that members discard. | Battery, data, and the service's storage for dummies, which are prunable. App launches still show up at both services. | *"While the app is open, vault traffic runs at a steady rate, independent of shared-cart traffic."* Not unlinkability: opening the app shows at both. |

**The cheaper mitigation, and why it is not enough.** One connection per request, with no TLS session resumption:
- costs about one extra TLS 1.3 round trip, and a few kilobytes, per request;
- stops the vault service from grouping requests by TLS session;
- leaves the network address, which groups them just as well. So it buys little on its own.

**Open: the owner's call. The timing remedy, and the claim it supports (O5).**
- **Recommended: (b).** Only a remedy that hides the network address supports any claim beyond "separate services".
  (b) does, and it also closes M9's side channel.
- **(c) is not recommended.** It costs every device battery and data, and app launches still link the two services.
- **Until the call is made, (a) applies**, since M11 requires it, and only (a)'s claim may be made.

## 12. The horizon report (M13)

When the merge layer reports that a device can no longer write:
- **The device shows a notice that stays until the person acts on it.** It says that this device cannot save changes
  to the vault, because one of the person's devices wrote with a date far in the future.
- **It names that device** when the merge layer identifies the author of the write. This layer maps the id to the
  device's name through the log.
- **It offers two actions:**
  - **Remove that device** (§6.6), so it writes nothing more.
  - **Start a new vault from this device's data.** The write stays in the old vault for good, and every device that
    learns it stops in the same way. A new vault (genesis, then pairing) is the remedy, and it needs nothing new in
    this protocol.
- **Every affected device shows the notice independently.** The app stays readable, and its tone is calm, not an
  alarm.
- **The report is never only a log line** (M13).

## 13. The vault service's API

### 13.1 Transport

- HTTPS, over TLS 1.3, to the vault service's origin. If O5 adopts it, each request is instead encapsulated with
  Oblivious HTTP (RFC 9458) and sent through the relay.
- Bodies are the binary structures of §5 and §6, or the short binary lists below, with integers big-endian.
- Every path below is under `/v1`.

### 13.2 Authenticating with no account

**There is no account, password or session.** A request is authenticated by one header:

```
Aeyo-Auth: base64url( authoriser u8 || generation u32 || nonce 16 || signature 64 )
signature = Ed25519( key, "aeyo-vault/1 request" || method || path || vault_id || u32(generation) || nonce || H(body) )
```

`key` is either:
- the given generation's credential (authoriser `1`);
- the code's key R (authoriser `2`, generation `0`).

For `GET /recovery/…`, where the vault id is not yet known, `vault_id` is 16 zero bytes.

**Replay** gains nothing:
- uploads are stored once per identical envelope;
- log appends must continue the head;
- reads return what the reader could already read.

So there is no server challenge. The nonce exists for the time attestation (§9.1).

**Every response carries:**
- `Aeyo-Time`: the attested milliseconds;
- `Aeyo-Nonce`: the request's nonce, echoed.

### 13.3 Endpoints

| Method and path | Auth | Request | Response | Errors |
|---|---|---|---|---|
| `POST /vaults` | none; the genesis entry is signed by the code | a genesis entry | `201` | `409` the vault id exists |
| `GET /vaults/{v}/log?from={i}` | the current credential, R, or a retired credential, which reads only up to the entry that retired it | | `200` entries `i`… as length-prefixed bytes | `403`, `410` after an erase that drops the log |
| `POST /vaults/{v}/log` | none beyond the entry's own authoriser signature | one entry | `201` its index | `409` with the head's index and hash: does not continue the head. `429` with `Retry-After`: T rule. `409`: second settling entry for a generation. `403`: bad authoriser. `410`: erased. |
| `POST /vaults/{v}/batches` | the current credential | one envelope (§5) | `201` its arrival sequence | `409` with the head: the generation is retired. `413`: over the size limit. `400`: the envelope's generation is not current. |
| `GET /vaults/{v}/batches?after={seq}&limit={k}` | the current credential, or R | | `200` (sequence, envelope) pairs, plus the log head's index and hash | `403`, `410` |
| `POST /vaults/{v}/batches/lookup` | the current credential, or R | up to 64 handles | `200` the envelopes found, with sequences | `403`, `410` |
| `POST /vaults/{v}/batches/prune` | the current credential | handles to delete | `204` | `403` |
| `GET /recovery/{R-public-key}` | R | | `200` the vault id | `404` |
| `PUT /mailbox/{m}` | none | one sealed pairing message, at most 16 KiB | `201` | `409` already holds one |
| `GET /mailbox/{m}` | none | | `200` the message, which is then deleted. The request waits up to 30 seconds. | `404` |
| `GET /time` | none | | `204`, with the time headers | |

Rate limits against abuse apply per vault and per network address. They are operational, not part of this protocol.

### 13.4 Everything the service stores and learns: the published claim

| Item | Stored | For how long | What it tells the service |
|---|---|---|---|
| Vault id | Yes | The vault's life, and the tombstone after an erase | That a vault exists. Random, and linked to nothing else. |
| The code's public signing key | Yes | The vault's life | Nothing beyond the vault. It is used to accept the code's entries, and to find the vault at recovery. |
| Every generation's credential public key | Yes | The vault's life | How many generations there have been. |
| Log entries' clear headers | Yes | The vault's life | When the membership changed, whether the code acted, and when an erase happened. **Not** whether a change added or removed a device, or who acted. |
| Log entries' bodies and slots | Yes, as ciphertext | The vault's life | Nothing. Their sizes are fixed. |
| Batches' clear headers | Yes | Until pruned or erased | The generation and the handle of each batch. **Not** its author or number. |
| Batches' ciphertext | Yes | Until pruned or erased | Its size class. |
| Arrival time and sequence of each batch | Yes | Until pruned or erased | How many batches, and when. |
| Pairing messages | Yes, as ciphertext | At most 10 minutes, or until collected | That a pairing is happening, and when. |
| Request metadata: network address, time, endpoint, vault id | In operational logs | **Open:** set by the operator's published log policy | When each vault is used, and from where. Under O5(b), the address is the relay's, not the device's. |
| Content, device names, device keys, member count, the author or number of any batch, any relay identifier | **Never** | | |

## 14. Check it yourself

**This section tells a person how to verify, without the app's source code, that what their device sends to the vault
service is ciphertext, plus only the metadata §13.4 lists.**

### 14.1 What the app must allow

- **The app MUST NOT pin certificates for the vault service's origin.**
- **On Android it MUST trust user-added certificate authorities for that origin**, through its network security
  configuration. Android apps that target API level 24 or later do not trust them by default.
- **Under O5(b), the app MUST offer a setting that sends vault requests directly over TLS instead of through Oblivious
  HTTP.** The request bytes inside are the same in both modes.
- **The cost of these rules:** someone who persuades a person to install a certificate authority can read their vault
  traffic. That traffic is ciphertext anyway, which is what this check shows.

### 14.2 The check

1. **Set up an intercepting proxy.** Run one, such as mitmproxy, on a computer, and trust its certificate authority on
   the device:
   - on iOS, install the profile, then turn on full trust under Certificate Trust Settings;
   - on Android, install it as a user certificate.
2. **Plant markers.** In a private list, add items with strings nobody else would use, such as `zebra-q7xk-marker`, a
   long note, and an unusual store name.
3. **Use the app normally.** Let it sync. Pair a second device if you have one.
4. **Search every captured request, to every host, for the markers,** in UTF-8, UTF-16, base64 and hex.
   - They must not appear in any request to the vault service.
   - Anywhere else, they may appear only where you shared them. A shared cart's items go to the relay, by design.
5. **Run this repo's inspector** over the vault requests. It is a standard-library Python script, published with the
   reference implementation. It parses each request by §5, §6 and §13, and checks that:
   - the clear fields are exactly those §13.4 lists;
   - each ciphertext's bytes are statistically indistinguishable from random;
   - each envelope's length is a size class (§5.4).

### 14.3 What it proves, and what it does not

- **It proves** that what this device sent, while you watched, was ciphertext plus §13.4's metadata.
- **It does not prove** that the app will send the same tomorrow, or nothing to another host. Repeating the check
  helps. Beyond that, the published sealing code and its independent audit cover what a traffic capture cannot.

## 15. Open decisions

**Ruled by the owner, 2026-10-26:**
- **O1, re-ruled 2026-10-27:** (a), final at once. (c) is withdrawn (§3.7). Where biometry is set up, the escrowed
  code needs it (§8.4).
- **O2:** (a).
- **O3:** (a).
- **O4:** (b).

**O5 is open.** Until it is ruled, only remedy (a)'s claim may be made (§11.2).

| | Decision | Options | Recommended | Why, in one line |
|---|---|---|---|---|
| **O1** | How final a member's erase is (§3.7) | (a) final at once; (b) the service keeps the ciphertext N days and the code can restore it; (c) the service drops it at once, and the other devices wipe after N days or on their owner's confirmation | **(a)** | A wait guards one route to a loss a passcode holder can reach by others, ordinary deletion first. |
| **O2** | Replacing a lost recovery code (§3.6) | (a) only the code; (b) a member, delayed and cancellable; (c) a member, at once | **(a)** | Only (a) keeps the code the root against every device. A person without a code can start a new vault. |
| **O3** | Who may remove whom (§3.6) | (a) any member, and the code; (b) only the code | **(a)** | The code already bounds (a), and (b)'s protection disappears wherever a thief can reach the escrow. |
| **O4** | What happens where escrow is unavailable (§8.4) | (a) a gate until the code is confirmed; (b) no gate, and a calm ask until it is confirmed or a second device pairs; (c) no gate, and no ask | **(b)** | "On by default" rules out a gate, and the one exposed person should be told. |
| **O5** | The timing remedy, and the public claim it supports (§11) | (a) the floor; (b) the floor plus Oblivious HTTP through an independent relay; (c) (b) plus cover traffic | **(b)** | Only hiding the network address supports a claim beyond "separate services", and it also closes M9's side channel. |

## References

- Albertini, Duong, Gueron, Kölbl, Luykx, Schmieg. *How to Abuse and Fix Authenticated Encryption Without Key
  Commitment.* USENIX Security 2022, §3.4.
- Android. `KeyGenParameterSpec.Builder.setUserAuthenticationRequired`; `BiometricPrompt`;
  `BiometricManager.Authenticators.BIOMETRIC_STRONG`; *Network security configuration*; Block Store. Android
  Developers.
- Android. *Measure biometric unlock security* (Class 1, 2 and 3). source.android.com.
- Google. *Android theft protection*, Identity Check. android.com.
- Apple. *Protecting keys with the Secure Enclave*; `SecAccessControlCreateFlags.userPresence`;
  `LAPolicy.deviceOwnerAuthenticationWithBiometrics`; `kSecAttrSynchronizable`;
  `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`. Apple Developer Documentation.
- Apple. *About Stolen Device Protection for iPhone* (support.apple.com/120340).
- Apple. *Apple Platform Security*, "Secure iCloud Keychain recovery".
- Apple. *iCloud data security overview* (support.apple.com/102651).
- Crockford. *Base32.* crockford.com/base32.html.
- draft-irtf-cfrg-bbs-signatures-13. *The BBS Signature Scheme.* IRTF CFRG Internet-Draft, October 2026.
- draft-irtf-cfrg-xchacha-03. *XChaCha: eXtended-nonce ChaCha and AEAD_XChaCha20_Poly1305.* Expired.
- FIPS 186-5. *Digital Signature Standard.* NIST.
- Keybase. *Per-user keys.* The Keybase Book.
- Li, Krohn, Mazières, Shasha. *Secure Untrusted Data Repository (SUNDR).* OSDI 2004, §3.2.
- Nikitin, Barman, Lueks, Underwood, Hubaux, Ford. *Reducing Metadata Leakage from Encrypted Files and Communication
  with PURBs.* PETS 2019, Algorithm 1 (Padmé).
- NIST SP 800-38D. *Galois/Counter Mode (GCM) and GMAC*, §8.3.
- Piotrowska, Hayes, Elahi, Meiser, Danezis. *The Loopix Anonymity System.* USENIX Security 2017, Abstract and §2.
- RFC 2119, RFC 8174. Key words for requirement levels.
- RFC 5869. HKDF.
- RFC 8032. EdDSA, §5.1.5.
- RFC 8439. ChaCha20 and Poly1305.
- RFC 8452. AES-GCM-SIV.
- RFC 9110. HTTP Semantics, §6.6.1.
- RFC 9180. Hybrid Public Key Encryption, §5.1.2, §7, §7.1.3, Appendix A.
- RFC 9420. The Messaging Layer Security (MLS) Protocol, §16.3, §16.4.1, §16.9, §16.11, §16.12.
- RFC 9458. Oblivious HTTP, §1, §2.1.
- RFC 9578. Privacy Pass Issuance Protocols.
- RFC 10049. Roughtime, §3, §5, §5.4, §8.1 to §8.4, §9.6, §12.1.
- `ring` 0.17 documentation (docs.rs); `rust-hpke` and `hpke-rs` READMEs.
