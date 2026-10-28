# Aeyo vault protocol

**Draft 0.3.** A design for review, with no implementation yet. Sections 2 and 3 settle the two questions everything
else depends on: who is trusted for what, and what the vault service may know. Sections 4 to 14 build on them.
Decisions that belong to the project's owner are collected in §15. A reference implementation and its test vectors
come next, against this design as it is ruled.

**What changed from draft 0.2,** after an independent design review:
- **A removal names at most two final heads for each device it removes,** chosen as a view chooses its entries, so no
  member can make itself unremovable by forking its own chain. The closer also pins what its applied views name, and
  a head's walk decides each batch pinned, refused or undecided (§3.4, §6.6).
- **A member's routine stream is checked:** it never goes back a generation, every envelope in it opens under a
  generation the log installs, it skips nothing, and a device's own uploads come back within 24 hours. So a fork is
  detected once a member's stream has moved to the newer generation, and the window that leaves is stated (§10.2,
  §10.3).
- **One rule for every previous secret,** opened forward or walking back. The code's repair carries the newest secret
  its writer can walk back from, never zeros, so a device added later still learns every member's keys. A bad
  entry's membership change applies by the checks a removed device can make (§6.2, §6.7).
- **Every signed entry is fresh,** a retry's included. A page carries the store's highest arrival sequence, so a
  catch-up has a fixed target. A retry removes every device added since the person confirmed, and a code entry is not
  stopped by a removal of the device writing it (§3.4, §13.3).
- **The service's acceptance rules are listed,** and every Ed25519 signature is verified by one rule, at the service
  and at members alike (§3.4, §6.2, §13.3).
- **Pairing:** the dummy mailbox message is a real seal; an added HPKE key of low order is refused; the QR code's
  error-correction level is named; and the name a new device shows is stated as the depositor's (§6.2, §7).
- **A member checks a snapshot with the merge layer before pruning behind it** (§1.2, §10.5).
- **Claims narrowed to what holds:** the escrowed code's biometry gate gives the platform's own protection, where and
  when the platform applies it (§8.4); a self-removed device holds the current secret until the rotation lands
  (§3.6); and §13.4's tables list what the service learns from stored times, lookups, retries and cursors.
- **Definitions** of an applied batch, a branch, a view that covers a snapshot, and snapshot eligibility (§0, §10.3,
  §10.5). After a restart, a device keeps its attested time with elapsed time 0 (§9.1). Rejoining a shared cart is
  stated as an act on both transports (§11.1).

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
| **applied** | Of a batch: accepted by this layer and handed to the merge layer, whatever the merge layer then holds unapplied (M12). Views and final heads count applied batches in this sense. A snapshot's coverage is the merge layer's own applied record, and its unapplied list carries the rest, so the two together equal what this layer applied (§10.5). |

**Notation.**
- Integers in this layer's own formats are unsigned and big-endian: `u8`, `u16`, `u32`, `u64`. Roughtime's messages
  keep RFC 10049's own byte order.
- `||` is concatenation.
- `H` is SHA-256. Roughtime's own hash, the first 32 bytes of SHA-512, is written `H_R` (§9.2).
- `HKDF(salt, IKM, info, L)` is HKDF-Extract then HKDF-Expand. Where this spec writes the two steps apart, they are
  the same functions.
- base64url is RFC 4648 §5's alphabet, without padding.
- A field of "zeros" is that many zero bytes.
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

**What this layer asks of the merge layer,** in turn, is two things, and no more:
- **to check a batch's own `d` and `n`** against the envelope's, and refuse a batch whose copy differs (§5.2);
- **to check a snapshot:** given a set of batches, and a snapshot to start from or none, whether folding them gives
  exactly the ops a given snapshot's payload holds. It answers without changing anything it holds. The merge layer
  guarantees that a device holding the same ops holds the same state, byte for byte, and that a snapshot is the held
  ops, so the answer is the same on every device. This layer asks it before pruning (§10.5).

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
  - A guarantee that a device holds an attestation which passed M10's check before its first write, through vault
    creation, pairing or recovery.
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
| **The vault service operator** (Aeyo, anyone who breaches the service, anyone who compels its operator) | Storing and serving ciphertext. Ordering the membership log (§3.4). Attesting a time, which is checked independently (M10). | §13.4's two tables and nothing more. What it stores names no content, no author, no number, and not the device count. What it observes by watching requests lets it estimate the device count, and link each device's requests to one another (§13.4). | §2.3's list. In short: it cannot read, forge, alter, misattribute, or let a removed device back in for a member that holds the removal. It cannot set a device's time alone. A batch it withholds is detected once another batch names it, or once a lookup surfaces it outside the routine stream, and a device's own upload within 24 hours. A fork is detected by a member that has moved to the newer generation and is shown a batch written after the fork (§10.3). | Availability. Deletion: an erase removes ciphertext only as far as the operator honours it (§3.7). Hiding a request's network address and timing (§11). A lone device cannot prove it saw everything (SUNDR §3.2). A member that writes nothing across a fork can be shown the other side's later batches unseen, and one that writes, for up to 24 hours (§10.3). A removed device's batches withheld from the closer, together with every batch that names them, can be erased within cost 1's window as the service tells it (§6.6). |
| **The network** (anyone on the path) | Nothing. | That a device talks to the vault service, and when, and how much. Nothing more while TLS holds, and only what §13.4's tables list if TLS fails. | The same as against the vault service. No guarantee of content or authorship rests on TLS. | Hiding the person's network address. |
| **The relay operator** (the same company) | Nothing, as far as this protocol is concerned. | Nothing from this protocol. No vault id, key, credential or handle ever reaches the relay, and no relay identifier reaches the vault service. | That the two services share no identifier. | Unlinkability by network address and timing. One operator can hold both logs. M11's remedy, and what it lets Aeyo claim, is open (§11, O5). |
| **A removed device** | Nothing, from its removal on. | What it held before its removal, and the membership change that removed it, so that it can verify its removal (§6.6). Nothing else written after. | Every member that holds its removal refuses every batch of it that the removal's heads do not pin. It cannot rewrite its own earlier batches, read anything sealed after its removal, or change the membership (§3.4, §3.5). | Taking back what it already held: no protocol can make a device forget. Undoing what it wrote while a member: those writes stand. Keeping its last writes: those that land in the second before its removal are refused with the rest (§3.4). Deleting only on a removal that held: a forking service can show it a signed removal that lost its race, and it deletes its copy though the vault never removed it (§6.6). |
| **A stolen device, unlocked, before its removal** | Whatever its thief can reach through it. | Everything in the vault, as any member does. | Without the device owner's authentication (biometry or passcode), it can change neither the membership nor the recovery code, and cannot erase. Where the platform's theft protection applies (on iOS, away from familiar locations by default, or everywhere with "Always"; on Android, where a Class 3 biometric is enrolled), the code cannot be reached without the owner's biometry (§8.4). With the owner's authentication, it can remove the person's other devices, but not for good while the thief lacks the code: the recovery code outranks every device (§3.6). | Its ordinary writes until it is removed: they stand. So a thief who knows the passcode can destroy the person's data, by deleting it or by erasing the vault, and the code cannot undo either (§3.7). Where the platform's theft protection does not apply, a passcode holder can reach the code: at a familiar location under iOS's default, with the protection off (Stolen Device Protection on iOS, Identity Check on Android), on Android without a Class 3 biometric, and on a device with no biometry. Through the app's gate, or by taking the person's platform account, and with it the escrowed code (next row). |
| **Apple or Google as escrow hosts** | Holding the escrowed recovery code end to end encrypted, where the platform states that it does. | Nothing, while their end-to-end encryption holds. That an item exists. | This layer escrows only where the platform states end-to-end encryption: iCloud Keychain, which Apple lists as end to end encrypted under standard data protection, and Block Store only when it reports end-to-end encryption as available (§8.4). | Protection from anyone who controls the person's platform account and a device passcode. Escrow puts the code's authority inside the platform's own account security. A device passcode alone can be enough to take the account wherever the platform's theft protection does not apply: with it off, and under iOS's default at a familiar location. Apple recovers an escrowed keychain with the Apple Account and a device passcode. |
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
| **M1:** refuse a removed device's later batches | **A removed device.** It keeps every key it ever held, and keeps writing. The person removed it because it was lost, sold or stolen, so its later writes are not the person's. | Every member that holds the removal refuses them. The removal's entry itself names where the device's batches stop, so no party can move that point after the entry is signed. An honest service stores none of them, because it refuses the retired credential. A dishonest service can show one to a member only by also hiding the removal from that member, and that member drops it on reading the removal (§3.4, §3.5, §10.4). |
| **M5:** fill a gap; see withholding | **The vault service withholding, rolling back, or forking.** It decides what each device is shown. | A device detects a gap in an author's batches, and a batch replaced, once another device's batch names them; a batch withheld from its routine stream, once a lookup surfaces it; and its own upload withheld, within 24 hours (§10.2). A removed device's batches withheld from the closer, together with every batch that names them, can still be erased within cost 1's window as the service tells it (§6.6). It detects a fork once it is shown a batch the other side wrote after the fork, provided its own routine stream has moved to the newer generation. Until then, which for a member that writes nothing can be indefinitely and for one that writes is at most 24 hours, it can be shown the other side's batches unseen (§10.3). That is SUNDR's fork consistency, short by that window. **It cannot prove that it saw everything while it is alone.** No construction can: SUNDR shows that a server can discard a client's changes undetectably whenever the other clients have no other evidence of its activity, and calls fork consistency *"the strongest notion of integrity possible without on-line trusted parties"* (Li et al., OSDI 2004, §3.2). MLS states the same of its delivery service (RFC 9420 §16.9). |
| **M9:** the fetch names no author or number | **The vault service profiling the person's devices:** which device wrote each batch, how often each is used, and when each is active. | Nothing this protocol stores names a batch's author or number to the service (§3.4, §10.1). **Watching requests is a side channel this protocol narrows and does not close.** A device's own cursors link its fetches, and an upload between two of its fetches is likely its own, so the service can estimate authorship and the device count (§13.4). The network address groups requests too: requests from one phone on one network share one. §11's Oblivious HTTP remedy hides the address, and is open (O5). It does not hide what a request asks for, so it narrows this side channel and does not close it. |
| **M10:** check the attested time independently | **The vault service lying about the time.** A time in the past held to one device makes that device's writes lose. A time in the future makes them win, and drags every device that learns them forward. | No device uses an attestation that independent sources contradict by more than the slack. The service and the independent sources have to be wrong together (§9). |
| **M11:** no transport timed by the other | **One operator joining two logs.** The relay knows which relay account a message went to. The vault service sees a batch arrive seconds later. Joined, they link a vault to a relay account, which is a platform user identifier. | No upload is timed by the other transport (§11.1). Unlinkability is not promised: what Aeyo may claim depends on the remedy chosen (O5). Loopix gets its anonymity from cover traffic and brief delays, and defines it against other senders who are online at the same time (Piotrowska et al., USENIX Security 2017, Abstract and §2). Delay alone, and one person's traffic alone, give neither. |

### 2.4 Outside this threat model

- **Denial of service.** The vault service can delete, withhold or refuse anything. Devices keep working offline, and
  never wipe because the vault is missing (M7).
- **Metadata that §13.4 lists as observed:** the network address and timing of each request (unless O5 adopts
  Oblivious HTTP), the patterns its requests make, and the size class of each batch (§5.4). This protocol states what
  they reveal, and does not hide them.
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
| **E. A credential per generation, checked by the service alone; authority and a removal cutoff, checked by members** | The vault's id, its current generation and that generation's public credential, the recovery code's public key, when the membership changes, and §13.4's batch metadata. **Nothing it stores or checks tells it the device count, which member did anything, or any batch's author or number.** Watching requests lets it estimate some of these (§13.4), as it could under every option here. | Uploads, fetches and log appends under a retired generation. Anything from a party holding neither the current credential nor the recovery code. | The same as B. Here, though, members hold a cutoff, so what a dishonest service accepts anyway is refused by every member that holds the removal. | Yes: signatures, a hash, HPKE (RFC 9180), and an AEAD. | **Recommended.** |
| **F. The service knows only handles**, the sealed-sender shape | Nearly nothing. | Nothing. Any client can write anywhere. | Everything, including an erase it cannot authenticate. | Yes. | **Excluded.** It fails M1 and M7 at the service. |

**Why B buys nothing over E.**
- B's service can tell a member's rotation from one signed only with the shared generation credential.
- Only members hold that credential. So the difference matters only to an attacker who has a member's credential but
  not that member's own key: code running inside a member.
- That attacker can already write anything as the member, which is worse than anything a rotation can do.
- Meanwhile B tells the service the device count, and which device acted, on every membership change.

**Why not MLS (RFC 9420).** MLS is the standard for a group's keys, and this design borrows from it (§3.4, §3.5). It
is not used whole, for three reasons:
- **Its messages tell the delivery service the group's size.** A Commit's UpdatePath carries one encrypted path
  secret for each node in the resolution of each copath node (RFC 9420 §7.6), and a Welcome carries one
  `EncryptedGroupSecrets`, naming a `KeyPackageRef`, for each new member (§12.4.3.1). Their sizes count members. RFC
  9420 §16.4 lists *"Group membership"* among what a party observing these fields *"might be able to infer"*. Here the
  service must not learn the device count (§3.4, §13.4), and a closing entry's fixed 16 slots and fixed sizes hide
  it (§6.2).
- **It aims at forward secrecy, which this vault declines.** MLS keeps messages sent at a time secure *"in the face
  of later compromise of a group member"* (§16.6), and a member joins at the current epoch, with no keys for the
  epochs before it. A device added to a vault must read its whole history (§4.2), and §2.4 states what that costs.
- **Its service-side policy needs the service to see who acts.** RFC 9420 §16.11 leaves restricting who may add or
  remove to a delivery service that can tell members apart. E exists so that the service cannot (§3.3).

For at most 15 devices, a flat list of slots costs 16 HPKE seals per change, so MLS's tree, whose cost grows with the
logarithm of the group's size, buys nothing here.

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
| The membership log | Each entry's public header in the clear, and its slots and the rest sealed (§6) | Ordering membership changes, and verifying who authorised each one. |
| The batches | Each one's generation, handle, padded ciphertext, arrival time and arrival sequence (§5) | Storing and serving. |

**The generation credential.**
- Each generation has a secret, which every member holds and no one else does.
- A signing key pair is derived from that secret (§4.2). Its public half is in the log, and the service holds it.
- Every upload, fetch and log append carries a signature under the current generation's credential, or under the
  recovery code's key.
- So the credential tells the service that a member made a request, and never which member. What request patterns
  tell it is a separate matter (§13.4).

**A membership change is one log entry, the closing entry.** It starts a new generation, and carries three things:
- **the new generation's secret,** wrapped to each remaining or added member and to the recovery code (§6.3);
- **the membership part,** sealed under the generation it closes: who acted, who is added, who is removed, and each
  removed device's **final heads**, its newest batch numbers and their hashes, as the device that closed holds them;
- **the previous generation's secret,** sealed under the generation it starts, so that a device added later can walk
  back (§4.2).

Every change has this one shape, adds included. An add names no heads. The service cannot tell an add from a removal
by the entry. If it could, it would learn the device count by counting from the vault's first entry.

The membership part is sealed under the closed generation so that every device that held it can read the change,
including a device the change removes. That device holds no slot in the new generation, and still has to tell its
removal from a broken entry (§6.6). MLS does the same: a Commit is protected *"using keys from the old epoch"*, and
*"clients need to be prepared to receive a valid Commit message that removes them from the group"* (RFC 9420
§12.4.1, §12.4.2).

**The service's rules for appending to the log.** The service accepts an entry only if:
- it continues the log's head: its index is the head's plus one, and it names the head's hash;
- its header's vault id is the one in the request's path;
- its header's generation is the current generation, whoever authorises it, the code's entries included;
- its kind follows §6.1's order, so nothing is accepted after an erase;
- it has its kind's exact size and slot count (§6.2);
- in a genesis or closing entry, the new credential passes §6.2's key checks: a canonical encoding, not of small order;
- its authoriser's signature verifies by §6.2's rule.

Beyond that:

| Entry | Authorised by | Accepted when |
|---|---|---|
| **Closing** (or erase, §3.7) | The current generation's credential | No closing or erase entry authorised by a credential has landed in the last **T = 60 seconds**, and its new recovery key is zero (§6.7). |
| **Closing** (or erase) | The recovery code's key | At any time. |

**When a closing entry lands, the service, in one step:**
- appends it;
- makes the generation after the header's current, with the entry's new credential;
- retires the generation before it.

From then on:
- **A retired credential can read the log up to and including the entry that retired it, and nothing else.** That
  entry is how a member that was offline finds its new key, or learns it was removed.
- **Every other request under a retired credential is refused.** That includes a member's own upload that was in
  flight across the rotation. That member reads the log, takes its new key, reseals the same signed batch under the
  new generation, and uploads it again. The `(d, n)` and the signed content are unchanged, so nothing reads as a clone
  (§5.3).
- **An upload's header MUST name the vault in the request's path, and a generation equal to the one its `Aeyo-Auth`
  names (§13.2), which MUST be the current generation.** The service gives an upload its arrival sequence in the same step as that check. So every
  batch stored under a generation has a lower arrival sequence than every batch stored under a later one, and members
  check that order (§10.2).

**Batch uploads never affect the log.** No append waits on them, or fails because of them.

**At members, each author's batches form a chain, and the closing entry that removes a device pins its chain.**
- Inside the sealed envelope, every batch names the hash of its author's previous batch (§5.3). An author's newest
  batch is therefore a signed head, which pins everything before it.
- **A member accepts a batch from `d` only if:**
  - its author signature verifies under the key the log lists for `d`; and
  - either `d` is a member at the head served with the page that carried the batch, or the batch is one of the final
    heads that the entry removing `d` names, or a batch one of those heads pins.
- **A member decides each batch against the log up to that head,** which holds every closing entry that landed before
  the batch (§13.3), and applies the log to it first. So a member that receives an envelope under a generation it does
  not yet hold installs that generation before it opens the envelope (§10.2). **A refusal is final. An acceptance is
  revisited only by the heads of a removal of `d`,** whenever the member applies one (below, and §10.4).
- **What a final head pins, exactly.** A head `(d, N, H)` reaches a batch of `d` by walking `prev` links down from
  `H` through batches of `d` the member holds. Where the member started from a snapshot, a walk that reaches a head
  of `d` that the snapshot's coverage names (§10.5) also reaches every batch the snapshot covers below it, pruned or
  not. For each batch `(d, n)` of a removed device, the final heads then decide one of three:
  - **pinned:** some head's walk reaches it;
  - **refused:** every head either has `N < n`, or its walk reaches number `n` at another hash. A refusal is final;
  - **undecided:** otherwise. Some head's walk stops above `n`, at a batch the member lacks.

  A member fetches the batch a walk stops at by handle (§10.2). It applies an undecided batch only once a walk pins it,
  and a batch it had already applied stays applied until it is refused. A walk that stays stopped for 24 hours is
  reported as withheld (§10.3). **Under an honest service every walk completes,** so every member reaches the same call
  on every batch. A removed device's batches arrive in ascending order, before the head that pins them, so an
  undecided batch is the ordinary case for a member that catches up after the removal.
- **When a member applies a closing entry that removes `d`,** it applies those of `d`'s batches the final heads pin,
  refuses those they refuse, whenever they arrive, and holds the undecided ones as above. If it had already applied a
  batch of `d` that the heads refuse, it rebuilds without it (§10.4).
- **A view that names a batch of a removed device that its final heads refuse** names a refused batch, not a
  withheld one. A member never fetches it, and never reports it (§10.3).
- **A member applies a fetched batch only after it has applied every log entry up to the log head the service served
  with that fetch.** A member needs the current generation's key to open new batches anyway.

**How the cutoff is fixed.** The device that closes, which the rest of this spec calls the closer:
1. obtains its owner's authentication for the act (§3.6), or derives the code's keys;
2. **catches up once, to a fixed target.** The first page it fetches carries the store's highest arrival sequence at
   the moment of that read (§13.3), and that is the target. The closer applies the log to the head served with each
   page, fetches and applies every batch up to the target and no further, and asks once for any gap its views name
   (§10.2). It does not wait for uploads to stop, and does not chase batches that arrive after the target was read;
3. chooses each removed device's final heads from what it has now applied (§6.6);
4. signs the closing entry, with those heads in its membership part, and appends it.

**Every signed entry is fresh, and a failed one counts as disclosed.**
- `G_new`, every member slot, every padding slot and `r` are drawn afresh for every entry the closer signs, a retry's
  included (§6.2, §6.3).
- The bytes of an attempt that did not land count as disclosed. A dishonest service may hand them to any device,
  including one that the attempt gave a slot and a later entry removed. So a retry never reuses an attempt's `G_new`.
- Resending the identical bytes after no answer is the same signed entry, not a new one. The service appends it at
  most once.

**If the append fails:**
- **`409`: the log's head has moved.** The closer applies the new entries, and signs a fresh entry on top of them,
  with the heads it already holds. It does not catch up on batches again, so a retry costs one round trip however
  many batches have arrived.
  - If one of the new entries removes the closer, a member closer stops (§6.6). **An entry the code authorises does
    not stop:** its authority is the code's, not the device's, so a member that removes the device writing it cannot
    keep it from landing. The retry goes ahead, and that device, now removed, joins again with the code as a new
    device once the retry lands (§8.3).
  - If one removes a device the closer was removing, the closer leaves that device out.
- **`429`: the T rule.** Only a credential-authorised entry gets one, since the code is exempt from T. The closer waits
  `Retry-After`, then catches up again, to a new target, and signs a fresh entry.

**Every retry removes every device added by an entry that landed since the person confirmed,** together with the
devices it was already removing. The person confirmed the membership the closer showed them, and a device added after
that is not part of it. The closer names that device's final heads from what it has applied, as for any device it
removes (§6.6). Where its last catch-up came before the device was added, it has applied none of its batches, and no
view it applied names one, so every batch of that device is refused. The retry has no human step, so the code's
second try still lands within T (§3.5). So no retry takes the membership past what the person confirmed, plus the
device the entry adds.
- **Not done instead: showing the person the new membership before each retry.** Each showing would give a hostile
  member T to add another device, so the loop would never end.
- **The cost:** if the person pairs a device on one phone, or recovers one with the code, at the moment a closing by
  another phone retries, the retry removes that device. The device verifies its removal (§6.6), and pairs again.

**The heads are inside an entry the closer signs, and the authoriser signs over that.** Once the entry is in the log,
no party can move them: not the service, which holds no key, and not the removed device, which can only upload. So
whatever the service accepts or serves afterwards, every member that holds the closing entry applies no batch of `d`
that the heads do not pin (§3.4, above).

So with an honest service:
- every batch of `d` that the closer applied at its catch-up is pinned;
- every batch of `d` the service could store after the closing entry is refused at upload, since its credential is
  retired;
- **every member makes the same call on every batch,** because they all read the same heads. The merge layer needs
  exactly that, since it converges only on equal inputs.

**What the one-entry shape costs, stated as limits:**
1. **A removed device's batches that land after the closer's last catch-up and before its entry lands are refused.**
   The window opens when the closer reads its target, and closes when the entry lands: the fetching that catch-up has
   left, then about a second after the closer's last catch-up, for its signing and one round trip, plus one round trip
   for each retry after a `409`. A `429` starts a new catch-up, and with it a new window. Writes the removed device made
   in that window are lost.
2. **A member that applied one of them in that window rebuilds** (§10.4). So a rebuild happens under an honest
   service too. A rebuild alone shows the person nothing. The notice of a fork (§10.6) stays driven by comparing views
   (§10.3).
3. **What a rebuild cannot undo** (§10.4) is therefore reachable under an honest service as well, not only after a
   fork.

The entry does not instead wait for a removed device's uploads to stop, with an append condition such as "no batch has
arrived since sequence X". A member that keeps uploading could then hold off every closing, the code's included, and
uploads would again touch the log (§3.5).

**So, for M1:**
- **Members refuse, by the final heads in the closing entry.**
- The closer fixes those heads against batch arrivals at its catch-up, and the entry's signatures fix them for good.
- The service's own refusal of the retired credential is what keeps an honest service from storing anything members
  would refuse.

### 3.5 The race, worked through

| Moment | What a removed device, or any hostile member, can do | Why |
|---|---|---|
| Before the closer catches up | Upload batches. The closer applies them, the final heads pin them, and every member accepts them. | It is a member (§3.2, fact 1). |
| Between the catch-up and the closing entry's landing | Upload batches. The service stores them, since the credential is still current, but the heads do not pin them, so every member that holds the closing entry refuses them. A member that applied one first rebuilds (§10.4). | The heads are fixed at the catch-up (§3.4, cost 1). |
| Racing the closing entry | Land a closing entry of its own first, such as one that removes the device removing it. If it wins, the person's other devices may now be the removed ones. | Any member may remove any member (§3.6). |
| Delaying the removal | Only by landing entries itself. **Uploads delay nothing:** the closer catches up once, to the target its first page names (§13.3), and no append waits on uploads. An unmodified app appends an entry only on its owner's confirmed act (§3.6), or as the one rotation after a self-removal (§6.6), so it cannot. A modified client can win the race at every T boundary, indefinitely. | **Why this cannot be prevented:** the service cannot prefer the honest member's entry without telling members apart, and E exists so that it cannot (M9). Even a service that could tell them apart could not tell which one is honest: both are members. The one authority it can recognise and prefer is the recovery code. |
| Blocking the recovery code | **Nothing.** Within T of any credential-authorised entry, no other credential-authorised entry can land, and the code's entry needs only the log's head. So the code's first try lands, or it loses to one credential-authorised entry and the second lands, provided one round trip fits in T: a retry re-applies the log, does not catch up on batches again, and asks the person nothing (§3.4). If its first try starts after T has run out, a race begins a new window, and the code lands inside it. A member that keeps uploading delays neither try: the catch-up's target is fixed by its first page. A device that the winning entry added is removed by the retry, together with the devices the code was removing. | §3.4's rules. The code is exempt from T, so it never gets a `429`, and uploads never touch the log. |
| After a bricking entry (below) | Nothing that stops the code, for the same reason. | The same. |
| After the closing entry lands | Nothing more is stored: its credential is retired. Every member that holds the entry refuses its batches beyond the final heads, whenever they arrive. | Rotation, and the heads in the entry. |
| Rewriting its own past | Nothing. A different batch at an old number does not hash to what its successor names. | The per-author chain, pinned by the final heads. |
| Reading what follows | Nothing sealed after the closing entry, apart from that entry's membership part, which is sealed under the generation it held so that it can verify its removal (§6.6). It learns who removed it, and the rest of that one change. | The generation rotated, and it has no slot in the entry. |
| With a dishonest service's help | Have one member apply a batch beyond the final heads, by hiding the closing entry from that member. When the member reads the entry, it rebuilds its state without the batch (§10.4). It cannot make such a batch stand at any member that holds the entry, nor move the heads, which the entry's signatures fix. | A dishonest service can always fork (§3.2, fact 4). MLS states the same of its delivery service, including suppressing the commit that would lock an attacker out (RFC 9420 §16.9). |

**What E leaves open, stated as limits:**
- **A hostile or faulty member can brick the vault.**
  - It does so with a closing entry whose new secret it wraps to no one else. The service cannot check the sealed
    slots, and could not under B either.
  - Members detect it: they find no usable slot, though the entry's membership part does not remove them (§6.7). A
    device the entry does remove can verify that it was removed, because the membership part is sealed under the
    generation it held (§6.6). So no device mistakes a broken entry for its removal, and the recovery code repairs
    the broken one.
  - MLS has the same property: a malformed commit can lock members out (RFC 9420 §16.12).
- **A member can omit the recovery code's slot, but not unseen.**
  - The code's slot is derived from the new generation's secret, so every member recomputes it and checks that it is
    there (§6.3, §6.7). The service, which holds no secret, still cannot tell it from the others.
  - An entry without it is broken, like any other bricking entry. Members stop writing, tell the person, and the code
    repairs it. Written on a member, the repair loses nothing. Written on a new install, which holds no secret of
    the generation the code was left out of, the repair carries the newest generation secret that install holds
    (§6.2). That one generation then stays unreadable to every device that did not already hold it. Honest members
    wrote nothing under it, since they stopped on finding the entry broken, and every membership part stays readable,
    so a device added later still learns every member's keys.
  - So a member that drops the code cannot leave recovery quietly disabled for the generations after it.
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
- **The service accepts the code's entries at any time, and they are exempt from T.** So no member can keep them from
  landing (§3.5). Like every entry, they name the current generation (§3.4).
- **No device may replace the code's keys or remove them, whatever authentication the device presents.** That is
  what makes a device's eviction of the others temporary: the code can always undo it.
  - The service refuses a credential-authorised entry that names a new signing key for the code, and members reject
    one. Members also reject a credential-authorised entry that replaces the code's HPKE key, which the service cannot
    see (§6.7).
  - An entry is the code's exactly when the code's key authorises it. A member's entry can never claim to be the
    code's, and the code's can never claim a member as its actor (§6.7).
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
    That holds while the thief cannot reach the code, which needs the owner's biometry only where and when the
    platform applies its theft protection: on iOS away from familiar locations by default, or everywhere with
    "Always", and on Android where a Class 3 biometric is enrolled (§8.4).
- **A device that removes itself** creates the new generation, so it knows that generation's secret. The first
  member to see the removal rotates once more (§6.6), and once that rotation lands, the device that left holds no
  current secret. Until then, which is at least T, and for as long as no other member is online, batches the remaining
  members write are sealed under a generation that device made. That fits what a self-removal already assumes: a
  device trusted to delete its copy. To be rid of a device that cannot be trusted to follow the protocol on its way
  out, remove it from another device.
  - **Not done instead: members holding their uploads until the rotation lands.** That would be an ordering rule, for a
    device this spec already trusts to delete.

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
  - With escrow on, a device can read the code and replace it under (a) anyway, acting as the code. So (a) costs only
    the person who lost both the paper and the escrow.

### 3.7 Erase

**An erase is a log entry.** So it is ordered, cannot be replayed, and is authenticated twice:
- **At the service,** by the current generation's credential, under the same T rule as a closing entry, or by the
  code's key. So a removed device cannot erase.
- **At members,** by a member's signature made with the owner's authentication, or by the code.

**After an erase, whoever wrote it:**
- The service drops every batch and pairing message, and keeps the log, ending in the erase entry, as the vault's
  tombstone. The log endpoint keeps serving it, to the same credentials as before (§13.3). Every other request gets
  `410`.
- A device that later reaches the vault reads the erase entry and verifies it against the log it holds. It then
  wipes at once, as O1 below rules.
- **A device that finds the vault missing, with no verifiable erase entry, does not wipe** (M7). It reports a missing
  vault. The service cannot forge an erase, since it holds neither a credential's secret nor the code.
- **Deleting ciphertext is a promise the operator keeps, not a cryptographic property.** A dishonest operator can keep
  ciphertext after an erase. It still cannot read it.

**An erase by the code** is the same: the service drops the batches at once and keeps the log as the tombstone, and
every device that verifies it wipes at once. Without the log, no device could verify the code's erase, and none would
ever wipe.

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

§13.4 publishes, as the claim, two tables: what the service **stores**, and what it can **observe** by watching
requests. They differ, and the second is weaker. Under E, in short:
- **What it stores tells it:**
  - that a vault exists;
  - when its membership changes, but not whether a change adds or removes a device, except that a closing followed
    at least T later by another hints at a self-removal (§13.4);
  - when the recovery code acts, and when it is replaced;
  - that a vault was erased;
  - how many batches there are, and each one's size class, generation, handle and arrival time;
  - which handles were pruned.
- **What it stores never tells it:**
  - any content;
  - a batch's author or number;
  - how many devices the vault has;
  - device names or device public keys;
  - anything that links the vault to the relay or to another Aeyo service.
- **What it can estimate by watching requests,** under Oblivious HTTP as well:
  - which requests come from one device, through each device's cursors;
  - so roughly how many devices fetch, and which device uploaded each batch;
  - how many devices the vault has, from the reads under a retired credential that follow each closing, and which
    device a closing removed, from the cursor that reads under the retired credential and never again;
  - that a pairing happened, and which closing added a device, from a new cursor reading the whole vault;
  - which handles belong to one author, through gap lookups;
  - which device was offline across a rotation, from a `409` and its resealed upload;
  - the network address and timing of every request, unless O5 adopts Oblivious HTTP, and through them, possibly, a
    link to the relay (§11).

This protocol narrows the second list with two cheap rules (§13.4) and does not claim to close it.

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
- **a record of every batch it has opened, accepted or refused,** for the vault's life: `d`, `n`, the batch hash,
  `prev` and which of the two, about 90 bytes a batch, and the coverage of the snapshot it started from (§10.5). A
  head's walk (§3.4), a view (§10.3) and the stream's completeness check (§10.2) read this record. The envelope itself
  need not be kept: a batch not yet pruned can be fetched again by handle, and a pruned one is covered by a snapshot;
- for its routine stream (§10.2): the highest header generation seen there; the handle and acknowledgement time of
  each acknowledged upload not yet seen back in it; and the arrival sequence of each looked-up envelope above its
  cursor, until the stream passes it;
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
- **Old generations stay readable.** Each closing entry carries the previous generation's secret, sealed under the
  generation the entry starts (§6.2), so a member holding `G_g` can walk back to every earlier generation. This is the same shape as Keybase's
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

This is the batch's shape (§5). A log entry seals two parts, each under a key of the same shape with an `info` of its
own, so that no two parts of one entry share a key (§6.2).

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
- The object key depends only on the generation's secret and on `r`, and the header names both the generation and
  `r`.
- Every member holds the same secret for a generation, because §6.7 checks each one against the credential the log
  installed for it: a secret from a slot, and each previous secret met while walking back.
- So every member derives the same key for a given object.
- So the AEAD's lack of key commitment cannot make two members read two different plaintexts from one ciphertext.

### 4.5 HPKE

- **Suite:**
  - KEM `0x0020`, DHKEM(X25519, HKDF-SHA256);
  - KDF `0x0001`, HKDF-SHA256;
  - AEAD `0x0003`, ChaCha20Poly1305 (RFC 9180 §7).
- **Base mode** wraps a generation secret into a slot (§6.3).
- **PSK mode** seals the pairing message (§7). RFC 9180 §5.1.2 requires a PSK with at least 32 bytes of entropy; the
  pairing secret has exactly that.
- **One deviation, recorded.** A new device's HPKE key serves both modes: PSK mode for its pairing message, then base
  mode for its slots. RFC 9180 §9.2.3 allows that, and notes that *"there is no formal proof of security at the time
  of writing for using multiple modes in parallel"*. The key receives exactly one PSK-mode message, the pairing
  message, before it receives any slot. A separate pairing key would cost 32 more bytes in the QR code (§7) and a
  second key to hold and discard, for a gap the RFC itself treats as unproven rather than unsound: it constructs HPKE
  *"to be secure in such settings due to domain separation using the suite_id variable"*. This spec accepts that, and
  puts the question in the pre-launch audit's scope.
- **Every HPKE seal in this spec is single-shot:** one `Seal` with sequence number 0, and the encapsulated key sent
  before the ciphertext. No exporter is used.

### 4.6 The key derivations, collected

| Derived | From | How |
|---|---|---|
| A generation's credential, batch root, log root and handle key | `G_g` | §4.2 |
| An object's key | the batch root or log root, and the object's `r` | §4.4 |
| A batch's handle | `handle_key_g`, `d` and `n` | §10.1 |
| The recovery code's signing key and HPKE key pair | the code | §8.2 |
| The ephemeral key of the code's slot | `G_{g+1}` and the entry's `r` | §6.3 |

Every derivation is HKDF, or a key generation the RFCs define from a seed: RFC 8032 §5.1.5 for Ed25519, and RFC 9180
§7.1.3 `DeriveKeyPair` for X25519.

### 4.7 The Rust libraries, and what follows from them

| Primitive | Library | Audit status as found |
|---|---|---|
| SHA-256, HKDF, ChaCha20-Poly1305, Ed25519 (from a 32-byte seed), ECDSA P-256 verification | `ring` 0.17. Its AEADs are AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305, all with 96-bit nonces. Ed25519 key pairs are built from a seed with `from_seed_and_public_key`. | Not established by this draft. It is to be confirmed for the pre-launch audit. |
| HPKE (RFC 9180) | `rust-hpke` (`hpke` 0.15.1) or `hpke-rs` (0.8.0). The code's slot needs a seal with a supplied ephemeral key (§6.3). **The crate computes it explicitly:** `(skE, pkE) = DeriveKeyPair(ikmE)`, then DHKEM's `Encap` (RFC 9180 §4.1) with that key pair in place of `GenerateKeyPair()`. Appendix A's vectors derive every ephemeral key the same way, *"(skX, pkX) = DeriveKeyPair(ikmX)"*, and pin it. It never works by feeding a library's random source, whose use can change between versions. Where neither library offers `Encap` with a supplied key pair, the crate writes §4.1's `Encap` out from that library's `DeriveKeyPair`, X25519 and labelled HKDF, held to the same vectors. | **Neither has a published audit.** `rust-hpke`'s README: *"To the authors' knowledge, nobody has performed a paid audit of this crate."* `hpke-rs` describes only its libcrux backend as formally verified. |

**What follows:**
- The crate takes HPKE from one of these, holds it to RFC 9180 Appendix A's published test vectors, and puts it inside
  the pre-launch audit's scope.
- The alternative is to compose RFC 9180's base and PSK modes from `ring`'s primitives. That means writing the RFC's
  key schedule by hand, which is bespoke code where a library exists.
- **Ed25519 verification** follows §6.2's rule. `ring`'s verifier, as read on its main branch for this draft, checks
  `S < L` and compares `R`'s bytes with the encoding of `[S]B − [k]A`, which is the cofactorless equation and a
  canonical `R`. It makes no small-order check, so the crate makes §6.2's canonical and small-order checks on `A` and
  `R` itself, as byte comparisons beside it. The test vectors hold both to the rule.

## 5. The sealed batch envelope

### 5.1 Layout

A batch, and a snapshot (§10.5), travel as one envelope:

```
envelope = clear header (70) || ChaCha20-Poly1305 ciphertext of the padded inner plaintext || tag (16)
```

**The clear header** is 70 bytes, and is the AEAD's associated data:

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | format version, `1` |
| 1 | 1 | object kind, `1` for a batch-store object |
| 2 | 16 | vault id |
| 18 | 4 | generation, `u32` |
| 22 | 16 | handle (§10.1) |
| 38 | 32 | `r`, the object key's salt (§4.4) |

**The inner plaintext**, in order. Every count and length is the exact number of what follows it:

| Field | Size | Meaning |
|---|---|---|
| inner version | 1 | `1` |
| inner kind | 1 | `1` batch, `2` snapshot (§10.5) |
| `d` | 16 | author device id |
| `n` | 8 | `u64`, the batch number, from 1 |
| `prev` | 32 | the batch hash (§5.2) of the author's batch `n − 1` on this chain; 32 zero bytes when `n = 1` |
| log head seen | 8 + 32 | `u64` index, then the hash, of the newest log entry the author had applied |
| view count `k` | 2 | `u16`, at most 28 |
| view | 56 each | `k` entries of: device id 16; batch number `u64`; batch hash 32 (§10.3) |
| coverage | snapshots only | §10.5's layout. Absent from a batch of inner kind 1. |
| unapplied | snapshots only | §10.5's layout. Absent from a batch of inner kind 1. |
| payload length | 4 | `u32` |
| payload | variable | the merge layer's batch: opaque bytes |
| signature | 64 | the author's ECDSA P-256 signature, `r ‖ s` (§5.2) |
| padding | variable | zero bytes, up to the size class (§5.4) |

**A member MUST refuse an envelope:**
- whose format version, object kind, inner version or inner kind it does not know;
- whose vault id is not this vault's;
- **whose handle is not `HMAC(handle_key_g, …)` of its inner `d` and `n`** (§10.1), for the generation in its header.
  Otherwise any member could re-envelope signed content under another device's handle;
- whose fields overrun its length, or whose view or coverage breaks its own ordering rule (§10.3, §10.5);
- whose padding is not all zero bytes;
- **whose length is not the size class of its unpadded length** (§5.4). The unpadded length is 70, plus the inner
  plaintext through the signature, plus 16. So each signed batch has exactly one valid length.

### 5.2 What is signed, and what is secret

```
M          = "aeyo-vault/1 batch" || vault_id || (inner plaintext from inner version through payload)
signature  = ECDSA-P256-SHA256(signing key of d, M), as the 64 bytes r || s
batch hash = H(M)
```

| Part | The service sees | Members check |
|---|---|---|
| Clear header | Everything in it | The generation picks the key, and the vault id must match. |
| Ciphertext | Its length, which is a size class | The AEAD opens it under the generation's object key. |
| `d`, `n`, `prev`, view, log head, payload | Nothing | The signature verifies under `d`'s key from the log. `d` is accepted (§3.4). The chain holds (§5.3). |

**The signature is inside the ciphertext,** so the service cannot link batches to an author through it.

**The merge layer's own copy of `d` and `n`** sits inside the payload, which this layer never reads (§1.2). So the
merge layer checks it: this layer hands it the batch's bytes with the envelope's `d` and `n`, and the merge layer
refuses a batch whose own copy differs. That is one of the two things this layer asks of it; the other is the snapshot
check (§1.2, §10.5).

### 5.3 The chain, and resealing

- Each batch's `prev` is its author's previous batch hash, so an author's batches form a chain, and a head pins it.
- The batch hash covers neither the generation nor the signature. So a batch resealed under a new generation stays on
  its chain.
- ECDSA signatures are randomised, and the hash covers no signature, so a fresh signature changes nothing either.
- **An author uploads its batch `n` only after the service has acknowledged its batch `n − 1`.** So the service
  never holds an author's batch without the one before it, and a gap in what it holds is a batch it withheld or
  pruned (§10.5), never one its author has not sent yet.
- **An author MUST NOT write the signed content of a batch twice.**
  - It keeps every signed batch until the service acknowledges it.
  - It reseals that same signed content when a rotation refuses it (§3.4), under a fresh `r` and the new
    generation's handle.
  - **A retried upload that got no answer resends the identical envelope,** the same `r` included, so the service
    stores it once and returns the same arrival sequence (§13.3).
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
| **Closing** | 2 | The current generation's credential, or the code | Yes | Any entry but an erase. |
| **Erase** | 3 | The current generation's credential, or the code | No. It ends the log. | Any entry but an erase. |

Draft 0.1 had a fourth kind, a settling entry that followed each closing entry with the removed devices' heads. It is
removed: the closing entry now carries the heads itself (§3.4).

### 6.2 Layout

An entry is, in order: a clear header, its slots, its sealed previous secret, its sealed membership part, and the
authoriser's signature.

**The clear header** is what the service reads and checks:

| Field | Size | Meaning |
|---|---|---|
| format version | 1 | `1` |
| kind | 1 | §6.1 |
| vault id | 16 | |
| index | 8 | `u64` |
| `prev` | 32 | `H` of the previous entry's full bytes; zeros for genesis |
| generation | 4 | `u32`. For genesis, `1`. For a closing entry, the generation it closes. For an erase, the current generation. |
| authoriser | 1 | `1` that generation's credential, `2` the recovery code |
| new credential | 32 | the new generation's Ed25519 public key (genesis and closing), else zeros |
| new recovery key | 32 | the code's public signing key R: in genesis, and in a closing entry by the code that replaces the code; else zeros |
| `r` | 32 | 32 fresh bytes from the CSPRNG for every entry signed, a retry's included: the salt for both sealed parts' keys, and for the code's slot (§6.3). `G_new` and every slot are fresh for every entry signed too (§3.4). |
| slot count | 1 | 16 for genesis and closing, 0 for erase |

The clear header is 160 bytes.

**Then, after the header:**

| Field | Size | Meaning |
|---|---|---|
| slots | 80 each | §6.3 |
| previous secret | 48 | closing only: `G_g`, sealed, then its 16-byte tag, except in a repair by the code (below). Absent from genesis and erase. |
| membership part | 2048 + 16 | sealed, then its 16-byte tag (below) |
| authoriser signature | 64 | Ed25519 by the authoriser over `"aeyo-vault/1 log" ‖` every byte above |

**The two sealed parts** are each ChaCha20-Poly1305 with a 12-byte zero nonce, as in §4.4, and with their own keys:

| Part | Key | Associated data |
|---|---|---|
| previous secret | `HKDF(salt = r, IKM = log_root_{g+1}, info = "aeyo-vault/1 log previous secret", L = 32)`, where `g + 1` is the generation the entry starts | every byte before it: the header and the slots |
| membership part | `HKDF(salt = r, IKM = log_root of the sealing generation, info = "aeyo-vault/1 log membership", L = 32)` | every byte before it: the header, the slots, and the previous secret |

**The sealing generation of the membership part** is the generation in the header: the one a closing entry closes,
the one an erase is part of, and `1` for genesis. So every device that held the closed generation can open the
membership part of the entry that closed it, including a device it removes (§6.6). One case differs, a repair by the
code, below.

**The previous secret, one rule.** A closing entry that closes generation `g` carries a previous secret, and a device
that opens one, going forward or walking back:
- **MUST** find that it derives (§4.2) the credential the log installed for `g`;
- **MAY,** on an entry the code authorises, find instead that it derives the credential of an earlier generation `k`.
  The walk back then resumes from `k`, and the entry's membership part is sealed under the generation the entry starts;
- treats any other previous secret as breaking the walk, and reports the entry as broken (§6.7).

So a device knows which key the membership part takes from which credential the previous secret derives, and never
tries keys until one opens (§3.2, fact 3). No field names a previous secret's generation, and this rule needs none:
the credential a secret derives names it, and the log lists every credential.

**Which previous secret a closing entry by the code carries:** the newest generation secret its writer holds from
which the walk back is unbroken. That is `G_g` wherever the writer holds it and the walk from `g` holds, and then the
membership part is sealed under `g`, as for any closing entry. It is an earlier one only in a repair, on top of an
entry that members have already reported as broken (§6.7):
- **The writer holds no `G_g`.** The writer uses `G_g` wherever it holds it: from the code's slot, or from its own
  slot as a member. So it lacks `G_g` only when a member left the code's slot out of generation `g` (§3.5) **and** the
  entry is written on an install that was no member of `g`, such as a new phone recovering with the code. The code
  holds every generation whose code slot it has, so the writer carries the newest of those.
- **The entry that started `g` carries a previous secret the walk rejects.** The writer carries the secret of the
  generation that entry closed, so that a device added later walks past it.

What a repair that skips generation `g` costs:
- **Generation `g` stays unreadable** to every device that did not already hold it. Honest members wrote nothing under
  it, since they stopped on finding its entry broken.
- **Nothing else does.** The walk resumes below `g`, so it never needs the bad entry's own previous secret. Every
  membership part opens to a device added later: the bad entry's under the generation it closed, which the walk
  reaches, and the repair's under the generation it starts. So a later device learns the P-256 key of every device
  added before the gap, and accepts their batches.
- **Not a previous secret of zeros.** With one, a later device's walk would stop at the repair. It could open no
  membership part from before the gap, so it would never learn the keys of the devices added before it, and would
  refuse every batch they write afterwards.
- **The limit.** If two entries in a row leave the code out, the code cannot read the second one's membership part
  either, since it is sealed under the generation between them. A repair then needs a member that holds that
  generation. Recovery on a new install cannot do it, and the person starts a new vault (§3.6, O2).

A device with no slot has only generation `g`'s key. On an entry whose membership part is sealed under the generation
it starts, the part does not open for it, so it reports a broken entry and never treats it as its removal (§6.6).

**The membership part's plaintext**, in order, padded with zero bytes to 2048 bytes:

| Field | Size | Meaning |
|---|---|---|
| actor | 17 | `u8`: `1` a member, `2` the code; then the member's device id, or 16 zero bytes for the code |
| added count | 1 | `0` or `1`. A closing entry adds at most one device. Genesis adds the first device. |
| added device | 178 each | device id 16; P-256 public key 65 (SEC1 uncompressed); HPKE public key 32; name length `u8`; name 64, UTF-8, padded with zero bytes |
| removed count | 1 | |
| removed devices | 16 each | device ids |
| head count | 1 | at most 27 |
| final heads | 56 each | device id 16; batch number `n`, `u64`; batch hash 32 (§5.2). The final heads of every device this entry removes, at most two for each (§6.6). |
| code's HPKE key | 32 | RH's public key: in genesis, and in a closing entry by the code that replaces the code; else zeros |
| member signature | 64 | **only if the actor is a member:** its ECDSA signature over `"aeyo-vault/1 log member" ‖` the membership part's associated data `‖` every plaintext byte before this signature. It is made after the owner's authentication (§3.6). |

- **Genesis** names the code as its actor, the first device as added, and no removal or heads.
- **A closing entry** names who acted, what it adds and removes, and the heads.
- **An erase** names who acted, and nothing else.

The member's signature covers the associated data, so it binds the header, the new credential, every slot and the
sealed previous secret to the member's act, as well as the change itself.

**The membership part's rules.** A device rejects an entry whose membership part breaks any of them (§6.7):
- the actor's id is 16 zero bytes exactly when the actor is the code;
- an added device's name is 1 to 64 bytes of UTF-8 with no zero byte, and the rest of its 64 bytes are zero;
- an added device's P-256 key is a valid point in SEC1 uncompressed form (`0x04 ‖ X ‖ Y`);
- an added device's HPKE key is not a point of low order. **The check:** a trial `Encap` to it (RFC 9180 §4.1) fails
  with §7.1.4's all-zero check exactly when it is one. A clamped X25519 scalar is 8 times a number smaller than the
  prime order of the curve's large subgroup, and of its twist's, so the result is all zero exactly when the point's
  order divides 8. Every later slot to such a key would fail the same way;
- removed device ids are in strictly ascending bytewise order, so none repeats;
- final heads are in strictly ascending order of (device id, `n`, hash), every head names a device the entry
  removes, and no device has more than two;
- the counts fit: genesis adds one device and removes none; an erase adds, removes and names nothing;
- every unused byte, the code's HPKE key when it is not set and the padding after the last field, is zero.

**Uniqueness.** A device rejects a genesis or closing entry that adds a device whose id or P-256 key the log has ever
listed, in any entry before it. A restored or cloned install pairs with a new id and new keys (M2), so a repeated one
is a bug or an attack.

**Sizes.** Every entry of a kind has the same size, so the sizes tell the service nothing beyond the kind:

| Kind | Bytes |
|---|---|
| Genesis | 160 + 16 × 80 + 2064 + 64 = 3568 |
| Closing | 160 + 16 × 80 + 48 + 2064 + 64 = 3616 |
| Erase | 160 + 2064 + 64 = 2288 |

**Signatures.** Every Ed25519 signature in this protocol, an entry's and a request's (§13.2), is verified by one rule,
at the service and at members alike. With `A` the public key, `R` and `S` the signature's halves, and `k` as RFC 8032
§5.1.7 computes it:
1. reject if `S ≥ L`, the group order;
2. reject if the encoding of `A` or of `R` is not canonical: its `y` is not below `p`, or `x` is 0 with its sign bit
   set (RFC 8032 §5.1.3);
3. reject if `A` or `R` is a point of small order, one of the eight whose order divides 8;
4. accept exactly when `[S]B = R + [k]A`, the cofactorless equation, checked as the encoding of `[S]B − [k]A` equal to
   `R`'s 32 bytes.

**Why one rule.** RFC 8032 §5.1.7 allows two equations: *"It's sufficient, but not required, to instead check [S]B = R
+ [k]A'."* A signature with a small-order part passes one and fails the other, so two implementations that each
follow the RFC can disagree on one entry: the service appends it and members reject it, or the reverse. This rule is
that of libsodium's released `crypto_sign_verify_detached`, versions 1.0.18 to 1.0.22 and its `stable` branch. Its
unreleased `master` has moved to the cofactored equation and no longer requires a canonical `R`, so this spec names the
rule by its checks, not by a library. The test vectors carry each edge case. An entry's hash covers its signature's
bytes (`prev`), and this rule leaves no third party a second valid encoding of a signature it sees.

### 6.3 Slots

- **Each genesis or closing entry carries 16 slots,** of 80 bytes each.
  - One holds the new generation's secret for each remaining or added member, and one holds it for the code.
  - The rest are padding.
- **Every slot is one single-shot HPKE base-mode seal** (§4.5), written as the 32-byte encapsulated key followed by
  the 48-byte ciphertext, with:

  | Input | Value |
  |---|---|
  | `pkR` | the recipient's HPKE public key |
  | `info` | `"aeyo-vault/1 slot" ‖ vault_id ‖ u64(index) ‖ u32(new generation)`, where the new generation is `1` for genesis and `g + 1` for a closing entry |
  | `aad` | the entry's clear header, all 160 bytes |
  | plaintext | the new generation's secret, 32 bytes |

- **A member's slot** uses an ephemeral key drawn at random, as RFC 9180's `Encap` does.
- **The code's slot is derived,** so that every member can check it is there. Its ephemeral key comes from the new
  generation's secret and the entry's `r`:

  ```
  ikmE       = HKDF(salt = r, IKM = G_new, info = "aeyo-vault/1 code slot ephemeral", L = 32)
  (skE, pkE) = DeriveKeyPair(ikmE)                    RFC 9180 §7.1.3, DHKEM(X25519, HKDF-SHA256)
  code slot  = the seal above, with that ephemeral key, to pkR = the code's HPKE public key
  ```

  `G_new` is the secret the entry installs, and the code's HPKE key is its current one, or the new one in genesis and
  in an entry that replaces the code. Everything else in the seal is fixed, so the 80 bytes are a function of
  `G_new`, `r`, the header and the code's key alone. A member that has opened its own slot recomputes them, and finds
  them among the entry's slots (§6.7).
  - **Who can compute it:** only a holder of `G_new`, which is to say a member of the new generation, the code, or a
    device added later that walks back to it. Each already holds the plaintext. Knowing `skE` lets them recompute the
    slot's shared secret, which yields that same plaintext and nothing about the code's private key.
  - **Who cannot:** the service, and a device the entry removes. Both see `r` and the header, and neither holds
    `G_new`. Nothing derived from `G_new` is sealed under the generation the entry closes: the membership part holds
    no secret of the new generation, so a removed device that opens it learns nothing that leads to `ikmE` (§6.2).
  - **Uniqueness:** `r` and `G_new` are fresh from the CSPRNG for every entry signed, a retry's included (§3.4). So
    `ikmE` is never reused, which RFC 9180 §9.2.3 requires: *"An ikm input to
    DeriveKeyPair() (Section 7.1.3) MUST NOT be reused elsewhere."* It is independent of the keys §4.2 derives from
    the same secret, which use another salt and other labels.
  - RFC 9180 derives the ephemeral key the same way in its own test vectors, `(skE, pkE) = DeriveKeyPair(ikmE)`
    (Appendix A), and §9.7.5 recommends combining ephemeral randomness with a long-term secret.
- **A padding slot is a real seal too,** with the same `info` and `aad`, of 32 random bytes, to an X25519 key pair
  generated for that slot alone and then discarded. Like a member's slot, it is sealed afresh for every entry signed.
  - Random bytes would not do. A real slot begins with an X25519 public key, whose top bit is always zero
    (RFC 7748 §5: *"For X25519, the unused, most significant bit MUST be zero"*), and which lies on the curve. Random
    bytes fail both tests often enough that the service could count real slots across a vault's entries.
  - With every slot a seal, the service cannot tell slots apart. Members can tell only the code's slot, by
    recomputing it.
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
  - **Only two signed batches prove it.** A view entry, or a `prev`, that names a hash at `(d, n)` other than the one a
    member holds is a claim by the batch's author, not a signature by `d`. It makes the member look `(d, n)` up
    (§10.3), and never declares a clone by itself. Otherwise any member could brand an honest device a clone by naming
    a random hash.
- **A member accepts both branches of a current member's forked chain.** The merge layer applies both and reports the
  clone (M2). If sealing refused one branch, members that received the branches in different orders would hold
  different batches.
- **What a device does with the report:**
  - **If the clone is of itself,** meaning a batch under its own `d` that it did not write, it stops writing under
    `d`. It tells the person that this device needs to pair again, and pairs as a new device once a member removes
    `d`.
  - **If the clone is of another device,** it tells the person that the device appears to be running twice, names it,
    and offers to remove it.
- **Removing a cloned device:** the closing entry that removes it names the heads of its two highest branches (§6.6),
  so both branches of a clone are pinned and nothing more is accepted. A third branch, which only a hostile member or
  a second restore makes, is refused.

### 6.5 Adding a device

1. The new device pairs (§7). The member that scanned it, with its owner's authentication, catches up (§3.4) and
   writes a closing entry that adds the new device, with a slot for it. The entry names no heads, unless it also
   removes a device.
2. The member deposits the pairing message (§7), which is this closing entry's mailbox exchange.
3. The new device opens its slot and derives the credential. It walks back the generations (§4.2), fetches the log and
   the batches, and passes a time check (§9) before its first write (M3).

### 6.6 Removing a device

1. A member, with its owner's authentication, or the code, catches up (§3.4) and writes a closing entry that names
   the devices removed, and their final heads. Every other member and the code gets a slot.
2. **The final heads of a removed device `d`** are at most two, chosen from its candidate heads by the view's own rule
   (§10.3): the two with the highest `n`, and on a tie the lower hash. **The candidate heads** are:
   - the tips of `d`'s branches in what the closer has applied: every batch of `d` the closer has applied that no
     other batch of `d` it has applied names as `prev`;
   - where the closer started from a snapshot, the heads of `d` that the snapshot's coverage names (§10.5), unless a
     batch it applied since names one as `prev`;
   - **every `(d, n, h)` that a view names, in a batch the closer has applied, where the closer has not applied that
     batch of `d`.** This pins what the closer's applied views claim, not only what it holds.

   Pinning is by hash, so it needs no possession. The closer, and every member, fetch a pinned batch they lack by
   handle (§10.2). **Under an honest service this changes nothing:** a batch that a view names arrived before the
   batch that names it, so the catch-up already holds it. A batch a view names that the service does not produce is
   reported (§10.3). So a service that withholds a removed device's batches from the closer cannot erase them in
   silence while any batch the closer has applied names them.

   A chain with no fork has one head. A cloned device has one per branch (§6.4), and two of them are named. A branch not
   named is refused, which is the right outcome for a device being removed. A device that wrote nothing has no head,
   and every batch of it is refused. If the heads of the devices this entry removes would exceed 27 in all, the closer
   removes fewer devices in this entry, and the rest in the next.

   **What two heads cost, stated as limits:**
   - **A third branch's batches are refused at removal.** A clone gives two branches. A third comes only from a
     hostile member, or from a second restore.
   - **A hostile member's view can name heads that displace a removed device's real branches,** by naming higher
     numbers on hashes no batch has. That is no more than a hostile member can already do by removing that device
     itself, with heads of its own choosing (§3.6, O3). The heads it names are reported as withheld (§10.3).
   - **A service that also withholds every batch that names the removed device's batches** can still erase them,
     within cost 1's window as the service tells it. It must keep from the closer, until the entry lands, every batch
     another member wrote after applying them, so the closer sees those members only as idle, which is never reported
     (§10.3). It must then still put those batches in the closer's routine stream, since a later lookup that finds one
     inside the stretch the stream has served is reported (§10.2). So it streams them once the entry lands, before any
     batch of the new generation, under arrival sequences after the closer's target. To the closer they are then
     arrivals inside cost 1's window (§3.4), which an honest service also produces, and the views they carry name
     batches the heads refuse, which is not reported for that reason. Arrival sequences are the service's word, so no
     check on them tells the two apart.
3. **A device that removes itself** first stops writing, uploads every batch it holds unacknowledged, and names its own
   newest acknowledged batch as its head. It wrote the new generation, so it holds that generation's secret. So
   **the first member that applies a self-removal writes a rotation:** a closing entry that adds and removes nothing,
   unless the log already holds a closing entry after the self-removal. A rotation changes no device's membership, so
   it needs no owner's authentication. Members that lose the race to write it see the winner's entry, and stop.
4. The closer makes this entry's mailbox exchange (§7).
5. **A device that reads a closing entry and finds no slot of its own** opens the entry's membership part, under the
   generation it holds, and runs §6.7's membership checks on it. Those are exactly the checks by which every member
   decides whether the entry's membership change applies (§6.7), so a device the entry removes and the members reach
   the same decision.
   - **If the checks pass and the part names it as removed,** it has been removed, verifiably. An honest app then
     deletes its copy of the vault, and tells its user why.
   - **A device that is writing an entry the code authorises** finishes that entry, retries included, before it acts
     on a removal of itself (§3.4). It then deletes its copy of the vault, as any removed device does, keeps the code
     it is acting with, and joins as a new device with the code (§8.3), which fetches the vault again. Its writes that
     the removal's heads refuse are lost, as any removed device's are.
   - **Otherwise,** whether the part does not open, a check fails, or the part does not remove it, the entry is broken
     for this device. It reports a bricked vault, as §6.7 says, and offers recovery with the code. **It never deletes
     anything on an entry it cannot verify.**
   - **A limit: a removal that lost its race.** A forking service can show a device a signed removal that lost its
     race to another entry at the same index, such as one that removed its closer. Its signatures are valid, so the
     device verifies it, and deletes its copy, though the vault never removed it. That entry was still a confirmed act
     by the person, on a member, and the person pairs the device again.

### 6.7 Checks every member makes on every entry

A device makes these checks on every entry, before it applies the entry. They come in two groups.

**The membership checks** need only the generation the entry closes, so every device that held it can make them, a
device the entry removes included. The one exception is a repair whose membership part is sealed under the generation
it starts (§6.2): only a holder of that generation opens it, so a device that repair removes cannot verify the removal,
and never deletes on it.
- **The chain:** the index, and `prev`.
- **The authoriser:** the signature verifies under the credential the log installed for the header's generation, or,
  with authoriser `2`, under the code's current key.
- **The kind:** the kind and the generation follow §6.1 and §6.2, and the membership part keeps §6.2's rules and its
  uniqueness rule.
- **The code's keys:**
  - a non-zero new recovery key is allowed only when the authoriser is `2`;
  - a non-zero code's HPKE key in the membership part is allowed only when the authoriser is `2`;
  - the two are both zero or both non-zero: the code is replaced whole, or not at all. In genesis both are non-zero.

  The service checks the first of these, since it reads the header. Only members can check the second.
- **The membership part opens** under its sealing generation (§6.2).
- **The actor:** the actor is the code exactly when the authoriser is `2`. A member actor's signature verifies under
  the key the log lists for that device, which MUST have been a member at the previous entry.
- **The change:** every device the entry removes was a member at the previous entry, and the membership after the
  entry has at most 15 devices.

**The generation checks** need the secret the entry installs:
- **The slot:** a genesis or closing entry carries a slot that this device can open, unless the entry removes this
  device. **The secret it yields MUST derive (§4.2) the entry's new credential.** If it does not, the device tries
  the other slots, and a secret that derives none of them counts as no slot.
- **The code's slot:** a device that holds the entry's new secret, from its slot, recomputes the code's slot
  (§6.3), and finds those 80 bytes among the entry's 16 slots. If they are missing, the entry is broken, as a slot
  that does not open is. So no member can leave the code out of a generation without every other member seeing it.
- **The previous secret,** where this device holds the generation the entry starts: it opens, and keeps §6.2's one
  rule for previous secrets. So a member that accepts an entry has checked the secret a device added later will walk
  back through.

**Which entries each check covers.** The slot and code's-slot checks cover the entry that adds this device, and every
entry after it. A device added later checks the entries before its add by the membership checks, and by walking back:
each previous secret it opens keeps §6.2's one rule, or breaks the walk there, and the device reports a broken entry.

**A bad entry** is one the service accepted and these checks reject. Its effect is defined by what every device that
held the closed generation can check, so that a device the entry removes and the members decide alike:
- **Its membership change applies** when the entry passes every membership check. Otherwise the membership is
  unchanged.
- **Its generation is unusable** whenever any check fails.
- **Either way,** a member treats the vault as bricked (§3.5). It stops writing to the vault, tells the person, and
  offers recovery with the code. A closing entry the code writes on top of the bad entry repairs the vault, and §6.2
  says which previous secret it carries. The bad entry stays in the chain.
- A device that applies the log from before its own add applies a bad entry the same way, and treats the vault as
  bricked only if no closing entry by the code follows it.
- A person without the code repairs nothing, and starts a new vault from one of their devices (§3.6, O2).

## 7. Pairing by QR code

**The new device shows the code, and a member scans it.**

1. **The new device generates:**
   - its signing key, HPKE key and device id (§4.1);
   - a 32-byte pairing secret `s`;
   - a 16-byte mailbox id `m`.
2. **It shows a QR code** whose byte-mode payload is, in order:

   | Field | Size | Meaning |
   |---|---|---|
   | version | 1 | `1` |
   | device id | 16 | |
   | P-256 public key | 33 | SEC1 compressed |
   | HPKE public key | 32 | X25519 |
   | `s` | 32 | |
   | `m` | 16 | |
   | device name | 1 to 24 | UTF-8 with no zero byte: the rest of the payload |

   That is at most 154 bytes. **The QR code uses error-correction level M,** at which a version-10 code in byte mode
   holds 213 bytes. Levels Q and H hold 151 and 119 there, too few.
3. **The member scans it.** It refuses a code whose HPKE key is a point of low order (§6.2), and tells the person the
   pairing failed. Otherwise it shows the device's name, asks for its owner's authentication, and writes the closing
   entry that adds the device (§6.5). The added device's name in that entry is the QR code's name, padded with zero
   bytes.
4. **The member deposits a pairing message at mailbox `m` on the vault service,** by `PUT /mailbox/{m}`.
5. **The new device collects the message from `m` and opens it with `s`.** In the closing entry it carries, the device
   opens its slot, then the previous secret, then the membership part, since the membership part opens only through
   the secrets the first two give (§6.2). Only then does it check that the entry adds it, with its own id and both its
   public keys. It fetches the log, and checks that the entry is
   there at the index and hash the entry's own bytes give. It joins as §6.5 step 3 says, and shows "Joined <member's
   name>'s vault".

**The pairing message** is one single-shot HPKE seal in **PSK mode** (§4.5), written as the 32-byte encapsulated key
followed by the ciphertext:

| Input | Value |
|---|---|
| `pkR` | the new device's HPKE public key, from the QR code |
| `info` | `"aeyo-vault/1 pairing" ‖ m` |
| `aad` | empty |
| `psk` | `s` |
| `psk_id` | `"aeyo-vault/1 pairing" ‖ m` |

Its plaintext, in order:

| Field | Size | Meaning |
|---|---|---|
| version | 1 | `1` |
| closing entry | 3616 | the entry that adds the new device, all its bytes (§6.2) |
| member name length | 1 | `u8`, 1 to 64 |
| member name | 64 | the member's device name, UTF-8 with no zero byte, padded with zero bytes |

So the plaintext is 3682 bytes, and every pairing message is 32 + 3682 + 16 = **3730 bytes**.

**The mailbox is one-shot for its 10-minute life.**
- The service opens a mailbox on the first request that names `m`, and keeps it for 10 minutes.
- It accepts one `PUT` in that time. Every later `PUT` gets `409`, before and after the message is collected.
- `GET` returns the message once, and the service then deletes it. The mailbox stays closed to `PUT` until its 10
  minutes end.
- The new device discards `s` after 10 minutes.

**A member whose `PUT` gets `409`** did not deliver the pairing message, so someone else reached the mailbox first. It
tells the person that the pairing was taken by another device, and that the new device should be paired again. It
then removes the device it just added, with the same confirmation as any removal (§6.6).

**Why a vault service that relays the message cannot sit in the middle:**
- The member took the new device's keys from the screen, a channel the service never sees. So the service cannot slip
  in keys of its own.
- The pairing message opens only for someone who holds `s`, which only the QR code carried. So the service can neither
  read the message nor forge one.
- The new device checks that the closing entry it was sent is in the log the service serves, at the index and hash
  given. A service that showed it a different log would be forking it from the member, which §10.3 detects as a
  fork, within the window it states.

**Every closing entry has one mailbox exchange,** so that the exchange does not tell an add from a removal (§13.4).
- For an add, it is the pairing message above: the member's `PUT`, and the new device's `GET`.
- For every other closing entry, the closer makes it alone. It draws a fresh random mailbox id, starts a `GET` on it,
  and `PUT`s a dummy pairing message. Its `GET` then returns it, and the service deletes it.
- **The dummy is a real seal:** a single-shot PSK-mode HPKE seal (§4.5) of 3682 random bytes, to an X25519 key pair
  generated for it alone and then discarded, with a random 32-byte PSK, and with the pairing message's `info` and
  `psk_id` on its own mailbox id. It is 3730 bytes, as every pairing message is.
  - Random bytes would not do, for §6.3's reason. A real message begins with an X25519 public key, whose top bit is
    zero and which lies on the curve, in its prime-order subgroup. 3730 random bytes pass those tests about once in
    32 times, so the service could label nearly every other closing entry as not an add.
- So the two cannot be told apart by size or by content.
- What this does not hide: a new device waits at its mailbox from the moment it shows its QR code, and that waiting
  shows that a pairing is under way (§13.4).

**What remains:**
- **The service can drop the message.** Pairing then fails, and the person tries again.
- **Someone who photographs the QR code within its 10 minutes** can deposit a message first, from a vault of their
  own, and so join the new device to that vault instead of the person's.
  - The member's `409` tells the person at once, on the member. With the service's help, that `409` is suppressed too:
    the service answers the member `201`, and delivers the photographer's message.
  - **The name the new device shows is the depositor's,** whoever deposited the message. So it is no check against a
    photographer who knows the person's device name.
  - **The check that holds** is that the new device shows the person's own data, which only their vault holds.
  - What the photographer gains is a fresh device's writes, until the person notices their data missing.
  - **Not done: a notice if the added device's first batch does not arrive within some minutes.** A fresh device may
    write nothing for days, and the person already sees their data missing, an outcome their own act leads them to
    expect.
  - **A short code compared on both screens is not added.** It would cost every pairing a step, against an attacker
    who must stand within sight of the screen, and who gains only that, while the new device's missing data already
    tells the person.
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
| **Typing** | Upper and lower case are the same. O reads as 0, and I and L as 1. Hyphens and spaces are ignored. After these mappings and the ignored characters, any character outside the alphabet, U and punctuation included, makes the input invalid, and the app says so. |
| **Check symbol** | None. A mistyped code finds no vault (§8.3), and the person is asked to check it. |
| **Value** | Each symbol is its index in the alphabet, 0 to 31. The 25 symbols are read as one 125-bit number, the first symbol most significant. |
| **Stored form** | Where a device or an escrow stores the code, it is the 25 symbols as upper-case ASCII, with no hyphens: 25 bytes. |

**Why 125 bits, and no stretching.**
- The code is not a password: it is fully random, so no slow hash is needed.
- An attacker who holds every vault's public key can test a guess against all of them at once. Even then, a million
  vaults leave about 2¹⁰⁵ guesses of work.

### 8.2 What the code derives, and what it unlocks

```
c          = the 125-bit value (§8.1), as 16 bytes, big-endian, so its top 3 bits are zero
PRK_r      = HKDF-Extract(salt = "aeyo-vault/1 recovery", IKM = c)
sign_seed  = HKDF-Expand(PRK_r, "aeyo-vault/1 recovery signing", 32)  → Ed25519 key pair R
hpke_ikm   = HKDF-Expand(PRK_r, "aeyo-vault/1 recovery hpke", 32)     → DeriveKeyPair (RFC 9180 §7.1.3) → X25519 key pair RH
```

Here HKDF-Extract and HKDF-Expand are RFC 5869's, with SHA-256, and the second argument of HKDF-Expand is its `info`.

**The code unlocks everything:**
- **R** is the vault's root authority (§3.6). The service holds its public key.
- **RH** has a slot in every genesis and closing entry. So the code opens every generation's secret, and through it
  every batch.

**One deviation, recorded.** RFC 9180 §7.1.3 says the input to `DeriveKeyPair` *"SHOULD have at least Nsk bytes of
entropy"*, which is 32 bytes for X25519, and that the keys *"have only as much entropy as the provided input
keying material"*. `hpke_ikm` is 32 bytes long, but carries the code's 125 bits. This spec accepts that:
- R comes from the same 125 bits, and R is the vault's whole authority. An attacker who could find RH by searching
  the code would find R with it. So RH is exactly as strong as the code, and no stronger input would change that.
- 125 bits holds against a classical attacker, and against every vault at once (§8.1).
- A longer code would cost the person more symbols to write down and type, and buy nothing while R stays at 125
  bits.

### 8.3 Recovering

1. The person enters the code on an install that has no vault. The device derives R and RH.
2. It asks the service which vault has R's public key, signing the request with R (§13.2). A mistyped code finds none.
3. It reads the log, authenticated with R. It opens the code's slot in each generation and walks the secrets back.
4. It fetches the batches, and passes a time check (§9).
5. It catches up (§3.4) and writes a closing entry signed by the code, which adds itself. It removes any device the
   person chooses, such as the lost ones, and names their final heads (§6.6). It makes the entry's mailbox exchange
   (§7).
6. The person's other devices that are still members carry on.

### 8.4 Escrow

| Platform | What is stored, and how | When escrow is unavailable |
|---|---|---|
| **iOS, iPadOS, macOS** | The code, as a keychain item marked synchronizable (`kSecAttrSynchronizable`). Apple requires a synchronizable item to use an accessibility class without `ThisDeviceOnly`, and to carry no access-control requirement. Apple lists Passwords and Keychain as end-to-end encrypted under standard data protection. | iCloud Keychain is off, or there is no Apple Account. **This spec found no documented way for an app to learn whether the item is syncing.** It is confirmed only when another of the person's devices reads it. |
| **Android** | The code, in Block Store, with cloud backup asked for only when `isEndToEndEncryptionAvailable()` is true. That needs Android 9 or later and a screen lock. Block Store holds up to 16 entries of 4 KB each, ample for the code. | No screen lock, or Android 8 and earlier. Block Store would then keep it for device-to-device restore only, which is no escrow against losing the phone. |

**Escrow is automatic.** The app escrows the code wherever the table above says escrow is available, with nothing for
the person to turn on (ruled by the owner, 2026-10-27).

**Showing or using the escrowed code** on a device needs biometry wherever the device has biometry the gate can use
set up, and the device passcode only on a device with none. Using it covers every act the code signs: replacing it, removing a
device, erasing, and recovering. This is the rule Stolen Device Protection applies to saved passwords on iOS, and the
reason is the same: the code is a saved secret holding the vault's whole authority.
- **On iOS,** `LAPolicy.deviceOwnerAuthenticationWithBiometrics`, which offers no passcode fallback. The gate is the
  app's, because a synchronizable keychain item cannot carry an access-control requirement.
- **On Android,** `BiometricPrompt` allowing only `BIOMETRIC_STRONG`, where a Class 3 biometric is enrolled. Otherwise
  the device credential.
- **What it protects: the platform's own protection, where and when the platform applies it** (narrowed by the
  owner, 2026-10-28).
  - **On iOS,** Stolen Device Protection applies away from familiar locations by default, and everywhere when the
    person chooses "Always". Apple: *"By default, the additional security measures of Stolen Device Protection are
    required only when your iPhone is away from familiar locations"*, and *"When your iPhone is in a familiar location,
    these additional steps are not required"* (support.apple.com/120340). Where it applies, adding Face ID or Touch ID
    and changing the Apple Account password both wait out a security delay behind biometry. So a passcode holder can
    reach the code neither through the app's gate nor through the account.
  - **On Android,** the gate holds only where a Class 3 biometric is enrolled. A Class 2 biometric, such as a common
    face unlock, *"cannot integrate with Keystore"* (Android, *Measure biometric unlock security*), so the gate falls
    back to the device credential there, and the passcode shows the code.
- **What it cannot protect.** At a familiar location under iOS's default, with the platform's theft protection off, on
  Android without a Class 3 biometric, and on a device with no biometry, a passcode holder can reach the code, through
  the app or through the account (§2.2).
- **Why it checks no change of enrolled biometrics.** An enrolment check would protect nothing, in any configuration:
  - **at home, under the default,** a passcode holder can change the Apple Account password, and recover the escrowed
    keychain with the account and the passcode (Apple, *Apple Platform Security*, "Secure iCloud Keychain recovery");
  - **away from home, or with "Always",** the platform already holds back both enrolment and the account change;
  - **with the protection off,** the account route is open.

  And it would cost the owner the code after every re-enrolment of their own.

The escrowed item holds the code in §8.1's stored form. Escrow holds the code's whole authority, and the person's
platform account security then guards it (§2.2).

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
  - `t`, the service's time in milliseconds since 1970-01-01T00:00:00Z, in the `Aeyo-Time` header (§13.2);
  - an echo of the request's nonce, in the `Aeyo-Nonce` header.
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
- **A monotonic instant from an earlier boot means nothing,** since both clocks restart at boot. So a device detects a
  restart before it uses a stored pass:
  - **On Android,** it stores `Settings.Global.BOOT_COUNT` (API level 24) with the pass, and compares it.
  - **On Apple platforms,** no boot identifier is API. `kern.bootsessionuuid` *"was never considered API"*, and iOS 18
    removed access to it (Apple Developer Forums, thread 774658). The device instead uses the method Apple's
    Developer Technical Support recommends (thread 110044): when it stores a pass, it creates a POSIX semaphore with
    `sem_open(name, O_CREAT | O_EXCL)`, named under the app's App Group and at most 31 bytes long. The system removes
    POSIX semaphores at restart. So before using a stored pass, the device repeats that call: `EEXIST` means the same
    boot, and success means a restart. Any other error counts as a restart.
  - A device that finds a restart discards the stored monotonic instant, which means nothing after a restart. It keeps
    `t` as its attested time, with elapsed time 0, as the merge layer does after a reboot, until a check passes again.
    §9.2's check then runs as it does when the last pass is more than an hour old.

### 9.2 The check against Roughtime (M10)

**A check runs:**
- at vault creation, before the genesis entry;
- at pairing and at recovery, before the first write;
- when the app becomes active, if the last attestation that passed is more than an hour old, or is from an earlier
  boot (§9.1).

**The check:**
1. Take a fresh attestation `t` from the vault service, and note the monotonic instant `a_t` at which its response
   arrived.
2. Pick at least 3 servers at random from the pinned list (§9.3), from at least 3 different operators.
3. Query them in sequence with **Roughtime version 1** (RFC 10049), each request carrying the server's `SRV` tag:
   - over UDP to port 5319, falling back to TCP as the RFC advises;
   - **twice through, in the same order,** since the RFC's §8.2 says *"it is necessary for clients to repeat the
     query sequence twice with the servers in the same order"*;
   - chaining the nonces as the RFC's §8.2 says. The first nonce is 32 random bytes. Each next one is
     `H_R(resp ‖ rand)`, where `resp` is the entire previous response, its `ROUGHTIM` header included, and `rand` is
     32 fresh random bytes. **`H_R` is the RFC's own `H`, the first 32 bytes of SHA-512** (RFC 10049 §5.3.1), not
     this spec's SHA-256.
4. Validate each response as §5.4 says. Check every pair for causal consistency as §8.2 says. Discard any response
   whose round trip exceeds 5 seconds. Note the monotonic instant `a_i` at which each response `i` arrived.
5. **The attestation passes if at least 2 valid, consistent responses, from 2 different operators, each agree with
   it.** Response `i` agrees when

   ```
   | (t + (a_i − a_t)) / 1000  −  MIDP_i |  ≤  RADI_i + S,     with slack S = 10 seconds
   ```

   Every Roughtime response arrives after the attestation, so `a_i − a_t`, in milliseconds, is never negative: it
   carries `t` forward to the moment response `i` arrived. MIDP and RADI are in seconds (RFC 10049 §4.1.4,
   §5.2.5). S covers both round trips, each at most 5 seconds.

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
- The pass rule is §9.2's step 5, with each `Date` header's seconds in place of `MIDP_i` and 1 in place of `RADI_i`,
  since `Date` has 1-second granularity: at least 2, from 2 different operators, must agree.
- It is weaker than Roughtime: there is no proof of malfeasance, and it trusts the web's certificate authorities.
- The device records which source passed each check.
- The fallback is retired once the Roughtime quorum holds.

**Both sources see the device's network address**, and that it checks the time. Neither sees a vault id.

### 9.4 When no attestation passes

| Device | What it does |
|---|---|
| **Holds one that passed before** | Keeps it, and keeps writing with elapsed time counted from it. After a restart it keeps that `t`, with elapsed time 0, as the merge layer does (§9.1). It retries the check with RFC 10049 §5's back-off. |
| **Has never held one** (vault creation, pairing, recovery) | Does not write the genesis entry, or does not finish joining. It shows that it is finishing setup by checking the time, and retries. It never writes before a pass (M3). |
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
- **A gap fetch for `(d, n)` sends the handles for every generation that batch could be under.** Those are the
  generations from the one `d`'s batch `n − 1` is under, to the current one, or to the one whose closing entry removed
  `d`. Where the device does not hold `d`'s batch `n − 1`, they start at the generation in which the log added `d`. One
  lookup request carries at most 64 handles (§13.3), and more take several requests.
- **Within one generation, both branches of a forked chain share a handle,** since the handle names only `(d, n)`. A
  lookup returns every envelope stored under a handle, so it finds both.

### 10.2 Routine sync, and filling a gap (M5)

- **Routine sync** fetches every batch after the device's cursor, in the service's arrival order (§13.3). The service
  returns its log head with each page. The device applies the log up to that head before any batch (§3.4).
- **A device sets its cursor only from what a fetch returned,** never from the arrival sequence its own upload
  returned. Otherwise its next fetch would name its own upload exactly, and tell the service which batch it wrote
  (§13.4).
- **Checks along the routine stream.** The service gives an upload its arrival sequence only under the current
  generation, in the same step as that check, and its routine pages skip nothing (§3.4, §13.3). So under an honest
  service a device's routine stream never goes back a generation, every envelope in it opens under a generation the
  log installs, it skips no batch, and every upload the device made comes back in it. A device checks each:
  - **The generation never decreases.** A device keeps the highest header generation it has seen in its routine
    stream. It refuses a batch there whose header generation is lower, and tells the person of a fork (§10.6). Gap
    lookups, below, are outside the stream: they fetch older batches by design.
  - **Every envelope opens.** A device that holds the generation an envelope in its routine stream names, and finds
    that it does not open, refuses it, and tells the person of a fork, or of a faulty device (§10.6). Two sides of a
    fork that hold two different secrets for one generation detect each other's batches this way.
  - **Every generation is installed.** A device that receives an envelope under a generation it does not yet hold
    applies the log to the page's head first, which installs that generation (§3.4). If the log up to that head does
    not install it, the service broke its guarantee on a page's head (§13.3), and the device tells the person of a
    fork.
  - **The stream is complete.** An honest service's routine pages return every stored batch in order, with no gap
    (§13.3). A device's routine stream starts at arrival sequence 0 when it joins, a device that starts from a snapshot
    included, so the stretch its stream has served runs from 0 to its cursor. Its stream **passes** a sequence when a
    page returns a batch at or above it, or returns fewer batches than its limit while the page's `highest` is at or
    above it. A batch withheld from the stream then shows in one of three ways:
    - a lookup returns an envelope of a batch the device holds no record of (§4.1), at an arrival sequence inside the
      served stretch;
    - a lookup returns one above the cursor, and the stream later passes that sequence without returning it, or a
      snapshot that covers it, which pruning may have left in its place (§10.5). The device keeps each such sequence
      until its stream passes it;
    - a lookup returns one above the `highest` of the lookup's own page.

    In each case the device applies the batch under §3.4's rules as usual, since the fault is the service's, and tells
    the person of withholding (§10.6). A rebuild's refold reads batches the device holds, and fetches nothing from the
    stream, so it is outside this check.
  - **Its own uploads come back.** A device keeps the handle of each upload the service acknowledged, until that
    envelope appears in its routine stream, or a snapshot that the stream serves covers it (§10.5). An upload that has
    done neither within 24 hours of its acknowledgement is told to the person as withholding (§10.6).

  These read only what a device already holds: a batch's header generation, its own handles, and the arrival
  sequences its pages carry. What they detect, and the window they leave, are in §10.3.
- **Filling a gap:** a device that holds `(d, n)` but not `(d, n − 1)`, or that sees `(d, n)` named in another
  batch's view or in a closing entry's final heads, or at which a walk from a final head stops (§3.4), fetches it by
  handle. It never fetches a removed device's batch that the final heads refuse (§3.4).

### 10.3 What a device can detect, and what it cannot

Every batch carries:
- its author's chain link;
- its author's **view** of every other member's chain;
- the newest log entry its author had applied.

**The view, exactly.** It lists every device that is a member at the log entry the batch names as its log head seen,
other than the batch's author. For each such device `a`, the entries come from the batches of `a` the author has
applied, where gaps and forks can mix:
- **A batch of `a` is rooted** when following `prev` links down through applied batches of `a` reaches `n = 1`, or
  reaches a head of `a` that the coverage of the snapshot the author started from names (§10.5).
- **A rooted tip** is a rooted batch of `a` that no other rooted batch of `a` names as `prev`. Each rooted tip ends one
  **branch**: the rooted batches its `prev` links reach. A batch above a gap is not rooted, so it adds no entry until
  the gap is filled.
- **The view's entries for `a`** are its rooted tips, at most 2: the two with the highest `n`, and on a tie the lower
  hash. Each gives that tip's `n` and batch hash. That `n` is the highest such that the author has applied every
  batch of that branch from 1 to `n`, including those the snapshot it started from covers.
- A device of which the author has no rooted batch has one entry, with `n = 0` and a zero hash.
- Entries are in strictly ascending order of (device id, `n`, hash).

The final heads of a removal (§6.6) count every tip, rooted or not, since pinning by hash needs no batch below it.

A vault has at most 15 members, so a view has at most 28 entries. A removed device is never listed: the closing entry
that removed it fixes its heads (§3.4).

This is a version vector carried in every batch, with signed per-author heads. For one to fifteen writers, the sources
surveyed found nothing cheaper that still detects across authors.

| What a device sees | What it means | What the device does |
|---|---|---|
| A view names `(a, n, h)`, it holds `(a, n)`, and the hash differs | A claim by the view's author, not yet evidence | It looks `(a, n)` up by handle (§10.1). **Two batches validly signed by `a` at one number are a clone** (§6.4). If no batch at `(a, n)` with hash `h` is produced within 24 hours, it tells the person the batch is withheld, or the device whose view named it is faulty (§10.6). It never names `a`. |
| A view names `(a, n)`, and the service cannot produce it for 24 hours | Withheld, or the view's author is faulty. Not when `a` is removed and its final heads refuse `(a, n)`: that batch is refused, not withheld (§3.4). | The same notice as the row above (§10.6) |
| A final head names a batch the device lacks, or a walk from one stops at a batch it lacks (§3.4), and the service cannot produce it for 24 hours | Withheld, or a device that named it is faulty | The same notice. It names no device: the head may come from a view the closer applied (§6.6). |
| A batch in its routine stream has a lower generation than one it has seen there, does not open under a generation it holds, or names a generation the log up to its page's head does not install (§10.2) | A fork, or for an envelope that does not open, a faulty device | Refuses it, and tells the person (§10.6) |
| A lookup returns a batch the routine stream should already have returned, or the stream passes a looked-up batch without returning it (§10.2) | Withheld from the stream | Applies it as usual, and tells the person (§10.6) |
| An upload it made, acknowledged, has not come back in its routine stream for 24 hours (§10.2) | Withheld | Tells the person (§10.6) |
| A view names a log entry it does not hold, or a different hash at that index | The log is forked, or behind | It fetches the log. If the entry is still missing, or differs, it tells the person (§10.6). |
| A batch's `prev` names no batch the device holds at `(a, n − 1)` | A gap, or a fork in `a`'s chain | It accepts the batch under §3.4's rules, and looks up `(a, n − 1)`. A validly signed batch there with the hash `prev` names is the other branch of a clone (§6.4). If none is produced within 24 hours, it is withheld (§10.6). |
| Nothing new from another member for a long time | **Nothing.** The member may simply be idle. | Nothing |

**A device alone cannot prove that it has seen everything.**
- A service that discards a member's batches before any other member sees them, and shows each device a consistent
  world, is undetectable until the person's devices see each other's later batches.
- SUNDR §3.2 shows this holds for any design without an online trusted party. It names the property a design can
  reach instead, fork consistency, *"the strongest notion of integrity possible without on-line trusted parties"*:
  once two users are forked, *"if A and B ever communicate or see each other's future file system operations, they
  can detect the attack"* (Li et al., OSDI 2004, §3.2).
- Comparing views outside the vault service, for example between two devices on one network, would raise this bound.
  This draft does not specify it.

**What this protocol detects of a fork, exactly.** A fork that matters splits the log: the service shows one member a
closing entry and hides it from another, or shows two members two different entries at one index. Every batch written
after the split is under a generation that the other side either holds as superseded, or holds a different secret
for. So:
- **A member that is shown another member's batch written after a fork detects the fork, once its own routine stream
  holds a batch of the newer generation.** The batch then breaks the generation check, or does not open (§10.2).
- **Until then, it can still be shown the other side's batches,** and accepts them as any member's. That is, while
  its routine stream holds no batch of the newer generation: while it writes nothing after the fork, and is shown no
  other batch of the newer generation. Once it uploads, its own-upload check bounds that to 24 hours, since the
  service must then return the upload in its stream, or be reported for withholding (§10.2). The earlier batches that
  those name, by `prev` or by view, it fetches by handle. Each is then either one its stream also shows it inside the
  window, or one the stream check reports as withheld (§10.2). So nothing reaches it unreported beyond what its
  routine stream shows it inside the window.
- **How close this comes to SUNDR's property.** A SUNDR client detects on the first of the other side's later
  operations it sees. A member here detects on the first it is shown after its own stream has moved to the newer
  generation. The difference is a member that writes nothing across the fork, and at most 24 hours for one that
  writes.
- **A side shown nothing of the other side's later batches** is detected by neither, as SUNDR says of every design
  without an online trusted party.

So a service working with a removed device cannot keep a removal from one member and pass that member's later batches
to the members that hold the removal unseen, except to a member inside the window above.

### 10.4 Rebuilding after a removal

A member can find that it applied a batch of a removed device that the closing entry's final heads refuse (§3.4).
It then rebuilds. That happens in two ways:
- **Under an honest service,** the batch landed after the closer caught up and before the closing entry landed, and
  the member applied it in that second (§3.4, cost 1).
- **Under a dishonest service,** the service also hid the closing entry from the member for longer (§3.5).

The member rebuilds its state from the vault:
1. It drops its merged state.
2. It folds again, the way a newly paired device does: from a snapshot (§10.5) whose coverage includes no excluded
   batch, then every batch after it, excluding the ones the heads refuse.
   - **A snapshot made by a member that had applied an excluded batch is tainted.** Its coverage record shows it,
     because it names that batch. The rebuild skips it and starts from another eligible snapshot (§10.5), or from
     none.
3. It keeps its own signed batches, and uploads any the service lacks.
4. **It recomputes its clock.** The merge layer keeps its clock apart from its merged state, and the clock learned
   every stamp the excluded batches carried. So the rebuild recomputes the clock's learned maximum from the batches it
   now applies, without the excluded ones, and never below the highest stamp this device has itself issued.

**A rebuild alone shows the person nothing.** It happens under an honest service, and the two cases look the same
from inside one device. A fork is told to the person only when views are compared and differ (§10.3, §10.6).

The rebuild is the fold the merge layer already performs for a new device. Step 4 is the one thing it asks of the
merge layer beyond that.

**What a rebuild cannot undo, stated as limits:**
- **Its own writes in between keep their stamps.** A write this device made after it applied an excluded batch, and
  before the rebuild, was stamped after that batch's stamps. Such a write stands, and it carries its stamp to every
  member. So an excluded batch whose stamp lies just below the horizon can still bring the vault to the horizon, by
  way of the writes it pulled forward (M13, §12). Since the window of §3.4's cost 1 is about a second, this needs the
  device to write in that second.
- **A rebuild can find no clean snapshot to start from.** Pruning keeps at least one snapshot that covers every pruned
  batch (§10.5), but all such snapshots can later become tainted. A snapshot is tainted only when its author applied a
  batch that a later closing entry's heads exclude: a batch that landed between that entry's catch-up and its
  landing, and that the author applied before it read the entry. Pruning behind it then needs every member's later
  view to cover it, which takes their routine ticks (§11.1), so the closing entry must land well after its catch-up.
  That takes a closer that keeps losing races and retrying after `409`s with its first heads. A `429` makes it catch up
  again, which starts the window over, so only a run of `409`s can stretch it (§3.4). When it happens, the member cannot rebuild from the vault. It keeps its
  state with the excluded batch applied, and differs from the other members in what that batch did. This draft
  states the limit and does not repair it.

### 10.5 Snapshots (M6, M12)

**A snapshot is a batch of inner kind 2, in its author's own sequence.** Its payload is the merge layer's snapshot
batch, which is the held ops. Beside the payload it carries:

| Field | Meaning |
|---|---|
| **Coverage** | For every author: the batch numbers the snapshot reflects, as ranges, and every head of that author's covered batches, as (`n`, batch hash). An author with no fork has one head. A forked author has one per branch (§6.4), and at most two. |
| **Unapplied** | Every batch the merge layer holds unapplied, each as its full signed inner content, so each can still be verified against its author's key. |

**Their layout,** inside the inner plaintext after the view (§5.1):

```
coverage   = u16 author count, then for each author, in strictly ascending order of device id:
               device id                  16
               u16 range count, then each range as u64 first || u64 last,
                 with first ≤ last, in ascending order, and no two ranges touching or overlapping
               u8 head count, 1 or 2, then each head as u64 n || batch hash 32,
                 in strictly ascending order of (n, hash)
unapplied  = u32 count, then each as u32 length || that many bytes:
               the batch's inner plaintext from inner version through payload, then its 64-byte signature
```

Coverage lists every author of which the snapshot reflects at least one batch, removed devices included, since a
snapshot can reflect a removed device's pinned batches. Unapplied lists batches in ascending order of (device id,
`n`, batch hash).

**Who writes one, and when:**
- Any member MAY write a snapshot once 1000 batches have arrived since the last one, or before pruning.
- **Coverage names at most two heads per author.** So a member that has applied more than two branches of one
  author's chain writes no snapshot until that author is removed, when the removal's heads leave it at most two
  (§6.6). A clone gives two branches; a third comes only from a hostile member, or from a second restore.
- **A new device, or a rebuild, MAY start from a snapshot** that is eligible, meaning it meets all three conditions:
  - its author was a member when it was written: a member at the log entry the snapshot names as its log head seen;
  - it verifies;
  - it is not tainted.
- **It starts from the eligible snapshot whose coverage is greatest, author by author:** one that covers, for every
  author, every batch that each other eligible snapshot covers. Where no single snapshot does, it takes the one that
  covers the most batches in all, and on a tie, the one with the lower arrival sequence. Arrival order alone never
  decides: a snapshot written earlier can arrive later.
- The device then fetches every batch the coverage does not include. The pruning rule below makes that set complete
  from any eligible snapshot. So the choice changes how much it fetches, never what it ends up holding, for a snapshot
  whose author is not faulty. The check before pruning, below, and its limits say what a faulty author can do.
- **A joining device whose chosen snapshot is pruned before it holds it chooses again,** among the eligible snapshots
  still stored. A batch missing inside the old choice's coverage is not reported as withheld: the old choice is
  gone, and the new one's coverage decides.

**Pruning:**
- A member MAY ask the service to delete batches an eligible snapshot covers. It may ask only once every current
  member has written a batch whose view covers that snapshot.
  - **A view covers a snapshot** when, for every author the snapshot's coverage lists that is a member at the view's
    log head seen, and every coverage head `(n, h)` of that author, some entry of the view for that author names a
    batch from which the asking member's walk down `prev` links reaches `(n, h)`. For the view's own author, the batch
    that carries the view stands in for an entry. An author the coverage lists that the view does not, a removed
    device, is covered when the view's log head seen is at or after the entry that removed it, and that entry's final
    heads pin each of its coverage heads (§3.4).
- **The check before pruning.** Before a member asks to prune behind a snapshot `S`, at the moment an error in `S` would
  become permanent, it checks `S`:
  - it folds the batches that `S`'s coverage names, into a scratch state that changes nothing it holds. It starts from
    the snapshot it itself started from, if any, where that snapshot's coverage lies within `S`'s, and adds batches.
    It fetches any it does not hold;
  - it asks the merge layer whether the result holds exactly the ops `S`'s payload holds (§1.2), and checks that what
    the fold holds unapplied is `S`'s unapplied list;
  - **on a mismatch it does not prune,** and tells the person that `S`'s author may be faulty (§10.6). Where it cannot
    make the check, because a batch it needs is gone, or the snapshot it started from is not within `S`'s coverage, it
    does not prune behind `S` either.
  - **What the check leaves, stated as limits:** before any pruning, a device that starts from a faulty member's
    snapshot holds what that snapshot says; and a faulty member can prune behind its own snapshot, since it makes the
    check itself.
  - **Not done instead: requiring a member other than the author to confirm a snapshot before it is eligible.** That
    needs a signed confirmation record, which is new state the vault would carry for every snapshot.
- **Before a batch is pruned, every snapshot that does not cover it is pruned,** in the same request. So every
  snapshot that stays covers every batch that is gone, and a device that starts from any of them can fetch the rest.
  - A snapshot is itself a batch. So a snapshot may be pruned only when the snapshot the member prunes behind covers
    it.
  - A batch that some stored snapshot neither covers nor can be pruned with stays, until a newer snapshot covers both.
- A device that started from a snapshot reads a missing batch inside the coverage as pruned, not withheld (M12).
- A missing batch outside the coverage is a gap (§10.2).
- The service learns which handles were pruned.

### 10.6 What the person sees

**A detected clone, withholding, fork, or faulty device is told to the person on the device that found it.** The
notice:
- is calm;
- names the device, where one is known;
- does not block the app.

**A batch that is named and never produced** (§10.3) is told in one notice: the service is withholding it, or the
device that named it is faulty. The notice names the device whose view named it, where one did, and never the device
the batch belongs to. It blames neither alone, since a service's withholding alone produces the same evidence, so it
offers no removal; the person can remove any device as always (§6.6). It never says a device is running twice: only
two signed batches show that (§6.4).

**A snapshot that fails the check before pruning** (§10.5) is told as its author's possible fault. The notice names
that device, and nothing is pruned behind the snapshot.

**A fork** (§10.2, §10.3) is told as one: the vault service showed this device a history that another of the
person's devices did not see. An envelope that does not open is told as a fork, or a faulty device. Its author is
sealed inside it, so the notice names no device.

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
- **Rejoining a shared cart is such an act.** Its relay half, the join, goes at the person's tap, and the vault fetch
  that the tap makes before the join is part of the same act. What follows: a vault fetch and a join from one network
  address, seconds apart, make a link that the floor does not hide, and remedy (a)'s claim makes none (§11.2). Under
  O5(b) the address is hidden, and the timing is not.

### 11.2 The remedies, and what each lets Aeyo honestly claim

| Remedy | What it changes | Cost | What Aeyo may then claim |
|---|---|---|---|
| **(a) The floor alone** (§11.1) | No vault upload lands seconds after a relay delivery, and the reverse. | Batches reach the person's other devices up to about 15 minutes later. | *"The vault service and the shared-cart relay are separate services that share no identifier, and vault traffic is never sent at the moment shared-cart traffic arrives."* **Nothing about linking.** Both services see the device's network address, so the operator could link them by address alone. Not doing so would be a policy, not a property. |
| **(b) (a), plus Oblivious HTTP** (RFC 9458, Proposed Standard) for every vault request, through a relay run by an operator other than Aeyo | RFC 9458: the gateway *"never sees the Client's IP address"*, and does not learn *"which of the requests it receives are from the same Client"*. It also removes the address as a way for the vault service to group a device's requests. It does not stop the requests' own contents from linking them, such as a device's cursors (§13.4), so it narrows §2.3's M9 side channel and does not close it. | A contract with a relay operator, and a dependency on it. At least two HTTP requests per request, more bytes, and more computation (RFC 9458 §2.1). The relay operator must not collude with Aeyo. "Check it yourself" loses direct sight of each request, so the app needs a direct mode (§14). | *"The vault service never sees your network address: an independent relay hides it. Vault traffic is not timed by shared-cart traffic. At Aeyo's current scale, timing alone could still let Aeyo link the two, and we say so."* |
| **(c) (b), plus cover traffic** | One padded exchange with the vault on every tick, real or dummy. Dummies are a sealed inner kind that members discard. | Battery, data, and the service's storage for dummies, which are prunable. App launches still show up at both services. | *"While the app is open, vault traffic runs at a steady rate, independent of shared-cart traffic."* Not unlinkability: opening the app shows at both. |

**The cheaper mitigation, and why it is not enough.** One connection per request, with no TLS session resumption:
- costs about one extra TLS 1.3 round trip, and a few kilobytes, per request;
- stops the vault service from grouping requests by TLS session;
- leaves the network address, which groups them just as well. So it buys little on its own.

**Open: the owner's call. The timing remedy, and the claim it supports (O5).**
- **Recommended: (b).** Only a remedy that hides the network address supports any claim beyond "separate services".
  (b) does, and it also narrows M9's side channel, by taking the network address out of it.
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
  Oblivious HTTP (RFC 9458) and sent through the relay. The request inside is the same in both modes.
- Every path below is under `/v1`.
- **Path parameters** are base64url without padding (RFC 4648 §5): a vault id `{v}` and a mailbox id `{m}` are 22
  characters, and the code's public key `{R}` is 43.
- **Query parameters** are decimal ASCII integers, with no sign and no leading zeros.
- **Bodies** are `application/octet-stream`: the binary structures of §5, §6 and §7, or the short lists below, with
  integers big-endian. A request with no body has an empty one.

### 13.2 Authenticating with no account

**There is no account, password or session.** Every request carries a nonce, and an authenticated one carries a
signature:

```
Aeyo-Nonce: base64url( nonce 16 )                                       on every request
Aeyo-Auth:  base64url( authoriser u8 || generation u32 || signature 64 ) on an authenticated request

signature = Ed25519( key,
    "aeyo-vault/1 request"
    || u16(len(method)) || method
    || u16(len(target)) || target
    || vault_id || u8(authoriser) || u32(generation) || nonce || H(body) )
```

- `method` is the request's method in upper-case ASCII.
- `target` is the request target exactly as sent, in origin form, `/v1/` included: the path, then `?` and the query
  string where there is one, as in `/v1/vaults/{v}/log?from=0`. Under Oblivious HTTP it is the encapsulated request's own path and query.
- `H(body)` is SHA-256 of the body's bytes, and of zero bytes when there is none.
- `key` is either:
  - a generation's credential (authoriser `1`, and that generation's number);
  - the code's key R (authoriser `2`, generation `0`).
- For `GET /recovery/…`, where the vault id is not yet known, `vault_id` is 16 zero bytes.
- The service verifies the signature by §6.2's Ed25519 rule, under the credential the log installed for the given
  generation, or under the vault's R.

**Replay** gains nothing:
- uploads are stored once per identical envelope;
- log appends must continue the head;
- reads return what the reader could already read.

So there is no server challenge. The nonce exists for the time attestation (§9.1).

**Every response carries:**
- `Aeyo-Time`: the attested time, in milliseconds since 1970-01-01T00:00:00Z, as decimal ASCII;
- `Aeyo-Nonce`: the request's nonce, echoed exactly.

**Why not HTTP Message Signatures (RFC 9421).** RFC 9421 is a framework that each application must profile: its §1.4
says an application *"MUST specify, at a minimum"* which components are covered, their Structured Field types, how
keys are found, and which algorithms are allowed. A profile for this service would fix the same fields as the string
above. It would add, in the audited crate, Structured Field serialization for the signature base, and RFC 9530's
`Content-Digest` to cover the body, which RFC 9421 does not cover on its own (§7.2.8). Its gain is signatures that
survive intermediaries that rewrite messages, and none stands between a device and the service: the request arrives
intact over TLS, or inside Oblivious HTTP's encapsulation. The signature itself is RFC 8032's Ed25519. Only its
framing is this spec's, as every other format here is.

### 13.3 Endpoints

| Method and path | Auth | Request | Response | Errors |
|---|---|---|---|---|
| `POST /vaults` | none; the genesis entry is signed by the code | a genesis entry | `201` | `409`: the vault id exists, or another vault holds this R |
| `GET /vaults/{v}/log?from={i}` | the current credential, R, or a retired credential, which reads only up to the entry that retired it | | `200`: entries from index `i` | `403` |
| `POST /vaults/{v}/log` | none beyond the entry's own authoriser signature | one entry | `201`: `u64` index | `409`, with the head: does not continue the head. `429` with `Retry-After`: T rule. `403`: bad authoriser, or a non-zero new recovery key that the code did not authorise. `400`: breaks another of §3.4's rules for appending. `410`: erased. |
| `POST /vaults/{v}/batches` | the current credential | one envelope (§5) | `201`: `u64` arrival sequence | `409`, with the head: the generation is retired. `400`: the envelope's header generation is not the one `Aeyo-Auth` names, or not one the log has installed. `413`: over the size limit. |
| `GET /vaults/{v}/batches?after={seq}&limit={k}` | the current credential, or R | | `200`: a page | `403`, `410` |
| `POST /vaults/{v}/batches/lookup` | the current credential, or R | `u8` count, 1 to 64, then that many 16-byte handles | `200`: a page | `403`, `410` |
| `POST /vaults/{v}/batches/prune` | the current credential | `u16` count, 1 to 1024, then that many 16-byte handles | `204` | `403`, `410` |
| `GET /recovery/{R}` | R | | `200`: the 16-byte vault id | `404` |
| `PUT /mailbox/{m}` | none | one pairing message, exactly 3730 bytes (§7) | `201` | `409`: the mailbox has had its one `PUT` (§7). `400`: another length. |
| `GET /mailbox/{m}` | none | | `200`: the message, which is then deleted. The request waits up to 30 seconds. | `404` |
| `GET /time` | none | | `204`, with the time headers | |

**The bodies the table names:**

```
head     = u64 index || hash 32                        the log's newest entry, and H of its bytes
entries  = u32 count, then each as u32 length || the entry's bytes, in ascending index order
page     = head || u64 highest || u16 count, then each as u64 arrival sequence || u32 length || envelope,
           in ascending arrival sequence
```

- **`highest`** is the store's highest arrival sequence at the moment of the read, `0` when the store holds none. A
  closer's catch-up takes it from its first page as its target, and fetches to it and no further (§3.4). So a member
  that uploads faster than a closer can verify cannot stall the closing.

- **A log read** returns entries from `i` onward, as many as the service chooses to put in one response, and at least
  one where any exists. A device reads on from the index after the last it received. A retired credential's read
  ends at the entry that retired it. After an erase, the log is served to its end, the erase entry included (§3.7).
- **A batch read** returns batches whose arrival sequence is greater than `seq`, at most `k`, with `k` from 1 to 256.
  **It skips none:** it returns every stored batch above `seq` in ascending order, up to `k` of them, and a page that
  holds fewer than `k` holds every one up to `highest`. `highest` never decreases. Members check this (§10.2).
- **A lookup** returns every envelope stored under each handle it names, two under one handle included (§10.1), and
  nothing for a handle the service lacks.
- **The head and `highest` in a page are read with the page,** in one consistent step: no closing entry that landed
  before a batch in the page is missing from the log up to that head. So a device that applies the log to the head before the page's
  batches (§3.4) holds every closing entry that bears on them.
- **`409` with the head** has the `head` structure as its body.
- **`Retry-After`** is in whole seconds.

**What the service guarantees, beyond the table:**
- **A log entry keeps every one of §3.4's rules for appending:** the head, the path's vault id, the current
  generation, §6.1's order of kinds, the kind's exact size and slot count, a new credential that passes §6.2's key
  checks, and the authoriser's signature by §6.2's rule. A closing entry makes the generation after its header's
  current.
- **An upload names this vault and the current generation.** Its envelope's header vault id is the path's, and its
  header generation equals the generation its `Aeyo-Auth` names, which is the current generation. Otherwise it is
  refused: `409` for a retired generation, `400` for any other mismatch.
- **An upload and a closing entry are ordered.** An upload under generation `g` is stored, and given its sequence,
  only while `g` is current, in the same step as that check. Once the closing entry that retires `g` has landed, every
  upload under `g` is refused. An upload is never both stored and refused. So every batch stored under `g` has a
  lower arrival sequence than every batch stored under a later generation, which is what members check (§10.2).
- **An identical envelope is stored once.** A retried upload of the same bytes gets the same arrival sequence back
  (§5.3).
- **R is unique.** The service refuses a vault whose R another vault holds, so a recovery lookup finds exactly one
  vault.

Rate limits against abuse, and the largest envelope accepted, are operational, and not part of this protocol. They
apply per vault and per network address.

### 13.4 Everything the service stores and can observe: the published claim

The claim comes in two tables. **What the service stores** is fixed by this protocol's formats, and the first table
is exact. **What it can observe by watching requests** depends on how devices behave over time, and the second table
gives what an operator can estimate from it. The second holds under Oblivious HTTP as well: Oblivious HTTP hides where
a request comes from, not what it asks for. RFC 9458 says so of itself: its goal is that requests are *"only linkable
by their content"* (§7), and it *"removes linkage at the transport layer, which is only useful for an application that
does not carry state between requests"* (§2.1). A device's cursors are such state.

**What it stores:**

| Item | Stored | For how long | What it tells the service |
|---|---|---|---|
| Vault id | Yes | The vault's life, and the tombstone after an erase | That a vault exists. Random, and linked to nothing else. |
| The code's public signing key | Yes | The vault's life | Nothing beyond the vault. It is used to accept the code's entries, and to find the vault at recovery. |
| Every generation's credential public key | Yes | The vault's life | How many generations there have been. |
| Log entries' clear headers, and when each landed | Yes | The vault's life | When the membership changed, whether the code acted, whether the code was replaced (a non-zero new recovery key), and when an erase happened. **Not** whether a change added or removed a device, or who acted, with one exception. **From the stored times, which closings were likely self-removals:** a self-removal is followed, at least T later, by a rotation from another device (§6.6 step 3). The T rule forces that gap, and a person rarely makes two changes about a minute apart. |
| Log entries' sealed parts and slots | Yes, as ciphertext | The vault's life | Nothing. Their sizes are fixed for each kind, and every slot looks alike (§6.3). |
| Batches' clear headers | Yes | Until pruned or erased | The generation and the handle of each batch. **Not** its author or number. Two different envelopes under one handle are either the two branches of a clone (§6.4), or one batch sealed twice under its correct handle, which any member can do: so they show that one of these happened, not which, and not whose. |
| Batches' ciphertext | Yes | Until pruned or erased | Its size class. |
| Arrival time and sequence of each batch | Yes | Until pruned or erased | How many batches, and when. |
| Pruned handles | As a deletion | | Which batches a snapshot made redundant (§10.5). |
| Pairing messages | Yes, as ciphertext | At most 10 minutes, or until collected | That a closing entry's mailbox exchange happened (§7). One fixed length, and a real seal, for adds and every other closing alike. |
| Request metadata: network address, time, endpoint, vault id | In operational logs | **Open:** set by the operator's published log policy | When each vault is used, and from where. Under O5(b), the address is the relay's, not the device's. |
| Content, device names, device keys, the device count, the author or number of any batch, any relay identifier | **Never** | | |

**What it can observe by watching requests:**

| What it watches | What it can estimate |
|---|---|
| Each device's cursors. A fetch that returned up to sequence `Y` is followed, a tick later, by one `after = Y`. The log's `from = i` works the same way. | Which fetches come from one device, and so how many devices fetch. |
| Uploads between one device's fetches | Which device uploaded each batch, and so, by counting, roughly each device's batch numbers. |
| Reads under a retired credential after each closing entry. Every member but the closer makes one. | Roughly how many devices the vault has. |
| A cursor that reads under the retired credential and never again | Which device a closing entry removed: a removed device reads the entry, verifies its removal, and deletes its copy (§6.6). |
| A new cursor reading the log from index 0, and fetching the whole vault, right after a closing entry | That the closing entry added a device, and which cursor is the new device's. |
| A new device waiting at its mailbox before a closing entry | That a pairing is under way, and so, roughly, which closing entries were adds. |
| Gap lookups | Which handles some device lacks. A lookup sends one batch's handles for every generation it could be under, in one request (§10.1), and a lookup for `n − 1` that follows the receipt of `n` chains handles into one author's. So lookups link handles across generations, and to one another. |
| A `409` for a retired generation, followed by the same batch resealed (§5.3) | Which device was offline across the rotation, and that its two uploads are one batch. |
| Recovery lookups that find no vault | That someone entered a code that matches none. |
| Without Oblivious HTTP, the network address and timing of every request | All of the above, more easily, and possibly a link to the relay (§11). |

**What this protocol does about the second table,** and no more:
- a device never sets its cursor from its own upload's sequence (§10.2), so an upload is not tied exactly to the
  fetch after it;
- every closing entry has one mailbox exchange (§7), so the exchange itself does not tell an add from a removal.

Neither removes an estimate above. No other mechanism is added against them: in particular, no random delay is added
to the rotation after a self-removal (ruled by the owner, 2026-10-28). This protocol claims what the first table says.
The second is its best account of what watching requests reveals, not a promise that nothing else does.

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
   reference implementation. It parses each request by §5, §6, §7 and §13, and checks that:
   - the clear fields are exactly those §13.4 lists;
   - every encapsulated key, in a slot or a pairing message, real or dummy, is an X25519 public key: its top bit is
     zero, and it lies on the curve, in its prime-order subgroup (§6.3, §7);
   - each ciphertext's bytes, and only the ciphertext's, are statistically indistinguishable from random;
   - each envelope's length is a size class (§5.4).

### 14.3 What it proves, and what it does not

- **It proves** that what this device sent, while you watched, was ciphertext plus §13.4's metadata.
- **It does not prove** that the app will send the same tomorrow, or nothing to another host. Repeating the check
  helps. Beyond that, the published sealing code and its independent audit cover what a traffic capture cannot.

## 15. Open decisions

**Ruled by the owner, 2026-10-26:**
- **O1, re-ruled 2026-10-27:** (a), final at once. (c) is withdrawn (§3.7). Where biometry is set up, the escrowed
  code needs it, which gives the platform's own theft protection where and when the platform applies it, and no more
  (§8.4; the claim narrowed by the owner, 2026-10-28).
- **O2:** (a).
- **O3:** (a).
- **O4:** (b).

**Ruled by the owner, 2026-10-28:**
- **The escrowed code's biometry gate** is claimed as the platform's own protection, where and when the platform
  applies it, and no enrolment check is added (§8.4).
- **What the service learns** from stored times, lookups, retries and cursors is listed in §13.4's tables, and no
  random delay is added to the rotation.

**How the drafts bear on the rulings.**
- **O1:** every erase, the code's included, keeps the log as the tombstone, so every device can verify it (§3.7). The
  escrowed code's gate is narrowed as ruled above (§8.4).
- **O2:** the service and every member refuse a member's entry that replaces either of the code's keys (§6.7). A
  member cannot keep the code's entry from landing by removing the device that writes it (§3.4).
- **O3:** a device another member removes can verify the removal before it deletes its copy, and never deletes on an
  entry it cannot verify (§6.6). A valid removal by a thief who knows a passcode still deletes, as O3(a) accepts. A
  forking service can show a device a removal that lost its race, and the device deletes; the person pairs it again
  (§6.6).

**O5 is open.** Until it is ruled, only remedy (a)'s claim may be made (§11.2). Under every option, request patterns
still let the service estimate what §13.4's second table lists.

| | Decision | Options | Recommended | Why, in one line |
|---|---|---|---|---|
| **O1** | How final a member's erase is (§3.7) | (a) final at once; (b) the service keeps the ciphertext N days and the code can restore it; (c) the service drops it at once, and the other devices wipe after N days or on their owner's confirmation | **(a)** | A wait guards one route to a loss a passcode holder can reach by others, ordinary deletion first. |
| **O2** | Replacing a lost recovery code (§3.6) | (a) only the code; (b) a member, delayed and cancellable; (c) a member, at once | **(a)** | Only (a) keeps the code the root against every device. A person without a code can start a new vault. |
| **O3** | Who may remove whom (§3.6) | (a) any member, and the code; (b) only the code | **(a)** | The code already bounds (a), and (b)'s protection disappears wherever a thief can reach the escrow. |
| **O4** | What happens where escrow is unavailable (§8.4) | (a) a gate until the code is confirmed; (b) no gate, and a calm ask until it is confirmed or a second device pairs; (c) no gate, and no ask | **(b)** | "On by default" rules out a gate, and the one exposed person should be told. |
| **O5** | The timing remedy, and the public claim it supports (§11) | (a) the floor; (b) the floor plus Oblivious HTTP through an independent relay; (c) (b) plus cover traffic | **(b)** | Only hiding the network address supports a claim beyond "separate services", and it also narrows M9's side channel. |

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
- Apple Developer Forums. Thread 774658, *Time verification in iOS 18+*, and thread 110044, Developer Technical
  Support on detecting a restart with a POSIX semaphore. developer.apple.com/forums.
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
- RFC 4648. Base-N encodings, §5 (base64url).
- RFC 5869. HKDF.
- RFC 7748. Elliptic curves for security (X25519), §5.
- RFC 8032. EdDSA, §5.1.5, §5.1.7.
- RFC 8439. ChaCha20 and Poly1305.
- RFC 8452. AES-GCM-SIV.
- RFC 9110. HTTP Semantics, §6.6.1.
- RFC 9180. Hybrid Public Key Encryption, §5.1, §5.1.2, §7, §7.1.3, §9.2.3, §9.7.5, Appendix A.
- RFC 9420. The Messaging Layer Security (MLS) Protocol, §7.6, §12.4.1, §12.4.2, §12.4.3.1, §16.4, §16.6, §16.9,
  §16.11, §16.12.
- RFC 9421. HTTP Message Signatures, §1.4, §7.2.8.
- RFC 9458. Oblivious HTTP, §1, §2.1, §7.
- RFC 9530. Digest Fields.
- RFC 9578. Privacy Pass Issuance Protocols.
- RFC 10049. Roughtime, §3, §4.1.4, §5, §5.2.5, §5.3.1, §5.4, §8.1 to §8.4, §9.6, §12.1.
- `ring` 0.17 documentation (docs.rs); `rust-hpke` (`hpke` 0.15.1) and `hpke-rs` (0.8.0) documentation and READMEs;
  `rust-hpke` source, `src/kem.rs` and `src/kem/dhkem.rs`.
