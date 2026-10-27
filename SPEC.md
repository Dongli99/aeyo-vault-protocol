# Aeyo vault protocol

**Draft 0.1, part 1: the threat model, and what the vault service may know.**

This draft is in two parts:
- **Part 1, this text,** settles the two questions every other part depends on: who is trusted for what, and what
  the vault service is allowed to know.
- **Part 2** adds the keys, the sealed batch envelope, the membership log, pairing, recovery, time, gaps and
  snapshots, timing, the vault service's API, and how a person can check the protocol without its source code. It is
  written on the design part 1 settles.

Sections 4 to 14 are listed at the end with what each will hold, so the whole outline is visible now.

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
| **generation** | A numbered period of the vault's keys. A new generation begins at every membership change (§3.4). |
| **the recovery code** | A code the person keeps, which can act for the vault when no device can (§3.6). |

**A decision marked "Open: the owner's call"** belongs to the project's owner, not to this spec's author. Each one
carries its options and a recommendation, and §15 collects them.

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
  - The merge layer reports a batch under a `(d, n)` it has already seen that holds other bytes. This layer says
    what a device does with that report.
- **M3. Attested time.**
  - A time in milliseconds that the vault service attests.
  - How a device verifies that the service stated it and that it is fresh.
  - A guarantee that a device holds an attestation which passed M10's check before its first write, through
    pairing or recovery.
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
  exist in a Rust library that is fit for that crate, or the spec says what follows when it does not.
- **An independent audit** of this spec and the sealing crate comes before launch.
- **Settled premises, which this spec does not reopen:**
  - one vault per person, whose members are that person's own devices;
  - pairing by QR code, with no help from Apple or Google;
  - a recovery code, plus optional escrow in iCloud Keychain or Android's Block Store.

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
| **The person's own devices** (members) | Everything. They hold the keys and the plaintext. | Everything in the vault. | A member cannot write as another member, and cannot remove the recovery code's authority (§3.6). | Protection from a member's own writes. A faulty or hostile member writes like any other, and what it writes stands (M13 is how the person hears that the vault stopped taking writes). |
| **The vault service operator** (Aeyo, anyone who breaches the service, anyone who compels its operator) | Storing and serving ciphertext. Ordering the membership log against batch arrivals (§3.4). Attesting a time, which is checked independently (M10). | §3.8's table and nothing more: no content, no author, no number, no device count. | 2.3's list. In short: it cannot read, forge, alter, misattribute, or let a removed device back in for a member that holds the removal. It cannot set a device's time alone. A withheld, rolled-back or forked view is detected when devices' views meet. | Availability. Deletion: an erase removes ciphertext only as far as the operator honours it (§3.7). Hiding a request's network address and timing. A lone device cannot prove it saw everything (SUNDR §3.2). |
| **The network** (anyone on the path) | Nothing. | That a device talks to the vault service, and when, and how much. Nothing more while TLS holds, and only §3.8's table if TLS fails. | The same as against the vault service. No guarantee of content or authorship rests on TLS. | Hiding the person's network address. |
| **The relay operator** (the same company) | Nothing, as far as this protocol is concerned. | Nothing from this protocol. No vault id, key, credential or handle ever reaches the relay, and no relay identifier reaches the vault service. | That the two services share no identifier. | Unlinkability by timing. One operator can hold both logs. M11's remedy, and what it allows Aeyo to claim, is open (§11, §15). |
| **A removed device** | Nothing, from its removal on. | What it held before its removal. Nothing written after. | Every member that holds its removal refuses its later batches. It cannot rewrite its own earlier batches, read anything sealed after its removal, or change the membership (§3.4, §3.5). | Taking back what it already held: no protocol can make a device forget. Undoing what it wrote while a member: those writes stand. |
| **A stolen device, unlocked, before its removal** | Whatever its thief can reach through it. | Everything in the vault, as any member does. | Without the device owner's authentication (biometry or passcode), it can change neither the membership nor the recovery code, and cannot erase. With that authentication, it can remove the person's other devices, but not for good: the recovery code outranks every device (§3.6). | Its ordinary writes until it is removed: they stand. Whether a thief who knows the passcode can erase the vault for good is open (§3.7). A thief who can also open the person's platform account holds whatever the escrow holds (next row). |
| **Apple or Google as escrow hosts** | Holding the escrowed recovery code end to end encrypted, where the platform states that it does. | Nothing, while their end-to-end encryption holds. That an item exists. | This layer escrows only where the platform states end-to-end encryption: iCloud Keychain, which Apple lists as end to end encrypted under standard data protection, and Block Store only when it reports end-to-end encryption as available (§8). | Protection from anyone who controls the person's platform account and a device passcode. Escrow puts the code's authority inside the platform's own account security. |
| **The independent time sources** (Roughtime servers, §9) | Checking the attested time, together with the vault service. | That a device asked for the time, and when. | A wrong source alone makes the check fail, so the device keeps its last good time. It never makes the device use a wrong one. | Protection when the vault service and the sources are wrong together. |

**What the person trusts beyond this table.** Two things sit outside any protocol:
- **The app on their device**, which is closed source. It sees the plaintext. A protocol cannot stop the app from
  sending plaintext elsewhere. What this spec makes checkable is narrower: the sealing code is published, it is
  audited, and anyone can check that what their device sends is ciphertext (§14).
- **The device's operating system and hardware**, including the Secure Enclave or Android Keystore that holds the
  device's keys.

### 2.3 The requirements, and the threat behind each

| Requirement | The threat it answers | What this protocol promises |
|---|---|---|
| **M1:** refuse a removed device's later batches | **A removed device.** It keeps every key it ever held, and keeps writing. The person removed it because it was lost, sold or stolen, so its later writes are not the person's. | Every member that holds the removal refuses them. An honest service stores none of them, because it refuses the retired credential. A dishonest service can show one to a member only by also hiding the removal from that member, which is a fork: detected, not prevented (§3.4, §3.5). |
| **M5:** fill a gap; see withholding | **The vault service withholding, rolling back, or forking.** It decides what each device is shown. | A device detects a gap in an author's batches, a batch replaced, and a fork, as soon as its view meets another device's. **It cannot prove that it saw everything while it is alone.** No construction can: SUNDR shows that a server can discard a client's changes undetectably whenever the other clients have no other evidence of its activity, and calls fork consistency *"the strongest notion of integrity possible without on-line trusted parties"* (Li et al., OSDI 2004, §3.2). MLS states the same of its delivery service (RFC 9420 §16.9). |
| **M9:** the fetch names no author or number | **The vault service profiling the person's devices:** which device wrote each batch, how often each is used, and when each is active. | Nothing this protocol sends names a batch's author or number to the service (§3.4). **The network address is a side channel this protocol does not close.** Requests from one phone on one network share an address, so the service can group them. |
| **M10:** check the attested time independently | **The vault service lying about the time.** A time in the past held to one device makes that device's writes lose. A time in the future makes them win, and drags every device that learns them forward. | No device uses an attestation that an independent source contradicts by more than the slack. The service and the independent sources have to be wrong together (§9). |
| **M11:** no transport timed by the other | **One operator joining two logs.** The relay knows which relay account a message went to. The vault service sees a batch arrive seconds later. Joined, they link a vault to a relay account, which is a platform user identifier. | Open (§11, §15). A randomized delay, or riding with the device's next routine upload, makes the link harder to draw but does not prevent it, at the volumes one person produces. Loopix gets its anonymity from cover traffic and brief delays, and defines it against other senders who are online at the same time (Piotrowska et al., USENIX Security 2017, Abstract and §2). Delay alone, and one person's traffic alone, give neither. The spec will promise only what the chosen remedy delivers. |

### 2.4 Outside this threat model

- **Denial of service.** The vault service can delete, withhold or refuse anything. Devices keep working offline, and
  never wipe because the vault is missing (M7).
- **Metadata below §3.8's table:** the network address and timing of each request, and the size class of each batch
  (§5).
- **Side channels on the device**, and a compromised operating system.
- **Content read after a member is compromised.** Members keep every generation's key so that a device can read the
  vault's history, so a member compromised later reveals everything written before. Removal and rotation protect what
  is written after a removal. Nothing protects what came before.
- **Quantum adversaries.** The primitives in part 2 are classical. A recorded vault's confidentiality against a future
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

1. **Until a removal is ordered, the device being removed is a member.** Whatever the service knows, that device's
   uploads before the removal are a member's uploads. In a design where a member may remove a member, it can also race
   the removal with a membership change of its own. That race is a property of the authority rules (§3.6), not of what
   the service knows. No option below removes it, and §3.5 bounds it.
2. **Members cannot tell when a batch was written.** A removed device writes whatever it likes inside its own batches,
   including any time, and seals under keys members still need for older batches. So any design in which members simply trust the service's order lets a
   dishonest service accept a removed device's batches indefinitely. **Members need an order of their own, which the
   service cannot extend.**
3. **No candidate AEAD commits to its key** (Albertini et al., USENIX Security 2022, §3.4). A batch's generation MUST
   be named in its header and bound as associated data, never inferred from which key opens it (§4).
4. **A dishonest service can always fork.** Whatever it is told, it can show two devices two different histories.
   The design can make a fork the only way to cheat, and make it visible when views meet (§10). It cannot prevent one.

### 3.3 The options

| | What the service learns | What it can refuse | What it cannot refuse | Standard primitives? | Verdict |
|---|---|---|---|---|---|
| **A. Per-device keys the service knows** | Which device made every upload and fetch. By counting, each batch's number. | Every request from a removed device, the moment its removal lands. | Nothing a member does. | Yes: signatures. | **Fails M9.** |
| **B. A credential per generation; the service checks each rotation against members' keys** | Every member's public key, so the device count, and which member changed the membership and when. Not who uploaded. | Uploads under a retired generation. A rotation not signed by a member's key. | A dishonest service's own acceptance of old-generation batches, unless members hold a cutoff (fact 2). | Yes. | Works, and learns more than E for nothing E lacks (below). |
| **C. A signature that proves "some current member signed" and hides which** (ring or group signature) | The member set's public keys, so the device count. Not who signed. | Any request not signed by a current member, with no shared secret. | The same as B without a cutoff. | **No.** No RFC or NIST ring or group signature exists. BBS, the nearest, is an IRTF Internet-Draft (draft-irtf-cfrg-bbs-signatures-13, October 2026) on BLS12-381, a curve neither phone platform keeps keys for in hardware. | **Excluded** by §1.4. Worth revisiting if one is standardised. |
| **D. One-use anonymous tokens** (Privacy Pass issuance, RFC 9578), issued to each device and spent once per upload | Each device's issuance count, which is close to its batch count unless issuance is padded. | Issuing to a removed device. | Tokens already issued, until they expire. Bounding that ties expiry to a generation, which is E with an issuance protocol added. | Yes, but it adds blind RSA or a VOPRF. | Two more primitives buy nothing E lacks. |
| **E. A credential per generation, checked by the service alone; authority and a removal cutoff, checked by members** | The vault's id, its current generation and that generation's public credential, the recovery code's public key, when the membership changes, and §3.8's batch metadata. **Not the device count, which member did anything, or any batch's author or number.** | Uploads, fetches and log appends under a retired generation. Anything from a party holding neither the current credential nor the recovery code. | The same as B, but here members hold a cutoff: what a dishonest service accepts anyway is refused by every member that holds the removal. | Yes: signatures, a hash, HPKE (RFC 9180), and an AEAD. | **Recommended.** |
| **F. The service knows only handles**, the sealed-sender shape | Nearly nothing. | Nothing. Any client can write anywhere. | Everything, including an erase it cannot authenticate. | Yes. | **Excluded.** It fails M1 and M7 at the service. |

**Why B buys nothing over E.** B's service can tell a member's rotation from one signed only with the shared
generation credential. Only members hold that credential, so the difference matters in one case: an attacker who has
a member's credential but not that member's own key, meaning code running inside a member. That attacker can already
write anything as the member, which is worse than anything a rotation can do. Meanwhile B tells the service the
device count, and which device acted, on every membership change.

**The shared credential, examined.** A shared per-generation credential looks weak because the removed device holds
it too. That is not where it fails:
- Before the rotation, the device is a member under every option (fact 1).
- After it, the old credential is retired, so the device can no longer use it.

What a credential alone cannot do is stop a dishonest service from accepting old-generation batches after the
removal (fact 2). The member-held cutoff in §3.4 closes that, and it would be needed under A, B and C as well.

### 3.4 The recommendation: E, in full

**What the service holds for each vault:**

| Held | In the clear | Why |
|---|---|---|
| The vault id | Yes: 16 random bytes, chosen by the device that creates the vault | Naming the vault. |
| The recovery code's public signing key | Yes | Accepting the code's acts when no device can act (§3.6). |
| The current generation number, and its credential's public key | Yes | Refusing every other generation. |
| The membership log | Each entry's public header in the clear, and its body sealed | Ordering membership changes, and verifying who authorised each one. |
| The batches | Each one's generation, handle, padded ciphertext, arrival time and arrival sequence | Storing, serving, and the cutoff's order. |

**The generation credential.** Each generation has a secret, which every member holds and no one else does. A signing
key pair is derived from it (§4). Its public half is in the log, and the service holds it. Every upload, fetch and log
append carries a signature under the current generation's credential, or under the recovery code's key. So the
service knows that a member made a request, and never which member.

**A membership change is one log entry, and every one rotates the generation.** An add, a removal, a recovery and an
erase all start a new generation:
- So the service cannot tell an add from a removal.
- Pairing never has to carry a key, because the new device finds its own key in the entry that adds it (§6, §7).

**An entry's public header** holds:
- the vault id;
- the entry's index;
- the hash of the previous entry;
- the authoriser: the current generation's credential, or the recovery code's key;
- the new generation's public credential;
- the recovery code's new public key, if the entry replaces it;
- whether the entry is an erase;
- the batch arrival sequence its author had read up to, `P`;
- the authoriser's signature.

**Its sealed body** holds everything else, which only members read:
- the new generation's secret, wrapped by HPKE to each remaining member and to the recovery code. The slots are
  padded to a fixed count, so the slot count gives the device count away to no one;
- the entry's real content: who is added or removed, and each removed device's final heads (below);
- the signature of the member who acted, made with that device owner's authentication (§3.6).

**At the service, an append is one atomic compare-and-swap.** The service accepts the entry only if all of these
hold:
- it is signed by the current generation's credential or by the recovery code's key;
- its index and previous hash continue the log's head;
- its `P` equals the service's current batch arrival sequence.

Then, in one step, the service:
- appends the entry;
- installs the new generation;
- retires the old one.

From then on, a retired generation's credential can read the log up to and including the entry that retired it, and
nothing else. That entry is how a member that was offline finds its new key, or learns it was removed.

**At members, each author's batches form a chain, and a removal carries the removed device's final heads.**
- Inside the sealed envelope, every batch names the hash of its author's previous batch. The hash is taken over the
  author-signed content, which does not depend on the generation, so a batch resealed under a new generation stays on
  its chain. An author's newest batch is therefore a signed head, which pins everything before it (§5, §10).
- A removal entry names, for each removed device, its **final heads**: its newest batch number and hash. Normally
  there is one head. A cloned device leaves more than one (§6).
- **A member accepts a batch from `d` only if its author signature verifies under the key the log lists for `d`, and
  one of these holds:**
  - `d` is a current member;
  - the batch is one of `d`'s final heads, or a batch that one of those heads pins.
- **A member applies a fetched batch only after it has applied every log entry up to the log head the service served
  with that fetch.** A member needs the current generation's key to open new batches anyway.

**How the cutoff becomes exact.** The removing member:
1. fetches every batch up to the service's current arrival sequence `P`;
2. opens them, and reads each removed device's heads;
3. writes the removal entry with that `P`, and appends it.

If any batch arrived after `P`, the append fails. The member fetches again, rewrites the entry, and retries. The
compare-and-swap covers every batch, not only the removed device's, because the service cannot tell whose a batch is
(M9).

So with an honest service:
- the final heads cover exactly the batches the service accepted before the removal;
- after the removal, the service accepts nothing under the old credential;
- every batch a member can be served lies within the final heads. **Every member makes the same call on every
  batch.** The merge layer needs exactly that, since it converges only on equal inputs.

**So, for M1: members refuse, by the membership log's order. The service fixes that order against batch arrivals
with one compare-and-swap. The service's own refusal of the retired credential is what keeps an honest service from
storing anything members would refuse.**

**Every request a retired generation makes is refused,** including a member's own upload that was in flight across
the rotation. That member reads the log, takes the new generation's key from its slot, reseals the same batch bytes
under the new generation, and uploads it again. The `(d, n)` and the bytes are unchanged, so nothing reads as a
clone.

### 3.5 The race, worked through

| Moment | What the removed device can do | Why |
|---|---|---|
| Before the removal is appended | Upload batches, which the final heads then cover, and every member accepts. It can also try a membership change of its own (next row). | It is a member (§3.2, fact 1). |
| The same moment, racing | Append its own entry first, such as removing the device that is removing it. One entry wins the compare-and-swap. If the removed device wins, the person's other devices may now be the removed ones. | The authority rules allow any member to remove any member (§3.6). |
| If it won that race | Hold the vault until the recovery code acts. The code's entry removes it, and re-admits the person's devices, which pair as new devices. A person who holds neither the code nor its escrow has no way back (O2). | No device can replace or remove the code's key, and the service accepts the code's signature at any generation (§3.6). |
| After the removal is appended | Nothing: the service refuses its credential. If a dishonest service accepts its batches anyway, every member that holds the removal refuses them, because they lie beyond the final heads. | The cutoff is signed by a member, inside the log. |
| Rewriting its own past | Nothing. A different batch at an old number does not hash to what its successor names. | The per-author chain, pinned by the final heads. |
| Reading what follows | Nothing sealed after the removal. | The generation rotated, and the removed device has no slot in the entry. |
| With a dishonest service's help | Have one member apply a batch beyond the final heads. That needs the service to also hide the removal from that member, by serving it an older log head: a fork. When the fork comes to light, the member finds it applied a batch that every other member refuses, and reports it (§10). | A dishonest service can always fork (§3.2, fact 4). MLS states the same of its delivery service, including suppressing the commit that would lock an attacker out (RFC 9420 §16.9). |

**What E leaves open, stated as limits:**
- **A hostile or faulty member can brick the vault.** It can rotate to a credential whose secret it wraps to no one
  else. The service cannot check the sealed slots, and nor could it under B. Members detect it, because they find no
  usable slot, and the recovery code repairs it (§6, §8). MLS has the same property: a malformed commit can lock
  members out (RFC 9420 §16.12).
- **A member can omit the recovery code's slot.** Members can check that the slot is present and well formed, but not
  that it opens. Then the code keeps its authority but cannot read that generation. What was written in a generation
  that no remaining member and not the code can open is lost with it.

### 3.6 Who may change the membership, and the recovery code's authority

**The recovery code is the vault's root.**
- Two keys are derived from the code (§8):
  - a signing key, whose public half is in the vault's first log entry, and which the service holds;
  - an HPKE key pair, to which every generation's secret is wrapped.
- **The code may:**
  - add a device;
  - remove any device;
  - start a new generation;
  - erase the vault;
  - replace itself.
- **No device may replace the code's key or remove it, whatever authentication the device presents.** That is what
  makes a device's eviction of the others temporary: the code can always undo it.
- **Devices do not keep the code.** It is shown once when the vault is created, and is otherwise held by the person
  on paper, or in escrow where they turn it on (§8).

**Members, with the device owner's authentication.**
- A member may add a device, remove any member including itself, and erase.
- Each of these acts MUST be confirmed by the device owner's authentication at the moment of the act: biometry or
  the device passcode.
- Both platforms can enforce this on a key:
  - On iOS, a Secure Enclave key can be created so that it is usable only when the system can authenticate the user
    with Touch ID or Face ID, or the fallback passcode (Apple, *Protecting keys with the Secure Enclave*;
    `SecAccessControlCreateFlags.userPresence`).
  - On Android, `KeyGenParameterSpec.Builder.setUserAuthenticationRequired` makes a key usable only after the user
    has authenticated.
- Whether the member signature uses its own presence-bound key, or a UI check before the device's ordinary key signs,
  is settled with the keys (§4).
- **What this means for a stolen phone:**
  - A phone snatched while unlocked cannot change the membership or erase without its owner's authentication.
  - A thief who knows the passcode can remove the person's other devices, but only until the code removes the thief.

**Open: the owner's call. Who may remove whom (§15, O3).**
- **(a) Any member may remove any member, and so may the code.** A lost phone is removed from any remaining device,
  at once.
- **(b) Only the code removes a device. A member may remove only itself.** A thief can then evict no one. But
  removing a lost phone needs the code at the moment it matters most, and with escrow on, a thief who knows the
  passcode can read the code anyway.
- **Recommended: (a).** The code already bounds what (a) allows. (b)'s protection disappears wherever escrow is on,
  and it costs every person who lost a phone.

**Open: the owner's call. Replacing a lost code (§15, O2).**
- **(a) Only the code replaces the code.**
  - A person who lost the code, and has no escrow, keeps using the vault, but has no recovery.
  - Their way back to a recovery code is to start a new vault from one of their devices: the device creates it, and
    the other devices pair to it again. That needs nothing new in the protocol.
- **(b) A member may replace the code with the owner's authentication, taking effect after a delay that the old code
  can cancel.**
- **(c) A member may replace the code with the owner's authentication, at once.**
- **Recommended: (a).** It is the only rule under which the code stays the root against every device:
  - (c) lets a thief who knows the passcode take the vault for good.
  - (b) brings back the race the root exists to end, and adds a pending state.
  - With escrow on, a device can read the code and replace it under (a) anyway. So (a) costs only the person who lost
    both the paper and the escrow.

### 3.7 Erase

**An erase is a membership-log entry**, so it is ordered, cannot be replayed, and is authenticated twice:
- **At the service**, by the current generation's credential or the code's key, so a removed device cannot erase.
- **At members**, by a member's signature made with the owner's authentication, or by the code.

**After an erase:**
- The service keeps the log, ending in the erase entry, as the vault's tombstone, and drops the batches.
- A device that later reaches the vault reads the erase entry, verifies it against the log it holds, and wipes.
- **A device that finds the vault missing, with no verifiable erase entry, does not wipe** (M7). It reports a missing
  vault. The service cannot forge an erase, since it holds neither the credential's secret nor the code.
- **Deleting ciphertext is a promise the operator keeps, not a cryptographic property.** A dishonest operator can keep
  ciphertext after an erase. It still cannot read it.

**Open: the owner's call. How final a member's erase is (§15, O1).**
- **(a) Final at once.** A thief who knows the passcode can erase the vault for good. That is the one act in which
  §3.6's "not for good" does not hold.
- **(b) Devices wipe at once, but the service keeps the ciphertext for N days, during which the code alone can restore
  the vault.**
  - The person's devices then rejoin by pairing or recovery.
  - The code's own erase is final at once.
  - The cost is a disclosure: "erased from your devices now, and Aeyo's servers delete the unreadable copy within N
    days."
- **Recommended: (b), with N = 7.** It is the only way a stolen device's worst act stays undoable. It adds no state to
  any device, only a retention rule at the service.

### 3.8 What the vault service learns under E

This is a preview of the table §13 publishes as the claim. Under E, the service learns this and nothing else.

| The service learns | From |
|---|---|
| That a vault exists, and its id | The vault id |
| When the membership changes, and how often; not whether a change is an add or a removal | Log entries, since every change rotates the generation |
| When the recovery code acts, and when it is replaced | Entries authorised by the code's key |
| That a vault was erased, and when | The erase entry |
| How many batches there are, each one's size class, and when each arrives | Uploads (M8, M9) |
| Which generation each batch was sealed under | The envelope's header |
| When devices fetch, and what they ask for, by handle | Fetches (M9) |
| The network address and timing of every request | The transport, which this protocol does not hide |
| The milliseconds it attests, and to which requests | Time attestation (§9) |

**It does not learn:** any content; a batch's author or number; how many devices the vault has; which device made
any request; device names; device public keys; or anything that links the vault to the relay or to another Aeyo
service. The one exception is timing, which is open (§11).

## 4 to 14. Part 2 (not yet written)

Each of these is designed on §3's recommendation.

- **§4 Keys and their schedule.**
  - Device keys: P-256, which can be hardware-bound on both platforms, or Ed25519 in software.
  - The generation secret, and what is derived from it: the credential, the AEAD key and the handle key.
  - How a new generation's secret unlocks the ones before it, so members, and devices added later, read the vault's
    whole history.
  - The AEAD, given random nonces across devices.
  - The presence-bound authority key, if §3.6 needs one.
- **§5 The sealed batch envelope, byte by byte:** the clear header, the associated data, the ciphertext, the
  author's signature and chain hash, and padding to a size class, with its leak and its cost.
- **§6 The membership log:**
  - its entries, signatures and order;
  - device ids, and what a device does on a clone report (M2);
  - adding a device;
  - removal, and repairing a bricked vault.
- **§7 Pairing by QR code:** what the code carries, and why a service that relays provisioning cannot sit in the
  middle.
- **§8 Recovery:**
  - the code's alphabet, length and entropy, and what it unlocks;
  - escrow on each platform, and when escrow is unavailable;
  - what follows when it is unavailable (open).
- **§9 Time:**
  - the service's attestation in milliseconds;
  - the check against Roughtime version 1 (RFC 10049): the slack, the pinned server list and how it is maintained;
  - what a device does when no attestation passes.
- **§10 Gaps, withholding and snapshots:**
  - the handle, and what happens to it at a rotation;
  - signed per-author heads, and a version vector compared when views meet;
  - what a snapshot carries (M12).
- **§11 Timing across the two transports:** the remedies, and what each lets Aeyo honestly claim (open).
- **§12 The horizon report:** what the person sees (M13).
- **§13 The vault service's API:**
  - every endpoint;
  - authentication with no account;
  - the full table of what the service stores and learns.
- **§14 Check it yourself:** how a person can verify, without source code, that everything their device sends is
  ciphertext.

## 15. Open decisions

Part 1 opens three. Part 2 adds the rest.

| | Decision | Options | Recommended | Why, in one line |
|---|---|---|---|---|
| **O1** | How final a member's erase is (§3.7) | (a) final at once; (b) devices wipe at once, the service keeps the ciphertext N days, and the code can restore it | **(b), N = 7** | It is the only way a stolen device's worst act stays undoable, at the cost of one retention rule. |
| **O2** | Replacing a lost recovery code (§3.6) | (a) only the code; (b) a member, delayed and cancellable; (c) a member, at once | **(a)** | Only (a) keeps the code the root against every device. A person without a code can start a new vault. |
| **O3** | Who may remove whom (§3.6) | (a) any member and the code; (b) only the code | **(a)** | The code already bounds (a), and (b)'s protection disappears wherever escrow is on. |

## References

- Albertini, Duong, Gueron, Kölbl, Luykx, Schmieg. *How to Abuse and Fix Authenticated Encryption Without Key
  Commitment.* USENIX Security 2022, §3.4.
- Apple. *Protecting keys with the Secure Enclave*, and `SecAccessControlCreateFlags.userPresence`. Apple Developer
  Documentation.
- Apple. *iCloud data security overview* (support.apple.com/102651): Passwords and Keychain is end to end encrypted
  under standard data protection.
- Android. `KeyGenParameterSpec.Builder.setUserAuthenticationRequired`. Android Developers reference.
- Keybase. *Per-user keys.* The Keybase Book: a device revoke rolls the per-user key, encrypts it for the remaining
  devices, and encrypts the previous seed under the next generation's key.
- Li, Krohn, Mazières, Shasha. *Secure Untrusted Data Repository (SUNDR).* OSDI 2004, §3.2.
- Piotrowska, Hayes, Elahi, Meiser, Danezis. *The Loopix Anonymity System.* USENIX Security 2017, Abstract and §2.
- RFC 2119, RFC 8174. Key words for requirement levels.
- RFC 9180. Hybrid Public Key Encryption.
- RFC 9420. The Messaging Layer Security (MLS) Protocol: §16.3 (the sender's identity is encrypted from the delivery
  service), §16.4.1 (the group id and epoch are not), §16.9 (delivery service compromise), §16.11 (additional policy
  enforcement), and §16.12 (fragmentation by malicious insiders).
- RFC 9578. Privacy Pass Issuance Protocols.
- RFC 10049. Roughtime.
- draft-irtf-cfrg-bbs-signatures-13. The BBS Signature Scheme. IRTF CFRG Internet-Draft, October 2026.
