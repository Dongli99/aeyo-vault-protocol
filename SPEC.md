# Aeyo vault protocol

**Version 1, accepted 2026-10-29.** A design, implemented in part by the crate `aeyo-vault` beside it, whose test
vectors pin its bytes; the README says which sections. Decisions that belong to the project's owner are in §15.

- **What version 1 trusts:** the vault service, for availability, for the order of what it stores, and for the time.
- **What it promises:** confidentiality against that service, breached or compelled. The service never reads a batch,
  and cannot add a device or a key, unless a removed device lends it its key while it hides that removal, nor take
  over a pairing, unless someone who saw its QR code works with it (§2.3).
- **What it leaves out:** integrity against a dishonest service, an independent time check, and hiding the device
  count from the service. Draft 0.3, tagged `draft-0.3` in this repo, designs those, and a later version starts there.

**Version 3 of a log entry** (§6.2) **and of a batch's envelope** (§5.1) is a draft, and no released build writes one. A
vault starts it only to let an **assistant** in (§6.9). Everything a vault without one sends or stores is version 1, as
this spec has it.

## 0. Reading this spec

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are used as described in BCP 14 (RFC 2119, RFC 8174), and only
when they appear in capitals.

| Term | Meaning |
|---|---|
| **the person** | The one person a vault belongs to. |
| **vault** | One person's private data, held by the vault service as ciphertext. One vault per person. |
| **device** | One install of the app on one phone, tablet or computer, with its own keys. A **member** is a device in the vault's current membership; a **removed device** is one the membership log has removed. |
| **assistant** | A device of the second kind: an AI agent the person lets into the vault, which reads and writes batches and changes nothing about the vault itself (§6.9). Every other device is a **full device**. "Device" and "member" mean both. |
| **the vault service** | The server that stores a vault's ciphertext, orders its membership log and keeps its device list. Aeyo runs it. |
| **the relay** | Aeyo's shared-cart relay, a separate service run by the same company. This protocol gives it nothing. |
| **the merge layer** | The closed-source code on each device that merges a vault's contents once they are opened. This spec states only what it needs from this layer (§1.2). |
| **batch** | The unit the merge layer hands to this layer: opaque bytes, written by one device. |
| **generation** | A numbered period of the vault's keys. Every membership change starts a new one (§6). |
| **the code** | The recovery code, which the person keeps, and which can act for the vault when no device can (§8). |

**Notation.** Integers are unsigned and big-endian: `u8`, `u16`, `u32`, `u64`. `||` is concatenation, `H` is SHA-256,
and `HKDF(salt, IKM, info, L)` is RFC 5869 HKDF with SHA-256, Extract then Expand, the same functions where written
apart. base64url is RFC 4648 §5's, unpadded and canonical: the unused bits of its last character are zero (RFC 4648
§3.5), and a reader refuses any other text, so no encoding carries a bit of its own. "Zeros" are zero bytes. A label
such as `"aeyo-vault/1 batch"` is its ASCII bytes, with no terminator.

## 1. What this protocol does

### 1.1 Its job, and the boundary

A person's devices keep their private data in sync through a server that can read none of it. This protocol defines
what leaves a device, how it is sealed, which keys seal it and who holds them, how devices join and leave a vault, how
a person recovers a vault after losing every full device, and what the vault service sees, and why (§3).

The merge layer hands this layer a batch as **opaque bytes**, and this layer relies on two facts about it: **`d`, its
author,** the 16-byte id of the device that wrote it; and **`n`, its number,** 1 for the author's first batch, then
contiguous. This layer carries both in the envelope's clear header (§5.1), and never reads the batch's bytes. It asks
the merge layer **to check a batch's own `d` and `n`** against the envelope's, and refuse a batch whose copy differs. It
also says of each batch whether its author is an assistant, and an assistant's batch comes with a third fact, `latest`,
the latest time its operations are stamped with (§5.1, M14).

### 1.2 What the merge layer requires, and how version 1 meets it

The merge layer's requirements are M1 to M13. Version 1 meets most as stated, meets M1, and M6 with M12, in a simpler
form, and relaxes M5, M9 and M10. Each relaxed requirement is a door a later version can open. M14 runs the other way:
it is what this protocol needs of the merge layer once a vault has an assistant.

| | The merge layer requires | Version 1 |
|---|---|---|
| **M1** | Sealing takes a batch as opaque bytes, and opening gives them back intact or refuses them. Opening authenticates `d` as a member when the batch was written. A removed device's later batches are refused: this spec says which party refuses, and by what order. The order cannot come from inside a batch, since a removed device keeps every key it held. | **In a simpler form.** The service refuses every request of a removed device from the moment its removal lands (§10.1), so every batch of it that the service stored arrived before its removal. Members verify `d`'s signature under the key the log lists for it (§10.2). |
| **M2** | Device ids: 16 random bytes, fixed for a device's membership and never reused, known to every member through the log. A restored or cloned install is a new device. A batch under a seen `(d, n)` that holds other bytes is reported, and this layer says what follows. | As stated, with each id derived from its device's P-256 key (§4.1): it looks random, and the service refuses an id or key listed before. The service refuses a second, different batch at one `(d, n)`, so a clone surfaces at upload, and the install refused pairs again (§10.3). |
| **M3** | A time in milliseconds that the service attests; how a device verifies that the service stated it and that it is fresh; and an attestation held before a device's first write. | As stated, with M10 relaxed (§9). |
| **M4** | No key for identifiers: the merge layer needs no secret beyond what sealing uses. | As stated. |
| **M5** | A way to fetch author `d`'s batch `n`, and a way to see that the service withheld or rolled back a batch. | **Relaxed.** A device fetches `(d, n)` (§10.2). Seeing withholding or rollback is not provided (§10.4). |
| **M6** | Where a snapshot is kept, and when a device may start from one. | **In a simpler form.** Version 1 keeps no snapshots and prunes nothing, so a new device fetches every batch (§10.2). |
| **M7** | Adding and removing a device, recovery, and erasing. Devices wipe on an authenticated erase, and never on a missing vault. | As stated (§6.6 to §6.8, §8). |
| **M8** | Every batch padded to a size class before sealing. | As stated (§5.4). |
| **M9** | The gap fetch names no batch's author or number to the service. | **Relaxed.** The service authenticates every device, so it learns each batch's author and number. §3 says why it needs them. |
| **M10** | The attested time checked against a source the service does not control. | **Relaxed.** A device checks the attestation for freshness only (§9.2). |
| **M11** | No vault traffic timed by a relay delivery, and the reverse; no vault fetch begun by a relay delivery; acts that write both transports. | **Dropped,** so that an edit reaches the person's other devices in seconds, not minutes. The services still share no identifier, and both see the address and the time (§11). |
| **M12** | A snapshot's record of the batches it reflects, and of every batch held unapplied. | **In a simpler form.** With no snapshot and no pruning, no device can mistake a pruned batch for a withheld one. |
| **M13** | The horizon report reaches the person, not only a log. | As stated (§12). |
| **M14** | **For assistants, the merge layer must:** mark every operation an assistant writes; let a marked operation do only what §6.9 says, and keep any other whole and unapplied; **hand this layer, with each batch an assistant writes, the latest time any of its operations is stamped with; and refuse whole an assistant's batch that holds an operation without the mark, one stamped later than the batch names, or one stamped as another device's,** recording its `(d, n)` as applied and applying nothing of it. | This layer says whose batch it is, from the log's kind for `d` (§6.2), and hands over the time the batch names (§5.1). To a full device's merge layer it also gives the copy key (§4.2). It reads no operation. |

### 1.3 Constraints on the design

| | |
|---|---|
| **Standard primitives only** | Constructions specified by an RFC or by NIST, in widely deployed libraries. **One sealing implementation:** one Rust crate serves iOS, and later Android (§4.6), published in this repo. `SECURITY.md` lists the audits Aeyo knows of. |
| **Every format carries a version byte** | So each thing version 1 leaves out is a later version, never a rewrite. |
| **Settled premises** | One vault per person, whose members are that person's own devices, and the assistants they let in (§6.9); pairing by QR code, with no help from Apple or Google; and a recovery code, escrowed in iCloud Keychain or Android's Block Store wherever the platform makes that available. |

## 2. Threat model

### 2.1 What is protected

1. **Content:** every batch, and every device name in the membership log.
2. **Control:** only the person can change who belongs to their vault, or erase it. The code outranks every device.
3. **Authenticity:** no member applies a batch that the author's key in the log does not sign, or that was altered.
4. **Unlinkability from other Aeyo services:** the vault shares no identifier with the person's relay account, or
   with anything else Aeyo holds about them.

### 2.2 Who is trusted for what

| Party | Trusted for | May learn | Promised against it | Not promised |
|---|---|---|---|---|
| **The person's own full devices** | Everything. They hold the keys and the plaintext. | Everything in the vault. | A member cannot write as another member, and cannot replace or remove the code (§6.1). | Protection from a member's own writes. A faulty member writes like any other, and what it writes stands. M13 is how the person hears that the vault stopped taking writes. |
| **An assistant** (§6.9), whatever code it runs | Reading the vault, and writing items, purchases, stores and categories. | Everything in the vault, its history included; in a shared cart, what `CART.md` §2.2 says. | It adds, removes and erases nothing, and never holds the code or an upper secret (§4.2). It deletes nothing for good, and cannot stop the person's devices from saving (§10.1, §13.3). Once its removal has landed, it reads and writes nothing new. | Its writes, which stand, each marked as an assistant's: it can rewrite what it may write, add many, or take back what assistants recorded. Forgetting what it read, or keeping it from whoever runs the assistant. |
| **The vault service operator** (Aeyo, anyone who breaches the service, anyone who compels its operator) | Storing and serving ciphertext, in order. Keeping the device list, and refusing a removed device. Attesting the time. | §3's table, and nothing more. | It cannot read a batch or a device name, learn a generation secret or the code, or add a device or a key: every entry is signed by a member or the code, and members check (§6.5), unless a removed device lends its key while the service hides its removal (§2.3). | Availability, order, completeness and time (§2.3). Deletion: an erase removes ciphertext only as far as the operator honours it (§6.8). |
| **The network** (anyone on the path) | Nothing. | That a device talks to the vault service, when, and how much. | The same as against the vault service. No guarantee of content or control rests on TLS. | Hiding the person's network address. The time: any certificate authority the person installs can shift the attested time (§9.1). |
| **The relay operator** (the same company) | Nothing. | Nothing from this protocol. | The two services share no identifier: no vault id, key or device id reaches the relay, and no relay identifier reaches the vault service. | Unlinkability by network address and timing, since one operator can hold both logs (§11, O5). |
| **A removed device** | Nothing, from its removal on. | What it held before its removal, and the entry that removed it, so that it can verify its removal (§6.7). | The service refuses its requests from its removal on. It reads nothing a member seals after the member has applied its removal, and cannot rewrite its own earlier batches. | Forgetting what it held: once it verifies its removal, it keeps its copy read-only (§6.7). Undoing what it wrote while a member. Its uploads in flight when its removal lands: they are refused. |
| **A stolen full device, unlocked, before its removal** | Whatever its thief can reach through it. | Everything in the vault, as any member. | Without its owner's authentication, it changes no membership, uses no code and erases nothing. With it, a passcode holder can remove the person's other devices, but the code outranks every device, and removes it (§6.1, §8.3). Where the platform's theft protection applies, the code needs the owner's biometry (§8.4). | Its ordinary writes until it is removed: they stand. So a passcode holder can destroy the person's data, by deleting it or by erasing the vault. Where the platform's theft protection does not apply, a passcode holder can reach the code (§8.4). A device it pairs under a borrowed name stays until the person removes it; the removal and recovery screens show who added each device, and offer its additions with it (§6.7). |
| **Apple or Google as escrow hosts** | Holding the escrowed code end to end encrypted, where the platform states that it does. | That an item exists. | This layer escrows only where the platform states end-to-end encryption (§8.4). | Protection from anyone who controls the person's platform account and a device passcode. Escrow puts the code inside the platform's own account security. |

**Beyond this table, the person trusts** the app, which is closed source, and the device's operating system and
hardware. What this spec makes checkable is that the published sealing code sends only ciphertext (§14).

### 2.3 Version 1's limits

A breached or dishonest service is trusted for these, each a door a later version opens, starting from draft 0.3.

| Limit | What the service can do | Draft 0.3 |
|---|---|---|
| **Withholding, rollback and forks** | Withhold a batch or an entry, serve an older state, or show two devices two histories, and no device detects it. | §10 |
| **Time** | Shift a device's attested time. The merge layer's window then bounds only the device's own clock. With an assistant on modified code, it can also store a write stamped so far ahead that the person's devices can no longer save (§12). | §9 |
| **A removal, hidden with a removed device's help** | A removed device reads nothing a member seals after the member has applied its removal. If the service hides the removal from a member, that member has not applied it: the device reads what the member seals, the service can store the device's later batches under a generation it held, and can append entries the device signs, such as one adding a device whose keys the service holds, to which that member then wraps each new secret. | §3.4 |
| **Metadata** | See which device syncs, when, and how much (§3). | §3 hides the device count and each batch's author. |
| **A pairing, with someone who saw the QR code** | Serve the new device a message whose pairing check it has made to match the member's (§7). | Not designed |

**An assistant on modified code can make a pairing fail.** It reads the entry that adds a new phone, and can answer that
phone's mailbox (§7) before the phone that adds it does, which then gets `409`. Nothing is read by it or lost: pairing
goes on failing until the assistant is removed.

### 2.4 Outside this threat model

| | |
|---|---|
| **Denial of service** | The service can delete, withhold or refuse anything. Devices keep working offline, and never wipe because the vault is missing (M7). |
| **A full device running modified code** (a compromised one is removed), side channels on the device, a compromised operating system, and quantum adversaries | The primitives in §4 are classical. |
| **Content read after a member is compromised** | Members keep every generation's key, so that a device can read the vault's history. Removal and rotation protect only what is written after a removal. |

## 3. What the vault service sees, and why

This is the published claim, and every row gives the reason the service needs what it sees. In short: *"Aeyo can't
read your private data, and neither can anyone who breaks into our servers. Our servers see your devices' sync
activity: which device, when, and how much. They never see what."*

| It sees | Why it needs to | For how long |
|---|---|---|
| The vault id | To name the vault in every request. It is derived from the first code's public key, which the service holds anyway (§6.2), so it carries nothing and is linked to nothing else. | The vault's life, and the tombstone |
| Which device made each request | To refuse a removed device the moment it is removed, and to enforce who may change the membership. | Each request |
| When each request arrives, and what it asks for: its method, path and cursor, and any `(d, n)` it looks up | To serve it. It keeps what it stores in arrival order, so that a device resumes where it stopped and the log has one order. A cursor or a lookup shows how far a device has read. | As long as what the request stored |
| The device list: each device's id, public keys and kind, a full device or an assistant, and when each was added or removed | To check each request's signature under its P-256 key, and to refuse a removed device. The kind, to refuse an entry an assistant writes, and to hold assistants to their share of the space (§13.3). Each id is derived from its device's P-256 key (§4.1), so it carries nothing of its own. The HPKE keys are in the log because members wrap to them; the service never uses them. | The vault's life |
| When the membership changes, and whether the code acted: each log entry's clear part | It orders those changes, and checks each against who may make it. Only the code may replace the code (O2). The slots' labels let each device find its own slot. | The vault's life |
| The code's two public keys | To accept the code's acts at any time, by R, and to find the vault at recovery. RH is in the log because members wrap to it; the service never uses it. | The vault's life |
| Each batch's author, number and generation | The author is the device that made the request. The number lets it refuse a second, different batch at one place in an author's sequence, so a cloned install surfaces at once (§10.3), and serve a gap fill. The generation lets it refuse a batch sealed under a key a removed device holds. | Until erased |
| In each assistant's batch, the latest time its operations are stamped with (§5.1) | To refuse one stamped too far ahead, which could stop the person's devices from saving (§10.1). So it learns when an assistant last wrote, also where the batch came later. | Until erased |
| How much each batch holds, as a padded size class | It stores the ciphertext. Padding to coarse classes keeps the size from telling what changed (§5.4). | Until erased |
| Random values that carry nothing: each envelope's `r`, each entry's commitment, every encapsulated key, every signature and code proof | A device draws or computes each afresh, as a salt, a commitment, a key or a signature. The service stores them, and checks the signatures. By construction they look random, and tell nothing about content. | As long as what holds them |
| That a pairing is under way, at a mailbox | The two devices share no other channel. The mailbox id is derived from the new device's HPKE key (§7), so it carries nothing of its own. Once the entry that adds the device lands, the service can compute the mailbox id of every listed device, so it knows exactly which device each mailbox it still holds served, where before only the timing suggested it. It holds the sealed message for 10 minutes, then keeps the mailbox id and the message's hash, burned, for 24 hours, so that it cannot open again, and a resent message is answered as the first was (§7). | The message, 10 minutes; the id and the hash, 24 hours |
| Recovery lookups by the code's public key | To find the vault for a code entered on a new install. A lookup that finds nothing shows a mistyped code. | Each request |
| That a vault was erased | It drops every batch at once, and keeps the log as the tombstone, so that every device can verify the erase (§6.8). | The tombstone |
| Each request's network address, time and headers | No request reaches it without an address. The headers are fixed, and the same for every install (§13.1). Under O5's remedy (b), it would see the relay's address instead (§11). | **The address is never written to disk** (O5, §11); the time and headers, as the request |

**It never sees:** any content; device names, which are sealed in the log; any generation secret; the code, or
anything derived from it beyond its two public keys; any device's private key; and any relay identifier.

**So it knows** how many devices a vault has and which of them are assistants, which device syncs and when, and how many
batches each writes. While the app is open, a device holds a read on its vault (§13.3), so the service also sees when
the app is open, to within 30 seconds. **It cannot learn what any of them says:** it holds no generation secret, and
every key a member wraps one to comes from an entry signed by a member or the code, or, for a new device, from its own
screen, and the service can sign as neither (§6.3, §6.5). The exception is §2.3's: a removed device that lends it its
key, while it hides that removal.

## 4. Keys

### 4.1 Device keys

| Key | Algorithm | Where | What it does |
|---|---|---|---|
| **Signing key** | ECDSA on P-256 with SHA-256 (FIPS 186-5). The signature is the fixed 64-byte `r ‖ s` encoding. | Hardware where the platform has it: the Secure Enclave on iOS; StrongBox, or else the TEE, through Android Keystore. Never exportable. On iOS, `ThisDeviceOnly`. | Signs every batch the device writes, every log entry it writes, and every request it makes (§13.2). |
| **HPKE key** | X25519 (DHKEM(X25519, HKDF-SHA256), RFC 9180) | Software, in the platform keychain or keystore, `ThisDeviceOnly` and outside backups. | Receives each new generation's secret through its slot (§6.3). |

**Why P-256:** it is the one curve the Secure Enclave (Apple, *Protecting keys with the Secure Enclave*) and StrongBox
both bind to hardware. **The HPKE key is software:** the secret it guards is in memory anyway.

**A device's id is derived from its signing key:** `d` is the first 16 bytes of `H("aeyo-vault/1 device id" || P)`,
where `P` is its P-256 public key in SEC1 uncompressed form. A drawn id would be 128 bits the device chooses, which no
member, service or traffic capture could check; a derived one is checked by the service and by every member at the entry
that adds the device (§6.4), and neither the QR code nor the entry carries it (§6.2, §7). **A key that a log has listed,
or a QR code has shown, serves no later attempt or vault,** so a derived id, and a mailbox id derived from the HPKE key
(§7), is never used twice; the service still refuses an id or key listed before. A key neither has seen, such as one
whose genesis the service refused, may serve the next attempt.

**The device's state:** its id `d` and next batch number; every batch signed and not yet sealed, and every
write not yet answered or found (§5.3, §13.3); a record `(d, n, batch hash, prev)` of every batch it has opened (§10.2);
the envelopes it holds unapplied (§5.1); every generation's secret it holds, or derives again from its log and HPKE key;
and its last attestation, with its monotonic instant and boot marker (§9). This state lives in storage excluded from
every backup. **A device that finds its keys without its state, or its state without its keys, discards both and pairs
as a new device.** A `ThisDeviceOnly` item can come back when a device is restored from its own backup, so this rule,
not the keychain, stops a restored install from reusing an old batch number under its old id (M2). **A state whose
format version the build does not know is neither read nor discarded:** the device opens nothing, writes nothing,
deletes neither the state nor the keys, and tells the person that this build cannot open the vault, until a build that
knows the version runs. After a downgrade, a newer build's state holds batches not yet uploaded, and the keys beside it
are the only way to read them.

**The owner's authentication for authority acts** (adding, removing, erasing, and using the code, §6.1) is the app's
gate at the moment of the act, before the signing key signs, and the signing key carries no user-authentication
requirement. On iOS: `LAContext.evaluatePolicy(.deviceOwnerAuthentication)`, biometry or the passcode. On Android:
`BiometricPrompt` allowing `BIOMETRIC_STRONG | DEVICE_CREDENTIAL`, with no `CryptoObject`; API levels 28 and 29 refuse
that combination, so there it allows `BIOMETRIC_STRONG` where a Class 3 biometric is enrolled, and otherwise asks for
the credential by `KeyguardManager.createConfirmDeviceCredentialIntent`. A key bound to presence would guard only
against modified code on an unlocked member (§2.4).

### 4.2 The generation secret, and what is derived from it

A generation's secret `G_g` is 32 bytes from the writing device's CSPRNG, **fresh for every entry it signs, a retry's
included** (§6.4). Everything else in the generation is derived from it:

```
PRK_g        = HKDF-Extract(salt = vault_id, IKM = G_g)
batch_root_g = HKDF-Expand(PRK_g, "aeyo-vault/1 batch"      || u32(g), 32)
log_root_g   = HKDF-Expand(PRK_g, "aeyo-vault/1 log"        || u32(g), 32)
commit_g     = HKDF-Expand(PRK_g, "aeyo-vault/1 commitment" || u32(g), 32)
```

**Where an entry of version 3 starts the generation** (§6.2), its writer draws an **upper secret** `U_g` instead, 32
bytes under the same rule, and `G_g` is derived from it:

```
UPRK_g       = HKDF-Extract(salt = vault_id, IKM = U_g)
G_g          = HKDF-Expand(UPRK_g, "aeyo-vault/1 generation" || u32(g), 32)
```

Everything above follows from that `G_g` unchanged. **A full device and the code are given `U_g`, and an assistant
`G_g`,** from which nothing leads back to `U_g`. What only a full device may derive comes from `UPRK_g` (`CART.md`
§4.3).

**The copy key** comes from the first upper secret alone, so it never changes: with `f` the generation the log's first
entry of version 3 starts,

```
copy_key     = HKDF-Expand(UPRK_f, "aeyo-vault/1 copy key" || u32(f), 32)
```

This layer hands it to the merge layer on a full device, which puts it in the ids of the items its copies write
(`CART.md` K8) and uses it for nothing else.

| | |
|---|---|
| **The commitment** | `commit_g` is in the clear part of the entry that starts generation `g` (§6.2). **Every secret a device opens, from a slot or as a previous secret, MUST reproduce its generation's commitment,** an upper secret through the `G_g` it gives. So every member holds the same secret for a generation, which the AEAD's lack of key commitment needs (§4.3). |
| **Old generations stay readable** | Each change entry carries the previous generation's secret, sealed under the generation it starts (§6.2), so a holder of `G_g` walks back to every earlier generation, as with Keybase's per-user keys. That is what lets a device added later read the vault's whole history. A change of version 3 carries the previous upper secret too, sealed under the one it starts, so a full device and the code walk back through those as well, to the first. |
| **At each change** | The secret, and so the batch and log keys, rotate. Device keys and the code's keys do not. **Nothing is resealed:** old batches are already readable to a removed device, which holds every secret up to its removal and none after. |

### 4.3 The AEAD, and why it can use a fixed nonce

Every sealed object uses a **fresh key, derived for that object alone:**

```
r      = 32 random bytes, carried in the object's clear header
K_obj  = HKDF(salt = r, IKM = batch_root_g, info = "aeyo-vault/1 object key", L = 32)
seal   = ChaCha20-Poly1305 (RFC 8439), key K_obj, nonce = 12 zero bytes, AAD = the object's clear header
```

A log entry's sealed parts need no `r`: each entry draws a fresh generation secret, so each part's key is expanded from
that generation's `log_root`, or its `UPRK`, alone (§6.2). **Why:** a key per object never reuses a nonce, so NIST SP
800-38D §8.3's random-nonce limit never applies, as with HPKE's own keys (RFC 9180 §5.1).

**The generation sits in the clear header,** which is the AEAD's associated data. Members choose the key by it, never
by trying keys until one opens: no candidate AEAD commits to its key (Albertini et al., USENIX Security 2022, §3.4).
Every member holds the same secret for a generation (§4.2), so every member reads the same plaintext from an object.

### 4.4 HPKE

- **Suite:** KEM `0x0020`, DHKEM(X25519, HKDF-SHA256); KDF `0x0001`, HKDF-SHA256; AEAD `0x0003`, ChaCha20Poly1305 (RFC
  9180 §7). **Every seal is single-shot:** one `Seal` with sequence number 0, the encapsulated key first, no exporter.
- **Base mode** wraps a generation secret into a slot (§6.3). **PSK mode** seals the pairing message (§7); the pairing
  secret has the 32 bytes of entropy RFC 9180 §5.1.2 requires.
- **A valid X25519 public key,** for an added device, a new RH or a QR code: its 32 bytes, read as the little-endian
  `u` of RFC 7748 §5, have the top bit 0, `u < p = 2^255 − 19`, and `u` is not of low order: not 0, 1, `p − 1`, or
  either point of order 8 that libsodium lists (`has_small_order`, 1.0.18). The vectors carry each of these encodings.
- **One deviation, recorded.** A new device's HPKE key serves PSK mode for its one pairing message, then base mode for
  its slots. RFC 9180 §9.2.3 allows that, noting *"no formal proof of security"* for modes used in parallel. A separate
  key would cost 32 bytes in the QR code, so this spec accepts the deviation, and `SECURITY.md` names it as a place
  a review might start.

### 4.5 Signatures

**A device's signature** is ECDSA on P-256 with SHA-256, verified by FIPS 186-5's procedure, under the key the log
lists for that device. **In a log entry and in a request (§13.2) it MUST be low-S,** `s ≤ n/2` for the group order
`n`: a signer replaces `s` with `n − s` when it has to, and a verifier refuses a high-S signature. An entry's hash
covers its signature, so this gives an entry exactly one valid encoding; a request's signature then holds no bit the
device chooses. A batch's hash covers no signature (§5.2), so batches need no such rule.

**Every Ed25519 signature,** the code's on an entry and on a request (§13.2), is verified by one rule, at the service
and at members alike. With `A` the public key, `R` and `S` the signature's halves, and `k` as RFC 8032 §5.1.7 computes
it:
1. reject if `S ≥ L`, the group order;
2. reject if `A` or `R` does not decode by RFC 8032 §5.1.3, or its encoding is not canonical: its `y` is not below
   `p`, or `x` is 0 with its sign bit set;
3. reject if `A` or `R` is a point of small order, one of the eight whose order divides 8;
4. accept exactly when `[S]B = R + [k]A`, the cofactorless equation, checked as the encoding of `[S]B − [k]A` equal to
   `R`'s 32 bytes.

**Why one rule.** RFC 8032 §5.1.7 allows two equations, which a small-order part can split, so two RFC-following
implementations can disagree on one entry. It is libsodium's released rule (1.0.18 to 1.0.22); its unreleased `master`
has moved to the cofactored one. The vectors carry each edge case.

### 4.6 The Rust libraries

| Primitive | Library | Audit status as found |
|---|---|---|
| SHA-256, HKDF, ChaCha20-Poly1305, Ed25519 signing (from a 32-byte seed), ECDSA P-256 verification | `ring` 0.17 | Not established by this draft. |
| Ed25519 verification (§4.5): point decoding, the small-order test, the equation | `curve25519-dalek` 5 | Not established by this draft. |
| P-256 point decompression and validation (SEC 1 §2.3.4) | RustCrypto `p256` 0.14, `PublicKey::from_sec1_bytes` | Not established by this draft. |
| HPKE (RFC 9180) | `rust-hpke` (`hpke` 0.15.1) | **No published audit.** Its README: *"To the authors' knowledge, nobody has performed a paid audit of this crate."* |

The crate takes HPKE from `rust-hpke`, which passes RFC 9180 Appendix A's rows for this suite. The sealing code draws
every random value itself from the CSPRNG, afresh for each object, a retry's included (§4.2, §6.4); a test passes an RNG
that replays its inputs, so a vector can fix a seal. `SECURITY.md` names HPKE as a place a review might start;
`hpke-rs` (0.8.0) is MPL-2.0, and only its libcrux backend is formally verified. `ring`'s Ed25519 verifier accepts five of Chalkias et al.'s
twelve edge cases, among them points of small order and a non-canonical `A`, so the crate checks §4.5's rule whole on
`curve25519-dalek`, and `ring` only signs. It also makes the low-S check, and normalizes a platform's P-256 signature
before an entry carries it. `ring` takes a P-256 key only *"in uncompressed form"*, and decompresses none, so `p256`
turns the QR code's 33-byte key into the entry's 65-byte one, refusing a point off the curve or the identity.

## 5. The sealed batch envelope

### 5.1 Layout

```
envelope = clear header (78) || ChaCha20-Poly1305 ciphertext of the padded inner plaintext || tag (16)
```

**The clear header** is 78 bytes, and is the AEAD's associated data. `d` and `n` are in it because the service learns
the author from the request anyway (§3).

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | format version, `1` |
| 1 | 1 | object kind, `1` for a batch |
| 2 | 16 | vault id |
| 18 | 4 | generation, `u32` |
| 22 | 16 | `d`, the author's device id |
| 38 | 8 | `n`, the batch number, `u64`, from 1 |
| 46 | 32 | `r`, the object key's salt (§4.3) |

**An assistant's envelope is version 3,** and its clear header is 84 bytes, with one field more:

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | format version, `3` |
| 78 | 6 | `latest`: the latest time any of the batch's operations is stamped with, as the merge layer gives it (M14), in milliseconds since 1970-01-01T00:00:00Z, unsigned and big-endian; zeros for a batch with none |

A full device's envelope is version 1. All else, the inner plaintext's version included, is alike in both.

**The inner plaintext**, in order:

| Field | Size | Meaning |
|---|---|---|
| inner version | 1 | `1` |
| inner kind | 1 | `1`, a batch |
| `prev` | 32 | the batch hash (§5.2) of the author's batch `n − 1`; 32 zero bytes when `n = 1` |
| payload length | 4 | `u32` |
| payload | variable | the merge layer's batch: opaque bytes |
| signature | 64 | the author's ECDSA P-256 signature, `r ‖ s` (§5.2) |
| padding | variable | zero bytes, up to the size class (§5.4) |

**An envelope whose format version, object kind, inner version or inner kind this build does not know is held, not
refused:** the device keeps it unapplied, in arrival order, reports nothing, and records no `(d, n)` for it, so a build
that knows the format opens it later. Only a malformed value at a version the build knows is a fault. **A member MUST
refuse an envelope** whose vault id is not this vault's; whose version is not its author's kind's; whose `n` is 0; whose
fields overrun its length; whose padding is not all zero bytes; or **whose length is not the size class of its unpadded
length** (§5.4), which is its clear header's, plus the inner plaintext through the signature, plus 16. So each signed
batch has exactly one valid length.

### 5.2 What is signed

```
M          = "aeyo-vault/1 batch" || vault_id || d || u64(n) || (inner plaintext from inner version through payload)
signature  = ECDSA-P256-SHA256(signing key of d, M), as the 64 bytes r || s
batch hash = H(M)
```

**In an assistant's batch, `latest` stands in `M` after `u64(n)`,** as in the header, so its author signs it and a
reseal keeps it. A device's kind is fixed (§6.2), so no key signs both forms.

The service sees the clear header, and the ciphertext's length, which is a size class; nothing of `prev`, the payload
or the signature. **The merge layer's own copy of `d` and `n`** sits inside the payload, so this layer hands it the
batch's bytes with the envelope's `d` and `n`, and the merge layer refuses a batch whose own copy differs (§1.1).

### 5.3 The chain, and resealing

| | |
|---|---|
| **The chain** | Each batch's `prev` names its author's previous batch. Version 1 records it and gates nothing on it (§10.2); a later version's chain needs it from the first batch. The batch hash covers neither the generation nor the signature. |
| **Signing and sealing** | **An author signs a batch when it writes it, and seals it when it uploads it,** under the generation of the head it fetched in the same tick. It uploads its batch `n` only after the service has acknowledged `n − 1`. **It MUST NOT sign two contents at one `(d, n)`, and never signs one content twice.** |
| **Resending and resealing** | **The sealed envelope is a write** (§13.3): resent byte for byte, its `r` included, until answered or found. **Only a refusal for a generation that is not the current one makes it reseal** that signed content under the current generation, with a fresh `r`; it persists the resealed envelope before sending it (§10.1). |

### 5.4 Padding to a size class

Before sealing, the inner plaintext is padded with zero bytes so that the whole envelope's length is a size class:

```
F = 4096 bytes
class(L) = F                                   if L ≤ F
class(L) = Padmé(L)                            otherwise
Padmé(L): E = ⌊log2 L⌋;  S = ⌊log2 E⌋ + 1;  z = E − S;  m = 2^z − 1;  return (L + m) & ~m
```

This is Padmé, Algorithm 1 of Nikitin et al., *Reducing Metadata Leakage from Encrypted Files and Communication with
PURBs*, PETS 2019. Below F the size tells nothing, at up to F of overhead; above it, O(log log M) bits, at most 12% of
overhead. **F is 4096 for format 1;** any other F is a new format. Padding does not hide how many batches there are,
or when they arrive (§3, §11).

## 6. The membership log

The log is a hash chain of signed entries, ordered by the service. Each entry names its predecessor's hash, so an
entry's index and hash pin every entry before it. The service and every member derive the membership, the device
list and the code's keys from it.

### 6.1 Entries, and who may write each

| Kind | Code | Written by | What it may do |
|---|---|---|---|
| **Genesis** | 1 | The code | Set the code's keys, add the first device, and start generation 1. It is index 0. |
| **Change** | 2 | A member, after its owner's authentication; or the code | Add at most one device, remove any number, and start the next generation. Only the code may set new code keys. |
| **Erase** | 3 | A member, after its owner's authentication; or the code | End the log (§6.8). |

**An assistant writes no entry,** not even its own removal. So in §6 to §8 a member that writes an entry, or that scans
a code, is a full device.

**The code is the vault's root.** It may add a device, remove any device, erase, and replace itself, and the service
accepts its entries at any time. **No device may replace or remove the code's keys, whatever authentication it
presents** (O2, §15), so a device's eviction of the others is never final: the code can always undo it. **A device
holds the code only in escrow** (§8.4), whose item stays on the device whether or not the platform syncs it. It is
shown when the first device writes genesis, and again behind §8.4's gate, and is otherwise held by the person, on
paper.

**Replacing the code** is a change by the code that installs new code keys and adds and removes no device, written by a
member that holds the current code: from escrow behind §8.4's gate, or typed. The member draws the new code, opens the
new code's slot in its unposted entry and checks it (§8.2's self-check), **puts the new code in escrow before the entry
leaves the device**, and then sends the entry, signed by the old code. **So escrow always holds a code the log
accepts.** When the entry has landed, the member deletes the old code's item and shows the new code once. If the service
refuses the entry for any reason but a stale head (`409`), the member deletes the new item and keeps the old code; after
a `409` it reads the log and writes a fresh entry with a freshly drawn code, deleting the dead attempt's item first. A
restart that loses the old code from memory asks for it again, from the person or from escrow under its gate (§6.7 step
4). After a restart that lands the entry, the new code is not shown at once: escrow holds it, and §8.4's gate shows it.

**A member, with its owner's authentication,** may add a device, remove any member including itself (O3, §15), and
erase. The one change a member writes without it is the rotation after a self-removal (§6.7).

### 6.2 Layout

An entry is, in order: its **head**, its slots, its sealed previous secret or secrets, its sealed name, the new code's
proof, and the actor's signature. Everything but the previous secrets and the name is in the clear.

| Field | Size | Meaning |
|---|---|---|
| format version | 1 | `1`, or `3` (below) |
| kind | 1 | §6.1 |
| vault id | 16 | the first 16 bytes of `H("aeyo-vault/1 vault id" ‖ R)`, R being the code signing key genesis sets; every later entry repeats it, after the code is replaced too |
| index | 8 | `u64`; `0` for genesis |
| `prev` | 32 | `H` of the previous entry's full bytes; zeros for genesis |
| generation | 4 | `u32`. For genesis, `1`. For a change, the generation it closes, `g`, so it starts `g + 1`. For an erase, the current generation. |
| actor | 17 | `u8`: `1` a device, `2` the code; then the device's id, or 16 zero bytes for the code |
| new code signing key | 32 | the public key of R (§8.2): in genesis, and in a change by the code that replaces the code; else zeros |
| new code HPKE key | 32 | the public key of RH (§8.2), under the same rule |
| commitment | 32 | the new generation's `commit` (§4.2), in genesis and change; zeros in an erase |
| added count | 1 | `0` or `1`; `1` in genesis; `0` in an erase |
| added device | 97; 98 in version 3 | when the added count is 1: in version 3 its kind first, `u8`, `1` a full device or `2` an assistant; then P-256 public key 65 (SEC1 uncompressed); HPKE public key 32. Its id is the one the P-256 key derives (§4.1), and is not carried |
| removed count | 1 | `0` in genesis and erase |
| removed devices | 16 each | device ids, in strictly ascending bytewise order |
| slot count | 1 | in genesis and change, the members after the entry plus one, for the code; `0` in an erase |
| slots | 96 each | §6.3 |
| previous secret | 48 | change only: `G_g`, sealed, then its 16-byte tag |
| previous upper secret | 48 | version 3's change only: `U_g`, sealed, then its 16-byte tag; zeros in the log's first entry of version 3, since generation `g` has none |
| name | 65 + 16 | when the added count is 1: the added device's name length, `u8`, then its name, 64 bytes, UTF-8, padded with zero bytes; sealed, then its 16-byte tag |
| code proof | 64 | in a change that sets new code keys, which it does when either key field is not zeros: Ed25519 by the new R over `"aeyo-vault/1 code proof" ‖` every byte above. Absent otherwise. |
| signature | 64 | the actor's, over `"aeyo-vault/1 log" ‖` every byte above: a device's ECDSA P-256 `r ‖ s`, low-S, or Ed25519 by R (§4.5) |

**The head** is every field from the format version through the removed devices. **The membership after an entry** is
the membership before it, less the removed devices, plus the added one.

**Version 3** adds those two fields, the added device's kind and the previous upper secret, and its change starts a
generation with an upper secret (§4.2). **Genesis is version 1. The first entry of version 3 is a change that adds no
device, and every entry after it is version 3,** an erase included. A device that an entry of version 1 added is a full
device. A device's kind never changes: another kind is a new device, with new keys. Version 2 is the shared cart's
(`CART.md`).

**The code proof** shows that whoever installs a code key holds it; in genesis the actor is R, so its signature is the
proof. So every R the log installs signed the entry that installed it, which the service cannot forge (§8.3).

**The sealed parts** are each ChaCha20-Poly1305 with a 12-byte zero nonce, as in §4.3, with every byte before them as
associated data, under keys from `log_root` of the generation the entry starts, `g + 1` for a change and `1` for
genesis: the previous secret under `HKDF-Expand(log_root, "aeyo-vault/1 log previous secret", 32)`, the name under
`HKDF-Expand(log_root, "aeyo-vault/1 log name", 32)`, and the previous upper secret under
`HKDF-Expand(UPRK_{g+1}, "aeyo-vault/1 log previous upper secret" || u32(g + 1), 32)`. The name is the one thing about a
device the service has no need to see (§3), so it alone is sealed, and padded so that its length tells nothing.

### 6.3 Slots, and the commitment

- **Each genesis or change entry carries one slot per member after the entry, and one for the code,** each holding the
  new generation's secret: in version 3, `U` for a full device and the code, and `G` for an assistant. There are no
  padding slots.
- **A slot is labelled by its recipient,** so a device opens its own and tries no other: a 16-byte label (the device
  id, or zeros for the code), the 32-byte encapsulated key, and the 48-byte ciphertext. Labels strictly ascend.
- **Every slot is one single-shot HPKE base-mode seal** (§4.4), with:

  | Input | Value |
  |---|---|
  | `pkR` | the recipient's HPKE public key: a member's from the entry that added it, or the code's current RH; in an entry that replaces the code, the new RH |
  | `info` | `"aeyo-vault/1 slot" ‖ vault_id ‖ u64(index) ‖ u32(new generation) ‖ label` |
  | `aad` | the entry's head |
  | plaintext | the new generation's secret, `U` or `G` as above, 32 bytes |

| | |
|---|---|
| **A writer wraps a secret only to a key from an entry it has checked** (§6.5) | Or, for a device it adds, from that device's own screen (§7), never to a key the service tells it. So the service, which can sign no entry, can put no key of its own in a slot. |
| **The commitment proves each secret** | Whoever opens a slot, or a previous secret, checks that the secret reproduces the commitment in the entry that started its generation (§4.2), forward or walking back. |
| **A vault has at most 15 member devices,** assistants included | That bounds an entry's size and the pairing message's (§7): in version 3, 2,133 bytes and 2,185. |

### 6.4 What the service checks, and how an entry is written

**The service appends an entry only if all of these hold:**

| Check | What must hold |
|---|---|
| **It continues the head** | Its index is the head's plus one, its `prev` is the head's hash, and its vault id is the one in the request's path. Genesis comes only through `POST /vaults`, and nothing follows an erase. |
| **Its generation** | The current one, whoever writes it. |
| **Its version** | §6.2's: `1` until the first entry of version 3, which adds no device, and `3` from then on. The previous upper secret is 48 zero bytes in that first entry, and in no other. |
| **Its layout** | §6.2's: the counts match the fields, the fields §6.2 makes zero are zero, and in genesis and change the slot labels are exactly the members after the entry and the code's, in order. |
| **Its keys** | In genesis, the vault id is the one the R it sets derives (§6.2). The added device's P-256 key is a point of the curve other than the identity, in SEC1 uncompressed form; its HPKE key and any new RH are valid X25519 keys (§4.4); a new R is held by no vault. |
| **Its actor** | The party that authenticated the request (§13.2): a current device, or the code. Its signature verifies under that device's P-256 key from the device list, or under R, by §4.5's rules; genesis's, under the R it sets. |
| **Its authority** | Only an entry by the code sets new code keys (O2), and then sets both, with a code proof that verifies under the new R; every removed device is a member; the added device's id and P-256 key were never listed before; and at most 15 members remain. **The actor is no assistant, and no assistant is left without a full device beside it.** |

Otherwise it answers, checking in this order, `410` when the log ends in an erase, `409` with the head when the head has
moved (the index is not the head's plus one, or `prev` is not its hash), then `403` when the actor or its authority
fails, then `400` for any other fault, an unknown format version or kind included. A request that fails §13.2's
authentication is refused before any of these. **When a change lands, the service, in one step,** appends it, makes the
next generation current, and applies it to the device list. From then on it refuses every request of a removed device,
but one: a removed device may read the log up to and including the entry that removed it, to verify its removal (§6.7).

**Every entry signed is fresh.** `G_new` and every slot are drawn afresh for every entry the writer signs, a retry's
included: an attempt that did not land was seen by the service, and its slots may wrap to a device the retry leaves
out. An entry is a write (§13.3): resending its bytes after no answer is the same entry, not a retry.

**An attempt that removes a device also removes every device added after the head the person was shown.** The writer
keeps that head from the moment it asks for confirmation: the person confirmed the membership they were shown, so no
removal takes it past that. An entry that removes nothing, such as an add or §6.7's rotation, is not bound by it.

**If the append gets `409`,** and the entry is not in the log (§13.3), the writer applies the new entries and signs a
fresh one on top, leaving out a device they removed. A member writer that a new entry removes stops; **an entry the code
writes does not,** since its authority is the code's. A retry costs a round trip and no human step, while a member's
entry needs its owner's authentication, so a stolen phone's passcode holder cannot hold off the code's entry.

### 6.5 What members check

A device checks every entry before it applies it, from genesis on. **A device with no state of its own trusts a log only
from an anchor it holds** (§7, §8.3): the entry its pairing message carries, which the log must hold at that index and
hash, or the code's R, which must be the last R the log installs. An entry's `prev` pins every entry before it:

| Check | What must hold |
|---|---|
| **Everything the service checks** (§6.4) | With the device list and code keys this device derives from the log itself, never the service's. |
| **Its own slot,** in a genesis or change entry that does not remove it, and **the previous secret,** where it holds the generation the entry starts; a full device, **the previous upper secret** too, where it is not zeros | Each opens, and reproduces its generation's commitment. |
| **The name** | It opens, and is 1 to 64 bytes of UTF-8 with no zero byte, padded with zero bytes. |

A device added later opens no slot of the entries before its add, and checks them by the rest of this list, and by
walking back: each previous secret it opens reproduces its generation's commitment.
An assistant cannot open a previous upper secret, and passes it: that is no fault of the entry.

**An entry of a format version or kind this build does not know** is not broken: the device applies nothing past the
last entry it understands, keeps reading, and asks the person to update the app. **An entry that fails a check is
broken.** Under version 1's model that comes only from a fault. A device that finds one stops writing to the vault,
keeps reading what it can open, tells the person, and never deletes anything on it. Version 1 specifies no repair: the
person can start a new vault from one of their devices.

### 6.6 Adding a device

The new device pairs (§7): the member that scans it writes, with its owner's authentication, a change entry that adds
it, and deposits it in the pairing message. The new device opens its slot, checks the commitment, walks back the
generations (§4.2), fetches the log and every batch, and holds an attestation before its first write (§9).

### 6.7 Removing a device

| Step | What happens |
|---|---|
| **1. The entry** | A member, with its owner's authentication, or the code, writes a change entry that removes the device. Every remaining member and the code get a slot, and the removed device does not. The removal screen shows which device added each device, from the log's actor, and offers a device's additions together with it. |
| **2. Its batches** | Every one the service stored arrived before the removal, and members apply them all. Its uploads after the removal are refused, so its writes in flight are lost. |
| **3. It verifies its removal** | It reads the log up to the entry that removed it, and makes the checks of §6.5 that need no secret: the chain, the actor's signature and authority, and its own id among the removed, in the clear. **If they pass,** it stops syncing, keeps its copy read-only, tells its user why, and offers calmly to delete it. **Otherwise it deletes nothing.** |
| **4. A device writing an entry the code authorises** | It finishes that entry, retries included, before it acts on a removal of itself. It then keeps its copy read-only, as step 3 says, and joins again as a new device, with the code it holds for that act (§8.3), which it discards once it has joined. The stored request resends with no code; if a restart then meets a `409`, a fresh entry needs the code again, from the person or from escrow under its gate (§8.4). |
| **5. A device that removes itself** | It stops writing, uploads every batch it holds unacknowledged, and writes the entry. It wrote the new generation, so it holds that secret. So **the first member that applies a self-removal writes a rotation:** a change that adds and removes nothing, unless a change already follows the self-removal. Members that lose the race see the winner's entry, and stop. Until it lands, the remaining members write under a generation the departed device made, which fits a device trusted to stop syncing when it says it will. To be rid of a device that cannot be trusted, remove it from another device. |

### 6.8 Erase

**An erase is a log entry,** written by a member with its owner's authentication, or by the code, so it is ordered,
cannot be replayed, and is checked by the service and every member. **It is final at once** (O1, §15), whoever wrote it.

| Who | On an erase |
|---|---|
| **The service** | It drops every batch at once, but no pairing message, since a mailbox names no vault: those end with their own window (§7). It keeps the log, ending in the erase entry, as the vault's tombstone, and serves it to the devices that were members at the erase, to R, and to a removed device up to the entry that removed it (§6.4). Every other request gets `410`, a recovery lookup's with the vault id (§13.3). |
| **A device that later reaches the vault** | It verifies the erase entry against the log it holds, by §6.5, and wipes at once: every row of its store, and the store's journal, so that what the rows held is in no file the device keeps, then its keys. |
| **A device that finds the vault missing** | A `403` on a log read, or a `410` with no verifiable erase entry. **It does not wipe** (M7). It reports a missing vault. The service cannot forge an erase, since it can sign as no device and not as the code. |
| **The operator** | **Deleting ciphertext is a promise it keeps, not a cryptographic property.** An operator that keeps ciphertext after an erase still cannot read it. |

### 6.9 Assistants

An **assistant** is a member of kind 2 (§6.2): an AI agent that syncs the vault as any device does, its whole history
included, and can do less.

| | |
|---|---|
| **It may** | Read the log and every batch, and write batches under its own id. In them, by M14's mark: create an item, and write an item's facts and this person's notes on one; record a purchase, which counts only while no full device has recorded or retracted the same one, and take back a purchase that an assistant recorded, never one that a full device did; make a category, and write a store's or a category's facts; and match a line of a receipt to an item. |
| **It may not** | Write a log entry (§6.1). Hold the code: it is never shown one, and puts none in escrow (§8.4). Hold an upper secret (§4.2). Delete anything, or write anything else: the merge layer never applies it (M14). **So a person will find that it cannot** remove an item, a store or a category, take back a purchase the person recorded, make a list or a store, or move an item into a shared cart. Its own app takes back only what it recorded itself, on the day it did. No other device can hold it to that, since the time on an operation is its writer's word. |
| **Moves** | Moving an item from one vault to another is a person's act. An assistant's own app refuses to write one, and no device carries one out that an assistant's write asks for: to add to a shared cart, an assistant writes in that cart. |
| **Its share of the space** | §13.3. |
| **Its end** | A removal like any other (§6.7), but that no one is there to ask: once the checks of §6.7 step 3 pass, it deletes its copy, its keys and every cart's file at once, and if they fail, nothing. When its member only leaves a cart, that cart's file goes once the private vault's record says ended, never on a `403`, and its private copy stays. A change that would leave no full device removes every assistant too (§6.4), and the screen that asks for it lists them. A recovery adds the device it is on, so it keeps them. |

**An assistant is added in three steps, in this order,** the first two once for a vault:

1. a full device writes the first entry of version 3 (§6.2), which gives the vault its first upper secret. **The app
   first says what that costs:** the person's devices whose app does not know version 3 stop there until it is updated,
   and send nothing to any shared cart either (`CART.md` §7.1);
2. it re-keys every shared cart of the account, since that entry starts a new account root (`CART.md` §4.3, §7.6);
3. it adds the assistant (§6.6), once `CART.md` §7.10's check holds: nothing the assistant could find in this vault or
   derive from it, its history included, still opens a shared cart. The writer alone makes that check, before every
   entry that adds an assistant, and first ends what §7.10 there says it can. **What it can check before step 1 it
   checks then,** so that a vault does not change version for an assistant it cannot yet add.

## 7. Pairing by QR code

**The new device shows the code, and a member scans it.**

1. **The new device generates** its signing key, its HPKE key and a 32-byte pairing secret `s`. Its device id follows
   from the signing key (§4.1), and its mailbox id `m` is the first 16 bytes of `H("aeyo-vault/1 mailbox" || its HPKE
   public key)`. Each code it shows has keys never shown before, so each opens a mailbox of its own (§4.1). It opens
   mailbox `m` with a `GET`, which answers `204` at once.
2. **Once that answer has come, it shows a QR code,** whose payload is the text `https://aeyo.app/p#` followed by the
   base64url text of these bytes, in order:

   | Field | Size | Meaning |
   |---|---|---|
   | version | 1 | `1` for a full device, `3` for an assistant |
   | P-256 public key | 33 | SEC1 compressed |
   | HPKE public key | 32 | X25519 |
   | `s` | 32 | |
   | device name | 1 to 24 | UTF-8 with no zero byte, cut on a character boundary: the rest of the payload |

   That is at most 122 bytes, 163 characters as base64url and 182 with the prefix, which a scanner returns whole where
   the bytes hold zeros. The device id and `m` are not in it: the member derives both from the keys (§4.1, step 1).
   **The QR code uses error-correction level M,** at which a version-10 code in byte mode holds 213 bytes. **The prefix
   makes the code a link,** so a member's own camera opens the app. The bytes follow the `#`, a URL's fragment, which a
   browser never sends: a phone without the app that opens the link sends aeyo.app none of them.

   **An assistant sends the same text as a link,** since it may have no screen a phone can scan. Its name has the same 1
   to 24 bytes. **A link that reaches the app from outside, by a tap or another app's camera, adds nothing, of either
   version:** it opens the app at the place where a device is added, and nothing is taken from it. The person starts
   there, and scans the code with the app's own scanner, or, for an assistant, pastes its link.
3. **The member scans it, or the person pastes an assistant's link.** It refuses a pasted text of version 1, since a
   full device is added only by a code the app's own scanner reads; and it refuses a text that does not start with the
   prefix, a code whose HPKE key is not a valid X25519 key (§4.4), whose P-256 key does not decompress to a valid point
   (§4.6), or whose version or name breaks the table above, and tells the person the pairing failed, or, for a version
   it does not know, that the app needs an update. Otherwise it shows the device's name, and for version 3 that this is
   an assistant, that it will read everything in the vault, its past included, and that the name is only what the link
   says, asks for its owner's authentication, and writes the change entry that adds the device, of the kind the version
   says, with the QR code's name and the uncompressed key (§6.6, §6.9). If the service refuses that entry, the member
   tells the person that the pairing failed; nothing was added, so there is nothing to undo.
4. **Once that entry has landed, the member deposits a pairing message at mailbox `m`,** which it derives from the QR
   code's HPKE key, by `PUT /mailbox/{m}`, a write (§13.3). A `5xx`, or no answer, is no answer, and the member resends.
   **Any answer but `201`** is a refusal: `409`, someone else reached the mailbox first; `404`, the mailbox is closed.
   The member tells the person the pairing failed and should be done again, and removes the device it just added, with
   the same confirmation as any removal (§6.7). **On `201`, it shows the pairing check** (below), and offers to remove
   the device it added should the person find that the new device shows another check, with the same confirmation.
5. **The new device collects the message from `m`, and opens it with `s`.** It opens its slot in the entry the message
   carries, checks the commitment, then opens the previous secret and the name, and checks that the entry adds it, with
   both its public keys, as the kind its code said. It fetches the log and checks every entry through that one (§6.5):
   the log must hold the entry at its index and hash, and the last entry before it must hash to its `prev`. **It writes,
   sends and seeds nothing yet:** it keeps the message with `s`, persisted, and shows the pairing check.
6. **The person compares the two checks, and confirms on the new device that they match.** Only then does it join as
   §6.6 says, and show the member's name. If the person says they differ, it discards the message and its keys, and
   pairs as a new device with a new QR code, as the entry that added it may have landed and a key is never listed
   twice. An assistant with no screen tells the person its check, and waits for their word that the two match.

**The pairing check** is six decimal digits, shown as two groups of three: the first 8 bytes of
`H("aeyo-vault/1 pairing check" || s || H(e))`, read as a `u64`, modulo 1,000,000, with leading zeros, where `e` is
the full bytes of the change entry that adds the new device, as the member wrote it and the message carries it. **A
photographer's message carries another entry, so its check differs,** and the member shows a check only after its own
`PUT` got `201`: a photographer who wins the race leaves the member reporting a failed pairing, with no check to match.
The new device confirms nothing on its own, because only the person sees both screens.

**The pairing message** is one single-shot HPKE seal in **PSK mode** (§4.4), written as the 32-byte encapsulated key
followed by the ciphertext, with `pkR` the new device's HPKE public key from the QR code, `info` and `psk_id` both
`"aeyo-vault/1 pairing" ‖ m`, `aad` empty, and `psk` = `s`. Its plaintext, at most 4096 bytes sealed, is in order:

| Field | Size | Meaning |
|---|---|---|
| version | 1 | `1`, whichever kind is added |
| entry length | 2 | `u16` |
| change entry | variable | the entry that adds the new device, all its bytes (§6.2) |
| member name length | 1 | `u8`, 1 to 64 |
| member name | 64 | the member's device name, UTF-8 with no zero byte, padded with zero bytes |

**The service alone keeps the mailbox's window.** Only a `GET` opens a mailbox, for 10 minutes, and takes one message,
by a `PUT` in its first 9. While it is open, an identical `PUT` gets `201` again and a different one `409`; a first
`PUT` after 9 minutes, or to a mailbox that is not open, gets `404`. Every `GET` returns the message until the 10
minutes end, and never deletes it; one that finds none waits up to 30 seconds, then answers `204`, but the `GET` that
opens it answers at once. Then the service deletes the message, and keeps `m` burned for 24 hours, with its hash: a
`GET` gets `410`, an identical `PUT` `201` (§13.3), any other `PUT` `404`. The new device shows its QR code, and keeps
`s`, persisted, until the person confirms or declines the check (step 6) or a `GET` answers `410`. A `410` with no
message held means it discards its keys and pairs as a new device, as the entry that added it may have landed and a
key is never listed twice.

**Why the service cannot sit in the middle:** the keys came from the screen, and the message opens only with `s`, which
only the QR code carried. The service sees neither, so it can neither slip in keys nor read or forge the message.

**What remains:**

| | |
|---|---|
| **The service can drop the message** | Pairing then fails, and the person tries again. |
| **Someone who photographs the QR code within its 10 minutes** | They can deposit first. The member's `409` tells the person at once and shows no check, so the person declines the new device's, and it joins nothing, writes nothing and seeds none of its local data. The check costs every pairing a step; without it, the new device would join the photographer's vault and send it everything it holds (ruled after the 2026-11-18 review, `SECURITY.md`). |
| **A breached service working with someone who saw the QR code** | It can answer both deposits `201`, hold the member's message, and serve the new device a message of its own whose entry it has varied until the checks match, about a million tries. Version 1 trusts the service against this (§2.3). |
| **A new phone whose only member is a computer without a camera** | It recovers with the code instead (§8). |
| **Someone who reads an assistant's link on its way** | They hold `s`, as a photographer does, and the check answers them the same way. |
| **A person who pastes a stranger's link themselves** | The stranger's assistant can read the whole vault from the moment the entry lands. The check does not catch it, since the stranger can send matching digits: it says whose message arrived, not whose assistant asked. What stands against it is what the app says before the owner's authentication (step 3). |

## 8. Recovery

### 8.1 The code

| Property | Value |
|---|---|
| **Alphabet** | Crockford's Base32: `0123456789ABCDEFGHJKMNPQRSTVWXYZ`. I, L, O and U are left out, so no symbol is confused with 1, 0 or another. |
| **Length** | 25 symbols, shown as five groups of five: `XXXXX-XXXXX-XXXXX-XXXXX-XXXXX` |
| **Entropy** | 125 bits, every symbol drawn from the CSPRNG |
| **Typing** | ASCII hyphen-minus and ASCII whitespace (space, tab, line feed, form feed, carriage return) are ignored. ASCII letters fold to upper case, and nothing else folds. O reads as 0, and I and L as 1. Exactly 25 symbols of the alphabet must then remain: any other character, U included, or any other count, makes the input invalid, and the app says so. |
| **Check symbol** | None. A mistyped code finds no vault (§8.3), and the person is asked to check it. |
| **Value** | Each symbol is its index in the alphabet, 0 to 31. The 25 symbols are read as one 125-bit number, the first symbol most significant. |
| **Stored form** | Where a device or an escrow stores the code, it is the 25 symbols as upper-case ASCII, with no hyphens: 25 bytes. |

**Why no stretching.** The code is fully random, not a password: a guess tested against a million vaults' public keys at
once still costs about 2¹⁰⁵ work.

### 8.2 What the code derives

```
c          = the 125-bit value (§8.1), as 16 bytes, big-endian, so its top 3 bits are zero
PRK_r      = HKDF-Extract(salt = "aeyo-vault/1 recovery", IKM = c)
sign_seed  = HKDF-Expand(PRK_r, "aeyo-vault/1 recovery signing", 32)  → Ed25519 key pair R (RFC 8032 §5.1.5)
hpke_ikm   = HKDF-Expand(PRK_r, "aeyo-vault/1 recovery hpke", 32)     → DeriveKeyPair (RFC 9180 §7.1.3) → X25519 key pair RH
```

**R** is the vault's root authority (§6.1), and the service holds its public key. **RH** has a slot in every genesis
and change entry, wrapped to the RH current there. So the code opens its slot in the entry that installed its RH and in
every entry after it, and reaches older generations by walking back (§4.2). **The genesis writer,** which holds `c`
while it shows the code, opens its genesis entry's code slot and checks the commitment before posting. A wrong code
slot in a later entry passes every member's check, and shows only at recovery; a check members derive is a door for a
later version.

**One deviation, recorded.** RFC 9180 §7.1.3 says the input to `DeriveKeyPair` *"SHOULD have at least Nsk bytes of
entropy"*, 32 for X25519, and `hpke_ikm` carries the code's 125 bits. This spec accepts that: R comes from the same
bits and holds the vault's whole authority, so RH is exactly as strong as the code.

### 8.3 Recovering

1. The person enters the code on an install that has no vault. The install derives R and RH, and makes its own device
   keys and id (§4.1).
2. It asks the service which vault holds R, signing with R (§13.2). A mistyped code finds none.
3. It reads the log, authenticated with R, and checks every entry as §6.5 says. **It accepts the vault only if every R
   the log installs signed the entry that installed it** (§6.2), and the last one installed is the R it derived. So a
   breached service cannot hand it a vault of the service's own making: that would need a signature by the person's R.
4. It opens the code's slot in the entry that installed its RH and in each one after, walks back to genesis (§8.2),
   checks each secret against its commitment, fetches every batch, and holds an attestation (§9).
5. With the person's confirmation of which devices to remove, such as the lost ones, on §6.7's screen, it writes a
   change entry by the code that adds the install and removes them (§6.4); the others carry on. A restart resends the
   stored request as §6.7 step 4 says, with no code (§8.4).

### 8.4 Escrow

| Platform | What is stored, and how | When escrow is unavailable |
|---|---|---|
| **iOS, iPadOS, macOS** | The code, as a keychain item marked synchronizable (`kSecAttrSynchronizable`). Apple requires a synchronizable item to use an accessibility class without `ThisDeviceOnly`, and to carry no access-control requirement. Apple lists Passwords and Keychain as end-to-end encrypted under standard data protection. | iCloud Keychain is off, or there is no Apple Account. **This spec found no documented way for an app to learn whether the item is syncing.** It is confirmed only when another of the person's devices reads it. |
| **Android** | The code, in Block Store, with cloud backup asked for only when `isEndToEndEncryptionAvailable()` is true. That needs Android 9 or later and a screen lock. Block Store holds up to 16 entries of 4 KB each, ample for the code. | No screen lock, or Android 8 and earlier. Block Store would then keep it for device-to-device restore only, which is no escrow against losing the phone. |

**Escrow is automatic** wherever the table says it is available, with nothing for the person to turn on (ruled by the
owner, 2026-10-27), and holds the code in §8.1's stored form, in an item named by R: a device that verifies an old
vault's erase deletes that vault's code and never a newer vault's, and a wipe deletes only the erased vault's item (the
code the log holds, and the two a pending replacement names). **A replacement of the code (§6.1) puts the new code's
item before its entry leaves the device, and deletes the old code's item once the entry has landed;** each is named by
its own R, and nothing else in escrow is touched. Where the platform syncs the item, the deletion syncs too.
**Where escrow is unavailable,** the vault starts at once, the code is shown, and the app asks calmly, never blocking,
to save and confirm it, until the person does or pairs a second device (O4, §15). **It asks only where it can tell:**
on iOS where there is no Apple Account, since nothing tells an app whether iCloud Keychain is on, and on Android where
`isEndToEndEncryptionAvailable()` is false. **A person signed in with iCloud Keychain off is not asked,** an accepted
cost (ruled by the owner, 2026-11-18): the item still holds the code on that device, shown again behind the gate below
(measured on an iPhone on 2026-12-08), and what the app publishes about the vault tells such a person to keep
the code.

**Showing or using the escrowed code,** for any act the code signs, needs biometry wherever the device has usable
biometry set up, and the passcode only on a device with none: Stolen Device Protection's rule for saved passwords, for
the same reason. **On iOS** the gate is `LAPolicy.deviceOwnerAuthenticationWithBiometrics`, with no passcode fallback;
it is the app's, because a synchronizable keychain item cannot carry an access-control requirement. **On Android** it
is `BiometricPrompt` allowing only `BIOMETRIC_STRONG`, where a Class 3 biometric is enrolled, and otherwise the device
credential, on API levels 28 and 29 as §4.1 says. **It protects what the platform protects, where and when it does:**

| | |
|---|---|
| **On iOS** | Stolen Device Protection applies away from familiar locations by default, and everywhere when the person chooses "Always". Apple: *"By default, the additional security measures of Stolen Device Protection are required only when your iPhone is away from familiar locations"* (support.apple.com/120340). Where it applies, adding Face ID or Touch ID and changing the Apple Account password both wait out a security delay behind biometry, so a passcode holder can reach the code neither through the app's gate nor through the account. |
| **On Android** | The gate holds only where a Class 3 biometric is enrolled. A Class 2 biometric, such as a common face unlock, *"cannot integrate with Keystore"* (Android, *Measure biometric unlock security*). |
| **Set up but unusable** | On iOS, biometry locked out, or turned off for this app, which reads as `biometryNotAvailable` with the hardware's type still reported: the gate refuses, with no prompt. Falling to the passcode would be the bypass it exists to stop. Unlocking with the passcode clears a lockout, and the owner can turn the switch back on. |
| **What it cannot protect** | At a familiar location under iOS's default, with the platform's theft protection off (Stolen Device Protection on iOS, Identity Check on Android), on Android without a Class 3 biometric, and on a device with no biometry, a passcode holder can reach the code, through the app or through the account. |
| **No check of enrolled biometrics is added** | Where the platform's protection does not apply, the account route is open anyway (Apple, *Apple Platform Security*, "Secure iCloud Keychain recovery"); where it applies, the platform already holds back enrolment. The check would only cost the owner the code after each re-enrolment of their own. |

## 9. Time

### 9.1 The vault service's attestation (M3)

- **Every response carries** `t`, the service's time in milliseconds since 1970-01-01T00:00:00Z, in `Aeyo-Time`, and
  `Cache-Control: no-store`. **That the service stated it, for this request,** rests on TLS 1.3, or on Oblivious HTTP's
  encapsulation where O5 adopts it, each of which binds a response to its request; **that it is fresh,** on that
  binding, on the 5-second round trip below, and on `no-store`, which keeps any cache from answering.
- **The device** measures the round trip on a monotonic clock that keeps counting during sleep: `mach_continuous_time`
  on Apple platforms, and `SystemClock.elapsedRealtime` on Android. It takes `t` as the time at the response's
  arrival, uses no response whose round trip exceeds 5 seconds, stores each attestation it uses with its monotonic
  instant, and counts elapsed time from there. Vault creation, pairing and recovery each talk to the service, so a
  device holds an attestation before its first write.
- **A monotonic instant from an earlier boot means nothing,** since both clocks restart at boot. So a device detects a
  restart before it uses a stored attestation. A device that finds one discards the stored monotonic instant, and keeps
  `t` as its attested time, with elapsed time 0, as the merge layer does after a reboot, until it holds a new one.

  | Platform | How a restart is detected |
  |---|---|
  | **Android** | It stores `Settings.Global.BOOT_COUNT` (API level 24) with the attestation, and compares it. |
  | **Apple platforms** | No boot identifier is API: `kern.bootsessionuuid` *"was never considered API"*, and iOS 18 removed it (Apple Developer Forums, thread 774658). As Apple's Developer Technical Support recommends (thread 110044), the device creates a POSIX semaphore with `sem_open(name, O_CREAT)`, named under its App Group and at most 30 bytes long (`PSEMNAMLEN`'s 31 counts the terminating NUL), only when it stores an attestation; the system removes it at restart. Before use it tests with `sem_open(name, 0)`, which creates nothing: success means the same boot, and `ENOENT`, or any other error, a restart. |

### 9.2 What version 1 trusts

A device checks the attestation for freshness, and against nothing else. The merge layer's window still bounds the
device's own wrong clock, but not a service that attests a wrong time (§2.3); a later version starts from draft 0.3's §9.

## 10. Sync

### 10.1 Upload

A device uploads each signed batch by `POST /vaults/{v}/batches`, in the order of its numbers (§5.3). **The service
decides, in this order, and in one step with storing it:**

| Step | When | Answer |
|---|---|---|
| 1 | **The device is current,** and the envelope's vault id and `d` are the path's and the requesting device's, and its version that device's kind's (§5.1). | Otherwise `403` for a device that is not current, or is not `d`, and `400` for the rest. |
| 2 | **An identical envelope is already stored.** | `201`, with that envelope's arrival sequence. |
| 3 | **`(d, n)` already holds another envelope.** | `409`, reason `2`: a clone (§10.3). A device resends only the bytes it persisted (§13.3), and step 2 answers those `201`, so its own upload never reaches this step. |
| 4 | **The header's generation is not the current one.** | `409`, reason `1`, with the head. The device applies the log, and reseals the same signed content under the current generation (§5.3). |
| 5 | **An assistant's envelope names a `latest` more than 60 seconds after the service's own time.** | `409`, reason `3`. The assistant keeps the envelope and goes on reading, and sends it again once its attested time (§9) is within 60 seconds of `latest`. |
| 6 | **Otherwise.** | It stores the envelope, with the next arrival sequence, and answers `201` with it. |

Because steps 1, 4 and 6 are one step, no upload is stored after the entry that retires its generation, or removes its
device: that is the order M1 asks for. Step 2 comes before step 4, so an upload that was stored, but whose answer was
lost across a rotation, is never resealed.

**Step 5 refuses no honest assistant.** The merge layer stamps nothing more than 60 seconds past the device's attested
time, and that time is one the service stated, and what has passed since. Two cases remain, and each costs a wait: a
monotonic clock that ran fast while the assistant was offline, for as long as it gained; and an assistant that has read
a write another device stamped ahead by a fault, until that stamp's time.

### 10.2 Fetch, applying a batch, and filling a gap

| | |
|---|---|
| **Fetching** | A device fetches by cursor, in the service's arrival order. Arrival sequences start at 1, so a device that joins fetches from `after = 0`, and folds every batch the vault holds. A device may hold one fetch waiting (§13.3), so that another device's batch answers it. **Each page carries the log's head,** and the device applies the log up to it before any batch in the page, so that it holds every generation a batch can name. |
| **Accepting** | **A device accepts a batch only if** the envelope keeps §5.1's rules and opens under the generation its header names, and its signature verifies under the P-256 key the log lists for `d`, a member in that generation. A batch under a generation the device cannot reach yet, because its log stopped at an entry it does not understand (§6.5), is held as §5.1 holds an unknown format, not refused. |
| **Applying** | It hands the batch's bytes, with `d` and `n`, to the merge layer, and records `(d, n, batch hash, prev)`. **`prev` gates nothing:** a gap never blocks applying. Whichever of `(d, n − 1)` and `(d, n)` arrives second, a `prev` of `(d, n)` other than the batch hash of `(d, n − 1)` is a clone (§10.3). A batch that fails a check is refused, and the device tells the person of a fault (§10.4). A removed device's batches are applied like any other. |
| **Filling a gap (M5)** | A device that holds no `(d, n − 1)` fetches it by `(d, n)` through `POST /vaults/{v}/batches/lookup`. An author uploads in order and the service serves in arrival order, so under version 1's service the routine stream has no gaps; the lookup serves the merge layer's own requests, and a stream cut short. |

### 10.3 Clones (M2)

A clone is two installs writing under one `d`. Hardware-bound keys cannot be carried onto another phone (§4.1), so a
clone needs a software fault, or a restore of a device onto itself that §4.1's rule fails to catch. **The service
refuses a second, different envelope at one `(d, n)`** (§10.1), so a clone surfaces at once, at the install whose upload
comes second. That install stops writing under `d`, tells the person that this device needs to pair again, and pairs as
a new device; its writes from that batch on are not in the vault. **Where a member is handed two different batches at
one `(d, n)` anyway, or a `prev` that disagrees (§10.2),** the merge layer or this layer reports it (M2), and the member
tells the person that the device appears to be running twice, names it, and, on a full device, offers to remove it.

### 10.4 What version 1 does not detect, and what the person sees

Withholding, an older state, or two histories shown to two devices go undetected: version 1 trusts the service for
order and completeness (§2.3), and detecting them is where a later version starts, from draft 0.3's §10. A clone, a
refused batch, or a broken entry (§6.5) is told to the person on the device that found it, calmly, naming the device
where one is known, without blocking the app. Detection never wipes anything, and never stops sync.

## 11. Timing across the two transports (M11, dropped)

**M11's floor is dropped (ruled by the owner, 2026-11-10).** A device syncs at the person's act: an upload follows the
capture of each act, a fetch runs when the app comes to the foreground, and while it is active the app holds one
waiting read (§13.3), which another device's batch answers; after a failed read it polls at one fixed interval. No
rule ties one transport's traffic to the other's.

What Aeyo may claim is what stays true: *"The vault service and the shared-cart relay are separate services that share no
identifier."* **Nothing about linking.** Both services see the device's network address and the time of each request, so
the operator could link them by either alone. Not doing so would be a policy, not a property.

**Oblivious HTTP (RFC 9458) is a later door.** Through a relay run by an operator other than Aeyo, the gateway *"never
sees the Client's IP address"* (RFC 9458). It changes no request byte (§13.1), so a later version adds it with no
migration. It hides the address and not the timing, and its claim would say so. The app would need a direct mode (§14).
The vault service writes no client address to disk (§3).

## 12. The horizon report (M13)

When the merge layer reports that a device can no longer write, **every affected full device shows a notice that stays
until the person acts on it,** and is never only a log line. Calmly, with the app still readable, it says that this
device cannot save changes, because one of the person's devices wrote with a date far in the future, and names that
device, from the log, when the merge layer identifies the author. It offers to **remove that device** (§6.7), or to
**start a new vault from this device's data**, since the write stays in the old vault for good; a new vault (genesis,
then pairing) needs nothing new in this protocol. An assistant's write cannot bring this about while the service keeps
true time (§10.1).

## 13. The vault service's API

What these requests show the service is §3's table, which is the published claim.

### 13.1 Transport

| | |
|---|---|
| **Channel** | HTTPS, over TLS 1.3, to the vault service's origin. If O5 adopts it, each request is instead encapsulated with Oblivious HTTP (RFC 9458) and sent through the relay. The request inside is the same in both modes. |
| **Paths and bodies** | Every path below is under `/v1`. **Path parameters** are base64url without padding: a vault id `{v}` and a mailbox id `{m}` are 22 characters, and the code's public key `{R}` is 43. **Query parameters** are decimal ASCII integers, with no sign and no leading zeros, in the order §13.3 writes them. **A target holds no percent-encoding:** every character above is sent as itself, and the service refuses a target with a `%` (`400`). **Bodies** are `application/octet-stream`: the binary structures of §5, §6 and §7, or the short lists below. A request with no body has an empty one. |
| **Headers** | A request carries these and no others, each with the same value on every install: `Host`; the four of the crate's `request::HEADERS`, `User-Agent: aeyo-vault/1`, `Accept: */*`, an empty `Accept-Language` and `Accept-Encoding: identity`; `Aeyo-Auth` where it is authenticated; `Content-Type: application/octet-stream` and `Content-Length` where it has a body; and the transport's own `Connection`, with one value, or none, on every request of one HTTP version. No cookie. Each platform adds a `User-Agent` of its own (OkHttp's names itself and its version), so the app sets it on every request. URLSession cannot omit `Accept-Language`, and an empty value says nothing. It adds `Cache-Control: no-cache` to a request whose cache policy reloads, so the app sets no cache policy and turns the cache off instead. |

### 13.2 Authenticating every request

**There is no account, password or session.** An authenticated request carries a signature by a device or by the
code:

```
Aeyo-Auth:  base64url( authoriser u8 || device id 16 || signature 64 )

signed bytes = "aeyo-vault/1 request"
    || u16(len(method)) || method
    || u16(len(target)) || target
    || vault_id || u8(authoriser) || device id || H(body)
```

- `method` is the request's method in upper-case ASCII. `target` is the request target exactly as sent, in origin
  form, `/v1/` included, with `?` and the query string where there is one; under Oblivious HTTP, the encapsulated
  request's own. `H(body)` is SHA-256 of the body's bytes, and of zero bytes when there is none.
- **Authoriser `1`, a device:** `device id` is its id, and the signature is its ECDSA P-256 `r ‖ s`, verified under
  the key the device list holds for it, low-S (§4.5). The service refuses a high-S signature, and a device that is
  not current, with the one exception of §6.4.
- **Authoriser `2`, the code:** `device id` is 16 zero bytes, and the signature is Ed25519 by R, verified by §4.5's
  rule. For `GET /recovery/…`, where the vault id is not yet known, `vault_id` is 16 zero bytes. For `POST /vaults`
  it is the genesis entry's, and the signature verifies under the R that genesis sets.

**Replay gains nothing:** a resent write is answered as the first send was (§13.3), log appends must continue the head,
and reads return what the reader could already read. So there is no server challenge, and no nonce. **Every response
carries** `Aeyo-Time`, the attested time in milliseconds since 1970-01-01T00:00:00Z as decimal ASCII, and
`Cache-Control: no-store` (§9.1).

### 13.3 Endpoints

| Method and path | Auth | Request | Response | Errors |
|---|---|---|---|---|
| `POST /vaults` | the code | a genesis entry | `201` | `409`: the vault id holds another genesis. `400`: a malformed entry, a vault id its R does not derive, or another vault holds this R. |
| `GET /vaults/{v}/log?from={i}` | a current device, or R; a removed device, up to the entry that removed it, also after an erase; after an erase, the devices that were members at the erase, and R | | `200`: entries from index `i` | `403`: no such vault, or no right to read it; to a device, a missing vault (§6.8) |
| `POST /vaults/{v}/log` | the entry's actor: a current device, or R | one entry | `201`: `u64` index | `409`, with the head: does not continue the head. `403`: the actor or its authority fails. `400`: breaks another of §6.4's rules. `410`: erased. |
| `POST /vaults/{v}/batches` | the device that is the envelope's `d` | one envelope (§5) | `201`: `u64` arrival sequence | `409`, with `u8` reason then, for reason `1`, the head: `1` the generation is not the current one, `2` `(d, n)` holds another envelope, `3` an assistant's `latest` is too far ahead (§10.1). `403`, `400`, `410`. `413`: over the size limit. |
| `GET /vaults/{v}/batches?after={seq}[&wait=30]` | a current device | | `200`: a page; with `wait`, held while it holds no news (below) | `403`, `410`. `400`: `wait` other than 30. |
| `POST /vaults/{v}/batches/lookup` | a current device | `u8` count, 1 to 64, then that many of `d` 16 `‖ u64 n`, strictly ascending by `d` then `n` | `200`: a page | `403`, `410`. `400`: not strictly ascending. |
| `GET /recovery/{R}` | R | | `200`: the 16-byte vault id | `404`. `410`, with the vault id, after an erase (§6.8). |
| `PUT /mailbox/{m}` | none | one pairing message, at most 4096 bytes (§7) | `201` | `409`: it holds another message. `404`: not open. `400`: too long. |
| `GET /mailbox/{m}` | none | | `200`: the message, on every `GET` while open. `204`: none within 30 seconds, and at once for the `GET` that opens it. | `410`: burned (§7). |
| `GET /time` | none | | `204`, with the time headers | |

**The bodies the table names:**

```
head     = u64 index || hash 32                        the log's newest entry, and H of its bytes
entries  = u32 count, then each as u32 length || the entry's bytes, in ascending index order
page     = head || u16 count, then each as u64 arrival sequence || u32 length || envelope,
           in ascending arrival sequence
```

- **A log read** returns entries from `i` onward, as many as the service puts in one response, and at least one where
  any exists. **A batch read** returns the batches whose arrival sequence is greater than `seq`, in ascending order, as
  many as the service puts in one response, at most 256, and at least one where any exists; a read with `wait`, at most
  one batch. The page's size is the service's, not a value the device chooses. **An empty page ends a read;** a short
  one does not. **A lookup** returns the envelope stored at each `(d, n)` it names, as many as the service puts in one
  response and at least one where any is stored, and nothing for one the service lacks: a device that receives some asks
  again for the rest.
- **What a device names.** Each value a device names is the one its state fixes, so that none is a choice:
  - a batch read names the device's **fetch position**, the last arrival sequence of the pages it has applied, or 0
    before any; a read whose page it could not apply yet (its head is past the device's log) is sent again as it was;
  - a log read's `from` is one past the highest index the device holds, or 0 where it holds none;
  - a lookup names only `(d, n)` the device does not hold, each `n` at most the highest it has received from `d`.

  The service cannot check these, and a capture can (§14).
- **A batch read may wait:** with `wait=30`, a read by a device that finds no batch after `seq` stored by another device
  is held until another device stores one in this vault or 30 seconds pass, and then answers the page as it stands,
  which may hold its own device's batch: the same body, the head read with it. A read with such a batch after `seq`, a
  read without `wait`, and a reader that may not read (`403`, `410`) are answered at once. The target is signed with `wait` in it (§13.2).
- **The head in a page is read with the page,** in one step, so the log up to that head holds every entry that landed
  before any batch in the page. **`409` with the head** has the `head` structure in its body.

**The service guarantees** §6.4's rules and their one-step landing, §10.1's order, and a unique R, so a lookup finds
exactly one vault. **It accepts every envelope up to 16 MiB, an assistant's up to 1 MiB,** and answers a longer one of an assistant's `413`;
above 16 MiB, its limit and rate limits are operational. A device writes no envelope over 16 MiB, and an assistant none
over 1 MiB: that act stays unsynced, and the person is told, as of a refused batch (§10.4).
**It may also refuse a batch with `413` once the vault's stored batches would pass a limit it sets for one vault,** so
one vault cannot fill the storage every vault shares; a device treats that as any refused batch: **the batch stays
queued and the person is told, but a refused upload never stops the device receiving.** A tick that finds its next batch
refused goes on to fetch and apply what the other devices wrote, and reports the refusal at its end. The stalled uploads
are the accepted cost of an over-quota vault; a stalled fetch never was. **It holds all the assistants a vault has had,
removed ones included, to one smaller limit together,** counted over the batches they have stored, and answers `413`
past it in the same way. So no number of them can use up the space the person's devices need. An assistant's refused
batch stays queued, and it goes on reading; since nothing is pruned, no assistant writes in that vault again, a new one
included. A `409` is not a refusal in this sense: §10.1 and §10.3 say what follows it.

**A `5xx`, or a response without `Aeyo-Time`, is no answer,** whatever its status: every response of the service carries the
time (§9.1), so something in front of the service sent that one, such as a proxy's block page. The device waits and sends
again. Taken as the service's, a stray `200` would count a batch as stored that reached no one.

**A write whose answer is lost.** A genesis, a log entry, an envelope and a pairing message are writes. A device
persists each write's bytes before the first send, and keeps them until the write is answered or found. After no answer
it resends exactly those bytes, and the service answers a byte-identical resend as it answered the first: `201`, with
the original index or arrival sequence, unless its sender can no longer authenticate: a self-removal's, whose device is
no longer current, gets `403`. After any refusal of a send that got no answer, the device looks for its bytes, by hash,
in the log; found, it landed. An envelope needs no search, since step 2 of §10.1 answers a resend of stored bytes `201`.
Arrival sequences are per vault.

## 14. Check it yourself

Anyone can check, without the app's source code, that what their device sends to the vault service is ciphertext plus
only what §3 lists. The check is in `CHECK.md`, beside this file. It binds the app to four rules:
- **The app MUST NOT pin certificates for the vault service's origin.**
- **On Android it MUST trust user-added certificate authorities for that origin,** since API 24 it is not the default.
- **On iOS it MUST declare local network use** (`NSLocalNetworkUsageDescription`). Without that permission a request goes
  past a proxy on the person's own network, directly and with no error, so the check would see nothing.
- **Under O5(b), the app MUST offer a setting that sends vault requests directly over TLS, not through Oblivious HTTP.**

Their cost: someone who gets a person to install a certificate authority can read their vault traffic: ciphertext.

## 15. Decisions

**Ruled by the owner:** O2 (a), O3 (a) and O4 (b) on 2026-10-26; O1 (a), and automatic escrow, on 2026-10-27. On
2026-10-28: version 1's scope, under which the service is trusted for availability, order and time, confidentiality
holds against it, and the publication says why it sees each thing (§3); the escrowed code's biometry gate, claimed as
the platform's own protection where and when it applies, with no enrolment check (§8.4); and that a device that verifies
its removal keeps its copy read-only, and offers to delete it (§6.7). On 2026-10-29: O5 (a), with no client address
written to disk (§3, §11), and the Apache License 2.0 for this repo. On 2026-11-10: O5's floor is dropped, so the vault
syncs at the act (§11). On 2026-11-16: the waiting read (§11, §13.3). On 2026-11-18, after the AI review `SECURITY.md`
lists: the pairing check, and the QR code as a link (§7); and O4's ask, only where the app can tell escrow is
unavailable (§8.4). On 2026-12-08: this spec promises no audit, and `SECURITY.md` lists the audits Aeyo knows of, how
one is listed, how to review the code with an AI, and the range for testing. On 2026-12-28: O6, that an assistant reads
the vault's whole history, and that a vault without one keeps its format (§6.2, §6.9).

**How version 1 bears on them.** O1: every erase keeps the log as the tombstone, so every device can verify it (§6.8).
O2: only the code's entry sets code keys, each new key proves itself, and no removal stops the code's entry (§6.2,
§6.4). O3: a removed device verifies its removal from the clear part, then stops syncing and keeps its copy read-only
(§6.7).

| | Decision | Options | Recommended | Why |
|---|---|---|---|---|
| **O1** | How final a member's erase is (§6.8) | (a) final at once; (b) the service keeps the ciphertext N days, and the code alone can undo the erase; (c) the other devices wipe after N days, or at once on their own owner's confirmation | **(a)**, ruled | A wait guards one route to a loss a passcode holder can reach by others: the thief's ordinary writes stand, and removing the person's other devices reaches the same loss. Platforms do no more for their own apps' data. (b) costs a disclosure, and (c) a pending state on every device. |
| **O2** | Replacing a lost code (§6.1) | (a) only the code; (b) a member, after a delay the old code can cancel; (c) a member, at once | **(a)**, ruled | Only (a) keeps the code the root against every device: (c) lets a passcode holder take the vault for good, and (b) brings back the race the root exists to end. A person who lost the code and has no escrow keeps using the vault without recovery, and can start a new vault. |
| **O3** | Who may remove whom (§6.1) | (a) any member, and the code; (b) only the code | **(a)**, ruled | A lost phone is removed from any remaining device, at once. The code already bounds (a), and (b)'s protection disappears wherever a thief can reach the escrow. |
| **O4** | What happens where escrow is unavailable (§8.4) | (a) a gate: the vault does not start until the person types a group of the code back; (b) no gate, and a calm ask until the code is confirmed or a second device pairs; (c) no gate, and no ask | **(b)**, ruled | Total loss needs every device lost and no code. "On by default" rules out a gate, and silence leaves the one exposed person unwarned. |
| **O5** | The timing remedy, and the public claim it supports (§11) | (a) the floor; (b) the floor plus Oblivious HTTP through an independent relay; (c) (b) plus cover traffic | **(a)**, ruled; its floor dropped 2026-11-10 | (b) changes no content claim and concedes timing at Aeyo's scale. It adds an operator who must not collude, and changes no request byte, so a later version adds it with no migration. The floor cost every edit minutes, for a claim that never reached linking. |
| **O6** | What an assistant may do (§6.9) | (a) a fixed part of what a device can do, and the rest is refused; (b) as (a), with some acts allowed once the person agrees on another device; (c) all a full device can | **(a)**, ruled | (c) puts erase and removal behind no owner's gate, on a machine that may run anyone's words. Nothing on that machine can prove the person agreed, so (b) is a request that waits for a full device: a mechanism of its own, which a later version can add. |

## References

- Albertini, Duong, Gueron, Kölbl, Luykx, Schmieg. *How to Abuse and Fix Authenticated Encryption Without Key
  Commitment.* USENIX Security 2022, §3.4.
- Android Developers: `BiometricPrompt`, `BiometricPrompt.PromptInfo.Builder.setAllowedAuthenticators`,
  `BIOMETRIC_STRONG`, `KeyguardManager.createConfirmDeviceCredentialIntent`, `Settings.Global.BOOT_COUNT`,
  `SystemClock.elapsedRealtime`, *Network security configuration*, Block Store. source.android.com: *Measure biometric
  unlock security*. android.com: *Android theft protection*.
- Apple Developer Documentation: *Protecting keys with the Secure Enclave*, `LAPolicy.deviceOwnerAuthentication`,
  `LAPolicy.deviceOwnerAuthenticationWithBiometrics`, `kSecAttrSynchronizable`, `mach_continuous_time`,
  `URLSessionConfiguration.httpAdditionalHeaders`. Apple support: *About Stolen Device Protection for iPhone* (120340),
  *iCloud data security overview* (102651). *Apple Platform Security*, "Secure iCloud Keychain recovery". Apple
  Developer Forums, threads 774658 and 110044.
- Crockford, *Base32*. draft-irtf-cfrg-xchacha-03, expired. FIPS 186-5. Keybase, *Per-user keys*. libsodium 1.0.18 to
  1.0.22, and 1.0.18's `has_small_order`. NIST SP 800-38D. Nikitin et al., *Reducing Metadata Leakage from Encrypted
  Files and Communication with PURBs*, PETS 2019 (Padmé). SEC 1: *Elliptic Curve Cryptography*, version 2.0, §2.3.4.
- RFC 2119 and RFC 8174 (key words); RFC 4648 §5 (base64url); RFC 5869 (HKDF); RFC 7748 §5 (X25519); RFC 8032 §5.1.3,
  §5.1.5, §5.1.7 (EdDSA); RFC 8439 (ChaCha20-Poly1305); RFC 9180 §5.1, §5.1.2, §7, §7.1.3, §9.2.3, Appendix A (HPKE);
  RFC 9458 §2.1 (Oblivious HTTP).
- OkHttp, `BridgeInterceptor`. `ring` 0.17 documentation (docs.rs); RustCrypto `p256` 0.14 and `elliptic-curve`
  documentation; `rust-hpke` (`hpke` 0.15.1) and `hpke-rs` (0.8.0) documentation and READMEs.
