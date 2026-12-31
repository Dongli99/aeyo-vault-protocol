# Aeyo cart vault protocol: format 2

*A draft; no released build writes a format-2 vault.*

The log and envelope of a **cart vault**: a shared cart, end-to-end encrypted, whose members are accounts. It is written
against `SPEC.md`, version 1, the private vault's protocol: "`SPEC.md` §n" cites it, and a bare "§" is this file.

**Members can let their assistants (`SPEC.md` §6.9) into a cart, and only all together** (§7.10). The entries that say
so are version 3 (§6.1). A cart where nobody has said yes holds none, and is format 2 as the rest of this file has it.

## 0. Reading this spec

Notation, key words and base64url are as `SPEC.md` §0. Every label starts `"aeyo-cart/2 "`, so no format 1 input is a
format 2 input.

| Term | Meaning |
|---|---|
| **account** | A private vault (format 1), holding one **root** and, per cart, one **join value** `j` (§4.2). |
| **membership** | One account's seat in one cart vault. Its id is fixed for life; only a re-key changes its keys. |
| **invite** | A pending member: a key with a slot in every generation from its invite entry until it dies. |
| **lane** | One device's writer sequence within one membership: a 16-byte id, its batches numbered from 1. |
| **seat** | A membership or a live invite. |
| **answer** | What a membership says of assistants in this cart: yes, or none. One yes covers every member's assistants, later ones included (§7.10). |
| **open** | A cart that takes assistants: every membership's answer is yes, and twice its memberships plus its seated invites, expired ones included, is at most 32. So it has 16 members at most. It is derived from the log, never written. |
| **assistants' id** | What the log, an envelope and a request call one membership's assistants, all of them together (§4.3), as its full devices are together the membership. |
| **per-cart state** | What one device keeps for one cart: its keys, lane, log and records, outside every backup, as `SPEC.md` §4.1's device state. **In §3, §4 and §7 a device of the account is a full device,** unless the text names an assistant. |
| **the relay** | Aeyo's shared-cart relay. A cart it holds can cross into a cart vault once (the **crossover**, §7.3). |

## 1. Format 2 and version 1

### 1.1 What it keeps, and what it changes

| `SPEC.md` | In format 2 |
|---|---|
| §0, §9, §11, §12, §14 | Kept. M3, M4, M8, M10, M11 and M13 are met as in version 1. M14 is K10. |
| §1.1, M1, M2 | **Changed.** The merge layer's author id is the **lane**; a batch authenticates as a membership; clones surface by membership id and lane tag (§5.3). |
| M5, M9 | M5 relaxed, as in version 1; **M9 met in part:** a gap fetch names a membership and a lane tag. |
| M6, M12 | **Changed:** a snapshot at each invite, and after a failed check, carrying which batches are applied (§5.4). Nothing is pruned. |
| M7 | **Changed:** no code; the erase is the last leave; **nothing wipes** (§7.8). |
| §2, §3, §6 | **Replaced** (§2, §6, §7). Kept: the hash chain, commitments, previous secrets, slots, fresh entries. |
| §4 | **Device keys are not used;** the owner-authentication gate (`SPEC.md` §4.1) is kept, and so are `SPEC.md` §4.2 to §4.6, with format 2's labels. |
| §5 | **Changed** layouts; `SPEC.md` §5.3 is kept, except that a batch is signed each time it is sealed (§5.2); `SPEC.md` §5.4 is kept, F = 4096. |
| §7, §8 | **Not used:** the join replaces pairing; the private vault's recovery code is the recovery. |
| §10, §13 | **Changed** for lane tags, the floor, the range rule, the waiting read and a removed reader's head (§8, §9); `SPEC.md` §13.1 is kept, under `/v2`. |
| §15 | Not reopened: O1 holds for the one erase, O2 to O4 concern the code, O5 holds. |

### 1.2 What format 2 needs of the merge layer

As `SPEC.md` §1.2 states what version 1 meets, this states what format 2 needs from the closed layer that merges a
cart's contents. The bytes a batch carries stay opaque to the sealing layer.

| | The merge layer must |
|---|---|
| **K1** | **Take the lane as a batch's author.** A batch's author is its 16-byte lane (§5.3) and its number `n`, from 1, contiguous. The merge layer refuses a batch whose own copy of them differs from the envelope's. A snapshot part carries no author of its own, since its operations are no one's act (K3), so this refusal applies to the batches the merge layer authors. |
| **K2** | **Merge by content.** Folding is a join: the same operations, in any order and any number of times, give the same state. So a device that takes a new lane keeps its state, and a snapshot folds over batches already applied. What a snapshot holds beyond the truth cannot be taken out again. |
| **K3** | **Write its state as a snapshot** (§5.4): every create and every tombstone; whole, the state of every object not deleted, and of every object that crossed out, with its cascade. It MUST drop all group state that compaction may drop. A reader counts no operation of a snapshot as anyone's act. **Its coverage is not the merge layer's:** the sealing side writes it from K5's records. |
| **K4** | **Say what a tombstone is.** A **crossing** is an object that leaves the cart for another, with its children (its cascade); neither a delete nor a check-off is one. A create carries no user text. |
| **K5** | **Nothing here: K5 is the sealing side's.** The device that opens batches records what it has applied: per lane, the applied batch numbers as ranges, and the hash of the batch at the highest of them, the tip (§5.4); and each applied batch's arrival sequence. The merge layer keeps no second copy. |
| **K6** | **Rebuild in scratch state,** from an earlier snapshot and the batches after it, what a later snapshot should hold, and say whether that snapshot agrees with it. |
| **K7** | **Say when it holds a batch it cannot fold.** |
| **K8** | **Copy a cart's content** into a private cart whose ids derive from the vault id and the membership id, so that a leave's and a removal's copies, on any device of the account, are one; and copy a private cart into a cart vault, as its first batch. **In an account whose vault has an upper secret, the ids of the items a copy writes, either way, also take the copy key** (`SPEC.md` §4.2), so that no assistant can write at one before the copy does. |
| **K9** | **Carry each member's display name** as an object of the cart, which can be deleted. The log holds no name. A crossover invite's person, who has not crossed yet, is named at the invite's id, by the member who drew the invites. **It also carries the names of the member's assistants,** in the order their private log added them, written by that member's full devices alone, an empty list where there is none (§7.10). |
| **K10** | **Do for assistants what `SPEC.md` M14 says,** in K6's scratch state too. The sealing side says of each batch whether its author is an assistants' id, and hands over the time it names (§5.1). A snapshot keeps the mark on every operation that has one. |

## 2. Threat model: what changes against `SPEC.md` §2

### 2.1 What is protected

1. **Content:** every batch. The log holds no name (names are objects the batches carry, K9).
2. **Control:** only a current membership changes the membership, behind owner authentication (save as §6.1 says). An
   assistant changes nothing, and works only while every member has said yes.
   **Nothing outranks a membership,** and none erases the cart while another remains. **A link is a key to that control
   too:** whoever joins by it is a membership, and can do what one can.
3. **Authenticity:** a batch applies only under its membership's key for its generation.
4. **Unlinkability, to anyone but Aeyo:** a cart shares no identifier with its members' private vaults or the relay. The
   operator links them all the same, by traffic (§2.3) and at the crossover (§2.2).

### 2.2 Who is trusted for what, where it differs from `SPEC.md` §2.2

| Party | What changes |
|---|---|
| **A member (an account)** | Writes only as itself; may admit, remove anyone, or leave. **The service sends it only its range** (§8), but its keys walk back to genesis (`SPEC.md` §4.2): *doesn't send*, never *can't read*. |
| **An invite holder** | Reads the log and appends one join; is served no batch. **Joined, it is a member, and can do what a member can, removing every other member included.** As a member's modified code could in any entry, its join can hold slots, or a previous secret, that no member can open: that ends the cart for every member (§6.5). **With the operator's ciphertext it reads every batch written before the invite died, at any later time: a link is a key.** Accepted. |
| **A device removed from its account** | **New.** Holds the membership key until each cart's re-key lands (§7.6). Honest code sends a cart nothing once its account removes it (§7.1). Modified code can act as the account until then, and get ahead of the re-key (§12, limit 1). After it, the old key reads the log up to that re-key (§9.2). **With the recovery code (`SPEC.md` §8.4) it also derives every root the account has, and so every re-keyed membership key, until the code is replaced** (§4.3). With a dishonest service it can show a new install of the account a forked log, since its own-key anchor (§6.5) accepts a key under any root the account has had, as `SPEC.md` §2.3 accepts a removal hidden with a removed device's help. With crossover secrets (§7.3) it can take an unredeemed seat, loudly. |
| **A stolen device, unlocked, with its passcode** | As `SPEC.md` §2.2, less the code: it can remove every other membership, **and nothing undoes that;** the removed keep copies and can share anew; no record a device had synced is lost. **Where its thief reaches the recovery code (`SPEC.md` §8.4), removing the device does not end it:** the code derives every root until it is replaced (§4.3). |
| **A member's assistant,** whatever code it runs | **New.** With an honest service it reads and writes only while the cart is open: it reads what its membership reads, its whole range, and writes items and purchases, marked (K10), never as the member. It signs no entry and no snapshot. What it read, and the secrets it held, stay with it: *doesn't send*, never *can't read*. **Once it is removed from its account,** it keeps its key to an open cart until that cart's re-key lands (§7.6), as a removed device does. It also derives the account's roots from before the first upper secret (`SPEC.md` §4.2), so it can read, as the member could, a cart the account left before then, up to the day it left. **And whenever its member leaves a cart or is removed, the copy they keep (K8) is in their private vault, where it reads all of it, whatever the other members answered.** |
| **Malware that extracts a membership key** | **New: the key is software** (§4.3). It writes as the member until the account removes the infected device, which re-keys. |
| **The relay operator, at the crossover** | **The crossover trusts Aeyo, once, to introduce the members.** An active operator can serve crossers a mark naming a vault it founded, and stay a hidden member: the anchor shows only that a log matches the mark. A passive one with a crossover secret silently reads until that invite dies. **The crossover also links each relay id to its membership** for the operator, **for good**. A later screen comparing key fingerprints needs no format change. Links and QR codes, sent outside Aeyo, lack the gap; a link opened in a browser meets the next row. |
| **The link page's operator** | **Serves the page a link opens in a browser,** whose script can read the fragment, `s` included (§7.4). An honest page sends nothing; a hostile one can send `s` from each link opened in a browser, one person at a time, and no app build can single that out. With the operator's ciphertext, that reads as an invite holder does (above). |

**Outside the model (`SPEC.md` §2.4):** a member's modified code.

### 2.3 What the service sees

**Published limits:** *the crossover trusts Aeyo, once, to introduce the members* (§2.2), and a link is a key.

| It sees | Why | For how long |
|---|---|---|
| The vault id | Names the cart; derived from the founding key (§4.4). | Life and tombstone |
| Each membership's id and floor, **every public key it has had** with the index of each re-key, and each entry's clear part | Authenticate; check entries; enforce the range rule. | Life |
| Each membership's answer on assistants, and a public key pair with every yes | To refuse assistants while one member has not said yes. The keys come with every yes, so they do not say whether that member has an assistant; its requests here do. | Life |
| Each invite's id, keys, kind, `not_after`, `uses`, floor, snapshot hash, and death | Authorise the joiner; check the drop rules. | Life |
| Which membership made each request, or that its assistants did, and when | To authorise it, and to hold assistants to their share of the space (§9.3). | Each request |
| **Which private vault, and which device by its version-1 id, each membership's requests come from** | §7.1 pairs every cart request with a private-vault request to the same service (`SPEC.md` §13.2). | Each request |
| In each assistant's batch, the latest time its operations are stamped with | As `SPEC.md` §3. | Until erased |
| Each batch's membership, generation, **lane tag**, arrival sequence, size class | Author check; stale generation; clone refusal and gap fill (§5.3). | Until erased |
| Random values, address, time, headers | As `SPEC.md` §3. | As `SPEC.md` §3 |

**It never sees** (given an honest crossover, §2.2)**:** content, lanes or batch numbers, a generation secret, a root, a
join value, or an invite secret (but the crossover's, accepted).

**What still shows a device, accepted:** a re-key (a device removed or the code replaced, at one moment in all its
account's carts); two devices of one account racing one join or genesis (§7.9); and traffic (`SPEC.md` §11): two waiting
reads at once, two read cursors or two addresses under one key. No cart request names a device; the private-vault
request paired with it does (§7.1).

## 3. Keys: where each lives

| Key | From | Lives |
|---|---|---|
| **Account root** | The private-vault log (§4.3) | Derived on each device of the account |
| **Assistant root** | The private-vault log (§4.3) | Derived on each device of the account, assistants included, whether it has one or not |
| **Join value `j`,** 32 bytes | §4.2 | The private vault, before the cart's first write |
| **Membership keys,** Ed25519 and X25519 | Root and `j` (§4.3) | Each device of the account, in software, in the per-cart state |
| **Assistants' keys,** Ed25519 and X25519 | The assistant root and `j` (§4.3) | As the membership keys, on the account's assistants too |
| **Invite secret `s`,** 32 bytes, and its keys | CSPRNG; §4.4 | The link or QR code, or the relay's mark; the writing device's per-cart state (§7.3); a crossover's also in the private vault; never a cart's log |
| **Generation secret `G_g`** | CSPRNG, fresh per entry (`SPEC.md` §4.2) | Slots; members' state |
| **Lane,** 16 bytes | CSPRNG | The device's per-cart state; on the wire only inside the seal |

## 4. Derivations

### 4.1 Common

`SPEC.md` §0's functions. `DeriveKeyPair` is RFC 9180 §7.1.3 with `SPEC.md` §4.4's suite. An Ed25519 key pair is made from
a 32-byte seed by RFC 8032 §5.1.5. Every input carries 256 bits, so no deviation like `SPEC.md` §8.2's is taken.

### 4.2 The join value

```
j = HKDF(salt = "aeyo-cart/2 join value", IKM = account_root, info = context, L = 32)

context = "share"   || private cart id (16)     at a share
        = "invite"  || invite id (16)           at a join
        = "relay"   || relay cart id             at the crossover
```

The relay cart id is the id as the relay holds it, its ASCII text (a lower-case UUID, 36 characters), not the 16 bytes
the text encodes. `"share"`, `"invite"` and `"relay"` are the ASCII words, with no terminator.

`j` is computed once, with the root current then, stored, and fixed for the membership's life. A share's `j` is derived
from the private cart id, so two devices of one account creating one cart derive one `j`, one founding key and one vault
id (§7.9); it is still fresh per membership, since a private cart is shared once.

### 4.3 The account root, and the membership's keys

```
account_root = HKDF-Expand(PRK, "aeyo-cart/2 account root" || u32(g*), 32)

PRK_m      = HKDF-Extract(salt = j, IKM = root_e)          root_e: the account root now
sign_seed  = HKDF-Expand(PRK_m, "aeyo-cart/2 member signing", 32)  → Ed25519 key pair
hpke_ikm   = HKDF-Expand(PRK_m, "aeyo-cart/2 member hpke", 32)     → DeriveKeyPair → X25519 key pair
member id  = first 16 bytes of H("aeyo-cart/2 member id" || vault_id || first signing public key)
```

`g*` is the generation started by the private log's **latest root entry**, and `PRK` is the private vault's `UPRK_g*`
where that generation has an upper secret, else its `PRK_g*` (`SPEC.md` §4.2). A root entry is:

1. genesis; or
2. a change entry that removes at least one device **or sets new code keys,** and whose actor, a member **or the code**,
   is not among the removed; or
3. after a self-removal (`SPEC.md` §6.7 step 5), the first later change entry that is not itself a self-removal; or
4. the private log's first entry of version 3 (`SPEC.md` §6.2), unless it is a self-removal, which 3 covers.

A **self-removal** is a change entry whose actor is a device among those it removes. Every device of the account derives
the root (`SPEC.md` §4.2), but an assistant, which is given no upper secret. A removed device never derives the next:
rule 2 gives it no slot, and rule 3 skips the generation it wrote. **Nor does a replaced code:** every entry of the
private vault has a slot for the code then current, so a holder of the code, a removed device with it in escrow
included, derives each root until the code is replaced. The replacing entry wraps its secret to the new code alone, and
is a root entry, so the old code derives none from it on.

**Every membership key rotates with the root,** by a re-key (§7.6). The id is fixed by the **first** key, so a re-key
reads as succession. A device keeps each root its account has had, to recognise older keys in a cart's log.

**A membership's assistants** have keys of their own, which every device of the account derives, and one id, which the
membership's id fixes and no re-key changes:

```
assistant_root = HKDF-Expand(PRK_g*, "aeyo-cart/2 assistant root" || u32(g*), 32)     PRK_g*: never UPRK_g*

PRK_a          = HKDF-Extract(salt = j, IKM = assistant_root)
sign_seed      = HKDF-Expand(PRK_a, "aeyo-cart/2 assistant signing", 32)  → Ed25519 key pair
hpke_ikm       = HKDF-Expand(PRK_a, "aeyo-cart/2 assistant hpke", 32)     → DeriveKeyPair → X25519 key pair
assistants' id = first 16 bytes of H("aeyo-cart/2 assistants id" || vault_id || member id)
```

`PRK_g*` is `SPEC.md` §4.2's, from `G_g*`, which every device holds, so an account whose vault has no upper secret
derives them too. **A yes always lists them, from the root its membership's own keys in that entry come from,** so a yes
says nothing of whether the account has an assistant, and adding the first one, or another, changes nothing in a cart's
log. All of an account's assistants share them.

### 4.4 Invites, and the vault id

```
PRK_i      = HKDF-Extract(salt = "aeyo-cart/2 invite", IKM = s)
sign_seed  = HKDF-Expand(PRK_i, "aeyo-cart/2 invite signing", 32)  → Ed25519 key pair
hpke_ikm   = HKDF-Expand(PRK_i, "aeyo-cart/2 invite hpke", 32)     → DeriveKeyPair → X25519 key pair
invite id  = first 16 bytes of H("aeyo-cart/2 invite id" || vault_id || invite signing public key)
vault id   = first 16 bytes of H("aeyo-cart/2 vault id" || founding membership's first signing public key)
```

### 4.5 Generations, objects and lane tags

`SPEC.md` §4.2 and §4.3 hold, with salt `vault_id` and these labels:

```
PRK_g        = HKDF-Extract(salt = vault_id, IKM = G_g)
batch_root_g = HKDF-Expand(PRK_g, "aeyo-cart/2 batch"      || u32(g), 32)
log_root_g   = HKDF-Expand(PRK_g, "aeyo-cart/2 log"        || u32(g), 32)
commit_g     = HKDF-Expand(PRK_g, "aeyo-cart/2 commitment" || u32(g), 32)
K_obj        = HKDF(salt = r, IKM = batch_root_g, info = "aeyo-cart/2 object key", L = 32)
```

The sealed previous secret's key is `HKDF-Expand(log_root, "aeyo-cart/2 log previous secret", 32)`, and a slot's HPKE
`info` starts `"aeyo-cart/2 slot"` (§6.3). Then:

```
tag = first 16 bytes of H("aeyo-cart/2 lane tag" || vault_id || lane || u64(n))
```

A sealed 128-bit lane cannot be guessed: the tag needs no key. **A cart has no upper secret:** `SPEC.md` §4.2's and
§6.3's `G` is what every generation starts from and every slot holds, in version 3 too.

## 5. The sealed batch envelope

### 5.1 Layout

```
envelope = clear header (86) || ChaCha20-Poly1305 ciphertext of the padded inner plaintext || tag (16)
```

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | format version, `2` |
| 1 | 1 | object kind, `1`, a batch |
| 2 | 16 | vault id |
| 18 | 4 | generation, `u32` |
| 22 | 16 | membership id of the author; the assistants' id (§4.3) where an assistant is the author |
| 38 | 16 | lane tag (§4.5) |
| 54 | 32 | `r` (`SPEC.md` §4.3) |

**An assistant's envelope is version 3,** and its clear header is 92 bytes: `latest`, 6 bytes at offset 86, is `SPEC.md`
§5.1's. A membership's is version 2. All else, the inner plaintext's version included, is alike in both.

**The inner plaintext,** in order:

| Field | Size | Meaning |
|---|---|---|
| inner version | 1 | `2` |
| inner kind | 1 | `1` a batch; `2` a **snapshot part** (§5.4) |
| lane | 16 | the author's lane |
| `n` | 8 | `u64`, from 1, per lane |
| `prev` | 32 | batch hash of `(lane, n − 1)`; zeros when `n = 1` |
| payload length | 4 | `u32` |
| payload | variable | the merge layer's batch |
| `part`, `parts` | 2 + 2 | snapshot part only (§5.4) |
| coverage | variable | the last snapshot part only (§5.4) |
| signature | 64 | Ed25519 by the membership's key for the header's generation |
| padding | variable | zeros to the size class (`SPEC.md` §5.4) |

`SPEC.md` §5.1's hold-and-refuse rules apply to this layout. Added: **a member MUST refuse** an envelope whose lane tag is
not its `(lane, n)`'s, whose lane it has seen under another membership, or whose `n` is 1 with a `prev` that is not zeros.

**Below, a batch's "membership id" is that header field,** in `M`, a lookup, a coverage and the service's checks alike.
So an assistant's lane stands under the assistants' id, a clone is refused there, and no assistant can take the next
place in the lane of one of its person's full devices. **A member also refuses** a snapshot part under an assistants'
id, and an envelope whose version is not its author's: 3 under an assistants' id, 2 under a membership's.

**An assistant's lane says whose it is:** in an envelope of version 3 the lane's first 8 bytes MUST be the first 8 bytes
of the envelope's assistants' id. A member refuses any other as a lane under another membership, before it asks what it
has seen. So every reader gives one verdict on an assistant's batch in a person's lane, and a joiner, which has seen none
of the lanes its snapshot covers (§5.4), folds nothing the others refused. A person's lane is held to no such rule: 16
drawn bytes begin with an assistants' id's 8 once in 2^64.

### 5.2 What is signed

```
M          = "aeyo-cart/2 batch" || vault_id || membership id || (inner plaintext from inner version up to the signature)
signature  = Ed25519(membership signing key, M)
batch hash = H(M)
```

**In an assistant's batch, `latest` stands in `M` after the membership id,** as the header's 6 bytes, and the label is
the same. An assistants' key signs only that form, and a membership's never does.

A writer fixes content, lane and `n` when it writes, and MUST NOT put two contents at one `(lane, n)`. **It signs each
time it seals,** with the key current at that generation, so a queued batch survives a re-key. `M` carries no generation
or signature, so the batch hash and tag survive a reseal and a re-key. Resealing is otherwise `SPEC.md` §5.3's. **A
member accepts a batch only if** its signature verifies (`SPEC.md` §4.5) under the key the log lists for that membership
in the header's generation. **For an assistants' id,** that is the assistants' key listed after the entry that started
the generation, if the cart was open after that entry, and otherwise there is none.

### 5.3 Lanes and lane tags

- **A lane is drawn** from the CSPRNG at a device's first write under a membership, and kept in the cart's state. **An
  assistant draws only the last 8 bytes,** after its assistants' id's first 8 (§5.1). A rejoin, a new install, or state
  found without its keys or the reverse (`SPEC.md` §4.1) draws a new one. It continues across re-keys; `n` runs from 1,
  contiguous, chained by `prev` (`SPEC.md` §5.3).
- **A clone at upload:** two installs under one lane meet one `(membership id, tag)`; the service refuses the second,
  different envelope (`409` reason 2), and that install draws a new lane and keeps its state (K2). A resend of stored
  bytes gets `201`. **An assistant does not keep it:** what it has queued is stamped as the old lane's, which K10
  refuses in another. It drops the cart's state with its queue, and takes the cart up again (§7.10).
- **A clone at a member** (two batches at one `(lane, n)`, or a disagreeing `prev`) is reported as `SPEC.md` §10.3, naming
  the member (*a device of this person's account appears to be running twice*), not the device.
- **Withholding** is undetected (`SPEC.md` §10.4); **a gap** is filled by a lookup by `(membership id, tag)` (§9.3). A
  lookup asks for the members' missing batches before their assistants', whose lanes may hold gaps that never fill.

### 5.4 The snapshot mark, and coverage

A snapshot is the merge layer's state, written as K3 says. It is one or more **parts** in its writer's lane at consecutive
`n`, each an ordinary batch of operations with inner kind `2`; `part` runs from 1 to `parts` (`u16` each). The last part
carries the **coverage,** inside `M`:

| Field | Size | Meaning |
|---|---|---|
| lane count | 4 | `u32` |
| each lane | 66 + 16k | membership id 16; lane 16; tip batch hash 32; range count `k`, `u16`, at least 1; `k` ranges of applied numbers, each `u64` first and `u64` last, with 1 ≤ first ≤ last |

Records ascend strictly by `(membership id, lane)`; ranges ascend, neither overlapping nor touching. **Each lane is
listed once:** a lane belongs to one membership (§5.1), so no lane appears under two membership ids. The lane count may
be 0. A record holds a range because its writer has applied a batch of its lane, which the tip hash needs. **A reader
refuses** a part outside 1 to `parts`, and every break of these rules. The membership beside each lane lets a joiner
attribute what it reads to the member who wrote it, before its invite too. The list names no batch that was left
unapplied, so a device holding a batch it cannot fold writes no snapshot.

**A snapshot may be taken over a hole,** a batch of a lane the device holds later batches of and not that one: once the
device has asked for it by a lookup in this run (§9.3), the ranges say what it lacks, and the snapshot goes. A batch
held for an inner version this device cannot read still blocks it (§7.3). **An assistant's never does:** a batch under
an assistants' id that is held, or that the merge layer cannot fold (K7), and the hole it leaves in its lane, block no
snapshot, no invite (§7.3) and no check (§7.5). The coverage leaves it out, and its number is not recorded, so a build
that reads it applies it later. **A reader keeps ranges as ranges:** it
merges them, never counts the numbers in them out, and its arithmetic on `last` saturates, so a range to `2^64 - 1`
costs it nothing. **A covered `(lane, n)` is not skipped when it arrives:** it is applied and folded like any batch,
since folding twice is harmless (K2); only the tip's check stands. **A lane is its coverage's:** where a reader takes a
coverage, rows it holds of a covered lane under another membership are dropped in that commit.

**The tip is the batch hash of the lane's highest applied number,** the last range's `last`; a hole below it does not
change it. It is the one number a reader can check from: the lane's next batch names that hash in `prev`, and a second
batch at that number would differ from it, while the end of an earlier range would leave the next batch unchecked. **A
reader that meets batch `last + 1` of a covered lane checks its `prev` against the tip;** a disagreement is a clone at a
member (§5.3). The batches beside a hole stay unchecked until the reader holds them.

## 6. The membership log

### 6.1 Entries, and who may write each

| Kind | Code | Actor, and its signature | Owner auth | What it does |
|---|---|---|---|---|
| **genesis** | 1 | the founding membership | the share's; none at the crossover | Index 0: one membership, floor 0, generation 1. May carry a yes. |
| **invite** | 2 | a current membership | yes; none at the crossover | Adds one invite. |
| **join** | 3 | the invite; proof by the new membership | the joiner's confirm; none at the crossover | Adds one membership, spends one use of the invite, removes it at the last. May carry a yes; without one it closes an open cart. |
| **rotate** | 4 | a current membership | yes; none for an expiry, after a leave, or at the crossover | Removes any invites, or none. |
| **leave** | 5 | the leaving membership | yes; none at the crossover | Removes itself; **the erase** when no membership remains (§7.8). |
| **remove** | 6 | a current membership | yes | Removes other memberships. |
| **re-key** | 7 | the membership, by its **old** key; proof by the new | none: the account's removal act | Replaces its two keys; keeps id, floor and answer. Where that is a yes, lists the new root's assistants' keys. |
| **answer** | 8, in version 3 | a current membership | yes | Sets its own answer: a yes with its assistants' keys, or none. |

Every kind but the erase starts a generation. A leave and a remove take the membership's answer and its assistants' keys
with it, so either can open a cart.

**Versions.** An entry is version 2 until the log's first entry of version 3, and version 3 from then on, whatever its
kind, a join or a re-key without a yes included. **The first one carries a yes:** it is a genesis, a join or an answer.
At the crossover no person acts, so no yes is written there; a reader does not refuse one. Its layout has one field more
(§6.2). An assistant's envelope is version 3 too (§5.1). No other byte of this format changes: a member's envelope, a
link and a request stay version 2.

**The drop rules;** leave, remove and re-key drop by them. An invite dies by an entry that removes it, checkable from the
log, and gets no slot after.

| Event | Entry | Link and QR | Crossover |
|---|---|---|---|
| Last use | join | the used one | the used one |
| Revocation, by any member | rotate | the revoked one | the revoked one |
| Expiry | rotate | the expired one | the same |
| Removal of a member | remove | all | kept, unless it removes the founding membership: then all |
| Leave | leave | all | kept (the erase drops all) |
| Re-key | re-key | all | kept |
| Own account already seated (§7.5) | rotate | none | its own |
| An answer | answer | none | none |

*All* is every seated invite of that kind, expired ones included. A leave, a re-key, or a removal that keeps the
founding membership never drops a crossover invite: the founding membership is the only one whose devices ever held
another member's crossover secret (§7.3), so only its removal drops them. A removed member keeps its own (§12, limit 6).

**Expiry:** a member that sees an invite still in the log past `not_after` by attested time (`SPEC.md` §9) drops it before
sealing anything new. A join's expiry stays the service's to check (§12, limit 3), so until the drop a dishonest service
could admit a late, visible joiner.

### 6.2 Layout

An entry is its **head**, slots, sealed previous secret, proof and signature. All but the previous secret is clear.

| Field | Size | Meaning |
|---|---|---|
| format version | 1 | `2`, or `3` (§6.1) |
| kind | 1 | §6.1 |
| vault id | 16 | §4.4 |
| index | 8 | `u64`, 0 for genesis |
| `prev` | 32 | `H` of the previous entry's bytes; zeros for genesis |
| generation | 4 | `u32`: `1` in genesis; else the current `g`, which the entry closes (starting `g + 1`, except an erase) |
| actor | 17 | `u8` `1` a membership, `2` an invite (join only); then its id |
| floor | 8 | `u64`. Genesis: 0. Invite: its floor. Join: the invite's. Re-key: the actor's. Otherwise zeros |
| commitment | 32 | `commit` of the generation it starts; zeros in an erase |
| added member count | 1 | `1` in genesis and join, else `0` |
| added member | 64 | signing key 32 (Ed25519), HPKE key 32 (X25519). The id is derived (§4.3) |
| added invite count | 1 | `1` in an invite, else `0` |
| added invite | 106 | kind `u8` (`1` link, `2` QR, `3` crossover); `not_after` `u64` ms; `uses` `u8`, at least 1 (the app writes 1); signing key 32; HPKE key 32; batch hash of the snapshot's last part 32, zeros for a crossover. The id is derived (§4.4) |
| new key count | 1 | `1` in a re-key, else `0` |
| new keys | 64 | the actor's successor signing key 32 and HPKE key 32 |
| answer | 1, or 65 | **version 3 only.** `0` none; `1` yes, then the membership's assistants' signing key 32 and HPKE key 32 (§4.3). `0` but in a genesis, a join, an answer and a re-key |
| removed member count | 1 | |
| removed members | 16 each | ids, strictly ascending |
| removed invite count | 1 | |
| removed invites | 16 each | ids, strictly ascending |
| slot count | 1 | seats after the entry, and in an open cart its assistants' ids (§6.3); `0` in an erase |
| slots | 96 each | §6.3 |
| previous secret | 48 | `G_g` sealed, in every entry that starts a generation but genesis |
| proof | 64 | join: Ed25519 by the added member's key over `"aeyo-cart/2 member proof" ‖` every byte above. Re-key: by the new signing key over `"aeyo-cart/2 key proof" ‖` every byte above. Absent otherwise |
| signature | 64 | the actor's Ed25519 over `"aeyo-cart/2 log" ‖` every byte above: a membership's current key; the invite's key in a join; in genesis, the added member's key |

**A reader refuses** an entry that breaks this layout, whatever its log says: a count the kind does not allow, an actor
the kind does not allow, a field that must be zero and is not, ids or slot labels not strictly ascending, and bytes
missing or left over. Besides the added counts above, **only a leave and a remove remove members** (a leave one, a
remove at least one); a genesis, an invite and an answer remove nothing, and a join at most one invite. **A leave with
no slot is the erase;** genesis has one slot, or with a yes a second, for its
assistants, and every entry but the erase at least one.

**The head** runs from the format version through the removed invites. **The seats after an entry** are those before it,
less the removed, plus the added. The previous secret is sealed by `SPEC.md` §6.2's construction, keyed from
`log_root_{g+1}` (§4.5).

### 6.3 Slots

`SPEC.md` §6.3 holds, with no code slot and without its bound of 15 (§10.1). **Each entry that starts a generation has
one slot per seat after it,** labelled by its id, ascending, to its HPKE key as last listed (a re-keying membership's
new key). **Where the cart is open after the entry, it also has one per membership for its assistants,** labelled by the
assistants' id, to their listed HPKE key, holding the same secret. All the labels, seats' and assistants' ids alike,
ascend strictly in one run. `info` is
`"aeyo-cart/2 slot" ‖ vault_id ‖ u64(index) ‖ u32(the generation the entry starts) ‖ label`. **An invite follows
rotations it never witnessed:** writers wrap to it, and only to keys from checked entries.

### 6.4 What the service checks

**The service appends an entry only if all hold:**

| Check | What must hold |
|---|---|
| **It continues the head** | `SPEC.md` §6.4's. Genesis only through `POST /v2/carts`; nothing after an erase. |
| **Its generation** | The current one. |
| **Its version** | §6.1's. |
| **Its layout** | §6.2's: counts allowed by the kind (§6.1); zero fields zero; slot labels exactly the seats after it and, in an open cart, the assistants' ids, ascending in one run (§6.3); the entry at most 4,096 bytes. |
| **Its keys** | Every Ed25519 key passes `SPEC.md` §4.5's rules 2 and 3; every X25519 key is valid (`SPEC.md` §4.4); no added membership id, invite id or new signing key was ever listed in this vault. **So a re-key can never return to an old key.** Nor was the assistants' signing key a yes lists, which is no key the same entry adds either, except that an answer may list again the one its own membership has listed since it joined or was last re-keyed. In genesis, the vault id is the one the added signing key derives (§4.4). |
| **Its actor** | Genesis: the added member, signing under the key it adds. Join: a **live** invite, signing under its key, with a proof under the added key. Others: a current membership, under its current key; in a re-key, a proof under the new key. |
| **Its authority** | **Invite:** kind 1 to 3; `uses ≥ 1`; `now < not_after`. Link or QR: `not_after ≤ now +` 7 days or 10 minutes, plus 60 s; floor at most the current arrival sequence. Crossover: floor 0, snapshot zeros, and **only at the vault's opening:** every earlier entry is genesis or an invite entry adding a crossover invite. **Join:** spends one of its actor's uses, removing that invite exactly at the last, nothing else; the invite's floor. **Leave:** removes exactly its actor. **Remove:** only other memberships. **Leave, remove, re-key:** the removed invites are exactly those §6.1's table drops, expired ones still seated included. **Re-key:** the actor's floor; a yes exactly where the actor's answer is yes. **Rotate:** only invites. **At most 32 seats after,** expired invites included. |

**An invite is live** while it is in the seats and `now < not_after`, `now` the service's time (`SPEC.md` §9). Otherwise
it answers, checking in this order: `410` erased; `409` with the head; `400` for an entry it cannot read; `403` with
reason `u8` (`1` used, `2` dropped, `3` expired, `4` the cart is full, `0` other) when the actor or its authority fails,
the actor first; `400` for any other fault. **A membership that was removed, or a key a re-key replaced, appends
nothing: `403` reason `0`, before all of these,** on an erased cart too, as `SPEC.md` §13.3 has for a self-removal's
resend. **Reasons `1` to `3` say what became of the invite that is the actor:** a join spent its last use; another entry
removed it; or it is seated past `not_after`. `4` says the entry would leave more than 32 seats, and every other failure
is `0`. An entry other than the erase at generation `2^32 − 1` is `400`: there is no next generation.

**An entry lands in one step:** appended, its generation current, its seats applied, and each membership it removes has
**its end** recorded: the highest arrival sequence stored (§8). A key a re-key replaces is kept with that entry's index
(§9.2).

### 6.5 What members check

As `SPEC.md` §6.5, from genesis on, with seats, keys, floors and uses derived from the log itself. **A device trusts a
log only from an anchor it holds,** one of five: its own last applied entry, which the log holds at its index (a
founder's genesis among them); **its own key,** which the log lists for a membership; a joiner's, from its link or QR
code, where the log holds that hash at that index, that entry adds this invite's key, and the invite is a seat at the
head (§7.5); a crosser's, from the relay's mark (§7.3), where the log holds the mark's hash at its index and the
crosser's own invite is a seat at the head; and an assistant's, the member id in its private vault's record, which the
log lists with an assistants' key it derives. That id fixes the membership's first key, each key signs the entry that
replaces it, and the key then current signs the entry that lists the assistants'. **Its own key** anchors a device that
holds no entry: a sibling after a genesis `409` (§7.2), another device of a member's account, a new install. It holds
because every entry that lists a key carries that key's signature or proof (genesis, join, re-key), which no one outside
the account can make, over every entry before it. It fixes the log only up to that entry, so a device that holds an
entry anchors from the entry.

| Check | What must hold |
|---|---|
| **Everything the service checks** | **But** `not_after` against now, an invite's floor against the arrival sequence, the 32 seats and the 4,096 bytes (§10.3). The 32 of an open cart (§0) it does check, since the slots follow from it. |
| **Uses** | A join's invite is a seat just before it, and leaves at its last use, so a service that ignores counts cannot admit more. |
| **Its slot and the previous secret** | Each opens where it can, and reproduces its generation's commitment. It can where the log lists its key for the seat: a key a re-key replaced opens nothing from that re-key on, which it applies all the same (§7.6). An assistant has a slot only in an entry that leaves the cart open; it checks the others without one, and reads their generations by walking back. |

An unknown kind or version stops the build as `SPEC.md` §6.5 says.

**A member that cannot open an entry,** its own slot or the previous secret, or whose secret does not reproduce the
commitment, stops before it and keeps a personal copy of what it has applied, as at a removal (§7.7), with no further
write to the cart. It tells the person, and deletes nothing.
An assistant stops there in the same way, and makes no copy.

## 7. Procedures

### 7.1 Before any cart request: the freshness rule

**A device sends a cart vault nothing, reads included, unless in the same tick it has applied its private vault's head
(a page carries it, `SPEC.md` §13.3) and found itself current there.** Nor does it write as a listed membership, re-key
excepted, unless its current root derives the listed key. A device that has verified its removal from its account
(`SPEC.md` §6.7 step 3) **sends nothing, queued writes included, never a leave;** if it starts over, each shared cart
becomes a personal copy made from its local state. An assistant keeps the same rule, for its own key and root.

### 7.2 Genesis, at a share

1. The device derives `j` (`"share"`) and the keys, stores the membership's record (§7.5) in the private vault, and waits
   for it to be accepted.
2. It writes genesis (one membership, one slot, generation 1, floor 0) by `POST /v2/carts`. **On `409`** it reads the
   log: a genesis adding its own key means another device of its account won, and it carries on there. **It founds with
   the root whose founding key gives the record's vault id** (the device tries each root it keeps, §4.3), since a root
   may have changed since step 1; **if that root is not the current one, it re-keys at once after genesis** (§7.6).
   **Once the account's vault has an upper secret, no cart is founded or joined under a root from before it:** once a
   read of the log shows that neither landed, the record is ended, and the share or the join is made again.
3. The merge layer's copy of the cart's content (K8) is its first batch.

A share's record whose vault answers `403` while its private cart still exists is resumed from step 2, or ended (a
record is never deleted: its `ended` is set).

### 7.3 Invite

1. The person confirms, with owner authentication. A device holding a batch it cannot fold or holds for an inner version
   it cannot read, or owing this cart a re-key (§7.6), writes no snapshot and no invite. **A hole does not block it** once
   this run's lookup asked for it: the coverage's ranges say what is missing (§5.4).
2. **It uploads its pending batches, fetches to the end, and takes `F`, its fetch position.**
3. It uploads a snapshot of its state at `F`, all parts (§5.4), capturing no operation in between.
4. It draws `s`, persists it with the entry's bytes (`SPEC.md` §13.3), and sends the invite: floor `F`, `not_after` 7 days
   (link) or 10 minutes (QR code) from its attested time, `uses` 1, the last part's batch hash. **On `409`** it signs a
   fresh entry with the same `s`, floor and snapshot: later batches reach the joiner above the floor anyway.
5. On `201` it shows the link or QR code (§7.4). After a restart past `201` it shows it again, or revokes it; it keeps `s`
   until the invite dies. A cart full by then is told on `409`: the entry signed again finds no seat. **An invite that
   died before its link was shown** (a re-key, or another member's leave) is written again, with a fresh `s` and the same
   floor and snapshot.

**The crossover** moves a relay cart into a cart vault, once. Its invites are kind 3, floor 0, with no snapshot and no
owner authentication, written only at the vault's opening (§6.4). The **relay's mark** is the record the relay holds
for a crossing cart and serves to its members: the vault id, an invite secret for each other member, and the anchor.
**Each member is served its own invite secret only,** to that member's own relay credential (`X-Sub-Key`). **The relay
cart's id is its exact text** (§4.2): a device refuses any other, since one character in another case is another `j`,
and so another vault for the same account.

1. The device stores the record, with the relay cart's id, and writes genesis, as §7.2. **Whose genesis landed is read
   from the log, not from the answer:** the genesis at index 0 is this device's when it holds those very bytes, the ones
   it stored before sending them, and another device's otherwise. A genesis holds fresh random bytes, so equal bytes
   are this device's, and a lost answer or a restart loses nothing. **Under another device's genesis it draws no
   secrets** and waits for them in the record, or for the mark; if none comes, the next member starts over.
2. Under its own genesis, while the opening lasts, it draws one `s` per other relay member, **at most 31** (a full cart
   writes the rest no link until a seat frees), stores them with the cart's record in the private vault, and waits for
   acceptance. **The record's secrets have three states:** never written, held, and cleared (written as an explicit
   null). A device that read *cleared* as *never* would draw a second set, and seat every member twice.
3. **What it does next is read afresh, each time, from the record, the log and whose genesis it is,** never from a step
   it remembers. An invite is *listed* when the log ever listed it, used or not:

   | The secrets | The log | Next |
   |---|---|---|
   | cleared | any | the crossover is done |
   | held | every secret's invite listed | the mark |
   | held | one not listed, the opening open | that invite |
   | held | one not listed, the opening over | it erases (below) |
   | never, with other members | no crossover invite, the opening over | it erases (below) |
   | never, with other members | the opening open, the genesis its own | step 2 |
   | never | anything else | another device has the opening: it looks again later |

   **A retry, or a sibling that finds the secrets in the record, starts here** with them, writes no genesis, and skips
   invites already listed.

   **With no other relay member, no secret is owed:** any device of the account gives the mark at once, whatever the
   opening, and none erases for want of an invite.
4. **Each invite is composed afresh, from the log and its secret, and never stored:** its id is fixed by `s`, so the log
   says whether it landed (§7.6 step 1). `not_after` is a build constant past the relay's retirement.
5. It gives the relay the mark. **The relay answers with the mark it holds after the attempt,** as it serves this
   member: one that names this vault landed, now or before; one that names another vault means another member's landed
   first (below). A first mark, a resend and a sibling's are told apart by the vault id alone, so a lost answer costs one
   more attempt.
6. **Once the mark lands, the device clears the secrets in the record,** and so does any device of the account that
   learns the mark names this vault, since the one that gave it may be gone. They are needed only until then, and a
   device later removed from the account must not keep a way into the uncrossed members' seats. **This holds against
   honest code only:** the private vault keeps every batch (`SPEC.md` §10.2), so every device the account has while
   those invites live, one added or removed after the mark included, can read them until each invite dies. So no
   assistant is added before that (§7.10).

**The relay's mark also carries the anchor,** the first crossover invite entry's index and hash, 40 bytes. A vault with
no other member has no crossover invite: its anchor is the genesis entry's, which no one reads. A member the mark holds
no secret for, and whose account holds no seat in the mark's vault (§7.5 step 1), reads *"ask a member for a link"*.
**If the mark's vault is one this account is seated in, the device carries on there** and never erases it.

**An opening that cannot finish, or that lost, ends by erasing.** **Two members crossing at once** each found a vault,
since their founding keys differ, and each writes its invites before its mark. **The relay keeps the first mark it is
given.** A founder whose mark names another vault erases its own, which holds only itself and invites no one has been
served, by leaving it with no copy kept (§7.8), and crosses by the mark the relay serves it, as any crosser does (§7.5).
An opening that is over (§6.4) before every secret's invite is listed (a root change re-keys the founding membership,
§7.6) erases the same way, and so does one over with no secrets stored. **Since the mark goes only once every invite is
listed, no device of the account gave it,** so no member was served a secret into that vault. The founder starts over:
by the mark the relay serves, or by a new crossing, whose `j` its current root derives. Starting over costs one vault
id and seats everyone; a mark with the invites there are would leave the rest needing a link for good.

**Revocation,** by any member, is a rotate removing the invite. **If a join took the invite first,** the member is told who
joined and offered their removal (§7.7).

### 7.4 The link and the QR code

The text is `https://aeyo.app/j#` followed by the base64url text of these bytes, in order:

| Field | Size | Meaning |
|---|---|---|
| version | 1 | `2` |
| vault id | 16 | §4.4 |
| `s` | 32 | the invite secret |
| anchor index | 8 | `u64`, the invite entry's index |
| anchor hash | 32 | `H` of the invite entry's bytes |
| colour | 3 | the cart's colour, red, green, blue |
| cart name length | 1 | `u8`, 1 to 24 |
| cart name | 1 to 24 | UTF-8 with no zero byte, cut on a character boundary |
| inviter's name | the rest, 0 to 24 | UTF-8 with no zero byte, cut on a character boundary; none for a nameless inviter |

**The cart's name, the inviter's name and the colour are not authenticated:** the anchor pins the invite entry, not them,
so whoever forwards a link can relabel it, and the joiner is shown what it says.

**At most 141 bytes,** 188 base64url characters, **207 with the prefix**, within a version-10 QR code at error-correction
level M (213 bytes, `SPEC.md` §7). The QR code carries the same text as the link. All of it is after the `#`, which a
browser never sends. **The page at that address can read it,** since its script sees the fragment: whoever serves the
page can read `s` from every link opened in a browser (§2.2). The format has no "no colour" value: a cart without one
is written with the colour the app shows.

**A writer** cuts a name on a character boundary to at most 24 bytes; what remains must be 1 to 24 bytes with no zero
byte. **A nameless inviter** is written as no bytes and read as nameless: a person may give no name. **A reader
refuses** a text without the prefix; a text after it that is longer than 188 characters or is not canonical base64url
(`SPEC.md` §0); a version other than `2`; a body shorter than its fields; a cart name whose length is 0; and a name over
24 bytes, that is not UTF-8, or that holds a zero byte, the inviter's included.

### 7.5 Join

1. **In already?** For each record its private vault holds for the link's vault id, the device reads the log as that
   membership (§9.2), trying each root's derivation. **Only a read that finds it seated, under a key a root derives, means
   in:** the cart opens and the invite stays unspent. Otherwise it derives the invite's keys and id, and reads the log as
   the invite. On `403` it tells the person, by the reason, that the invite was used, dropped or expired. **Every terminal
   refusal** (`403` or `410`, here or in step 5) **ends the device's own record** for this invite, if that membership
   was never listed.
2. It checks every entry from genesis (§6.5), and **accepts the log only if it holds the anchor** at its index and hash,
   that entry adds this invite's key, and the invite is a seat at the head.
3. It opens the invite's newest slot, checks the commitment, and walks back as needed.
4. It derives `j` (`"invite"`) and the keys, stores the membership's record in the private vault (vault id, member id,
   `j`, invite id), and waits for acceptance. The member id keeps two devices' records apart. **Where every membership
   has said yes, the app asks for one at the confirm, and sends no join without it.** That is the app's rule: the format
   takes a join without a yes, which closes the cart.
5. It sends the join, as the invite. **After a refusal or a lost answer it first reads the log with its membership key:**
   seated, or its entry found (`SPEC.md` §13.3), the join landed. If not, and the private vault holds another device's
   record for this invite that passes step 1's test, it adopts that (their roots differed). Otherwise it resends after a
   lost answer (`SPEC.md` §13.3), re-signs after a `409` if the invite is live, and if the invite is used, dropped or
   expired (`403` reasons 1 to 3, mid-join) tells the person.
6. On `201` it reads batches `after = floor` as the membership, applies **the** snapshot the invite names (the part with
   that hash and those before it in its lane, chained by `prev`), and every batch above the floor. Its lane records start
   from the coverage, so **it never treats a covered `(lane, n)` as missing;** until it has the whole snapshot it reports
   no gap. **If a read ends (an empty page, `SPEC.md` §13.3) without the named snapshot, it says so and asks for a new
   invite.** Writing one uploads a snapshot above this joiner's floor, which it takes, coverage and all, in place of the
   missing one; the new invite stays unspent (step 1).

**A crosser** does the same with `s` and the vault id from the mark, and `j` (`"relay"`). In step 1 it reads first as the
membership that `j` gives. **If it is seated while its own account's crossover invite is still a seat**, it writes a rotate
removing that invite, **before anything else in that cart; a device that already holds the cart asks its own log first,
and sends nothing when that invite is gone.** In step 2 it accepts only a log holding the mark's anchor, with its own
invite a seat at the head. It has no snapshot, and reads from 0. **A member whose mark holds no secret is in only by
step 1.** **And a mark brings back no account whose membership of the vault is over:** where step 1 finds that the account
left or was removed, **by the log alone,** the device stops there and sends nothing more. A record's `ended` does not say
so: a refused join writes it too, on a membership the log never listed, and that account keeps its crossover seat. A
membership the log shows over, on a device holding no cart of it, ends as a removal does (§7.7): the copy as `keepsCopy`
says, `ended: true`, told once; a record already ended is told so, and no copy is made again. A device redeems unasked,
at any connection, and an act no one asked for undoes neither a person's leave nor a removal. A link, which a person
opens, does.

**A device that holds a membership's record and none of its cart** (another device of the account, a new install, a
recovered phone) **takes the cart up,** writing no entry to do it. It reads the log from index 0 as the membership,
under its first key, the one its id comes from (§4.3), which the genesis or the join lists (§6.5's own key). Where a
re-key replaced that key the read ends there (§9.2), and it reads on under the key the re-key lists, if a root its
account has had derives it, until a read reaches the head. **Step 1's read does the same.** Found seated, it stores the
log and goes on as step 6 does, taking the snapshot its membership's invite names (a founder has none, and reads from
0). Its first write draws a lane of its own (§5.3), and a key listed under an older root is re-keyed at once (§7.6).
Found no longer seated, the cart is over for it, and it ends as a removal does (§7.7), as above. Under a key no root
derives, after §7.6 step 6's test, the seat was taken, and the record ends. **A `403` says only that no seat answers:** a
sibling's genesis or join may not have landed yet, so the record is kept.

**Every member checks invite snapshots at its next run,** by rebuilding what the snapshot should hold (K6). **It checks
only an invite whose floor, the fetch position its snapshot reflects, is at or above the member's own floor:** a member
holds nothing below its floor to check against. It rebuilds from the last snapshot this device verified, not from genesis
(before any, from the one it started from, if any). It also requires every batch it holds at or below the invite's floor
to be covered (each batch's record keeps its arrival sequence, K5). **On a miss or a mismatch** it says the inviter's may
be faulty, and **writes a fresh snapshot above the floor,** which the joiner folds like any batch: operations join, so
what was missing arrives; what is extra cannot be taken out (accepted). The fresh snapshot is work the cart owes, not an
act: it is taken once nothing blocks a snapshot, and no person's act waits on it. It skips the check while it holds a
batch it cannot fold, **and gives no verdict while it holds a hole** (§5.4), in that run.

**A miss can name an honest inviter whose phone missed a batch:** the check cannot tell a batch the inviter never received
from one it dropped, so it blames no one, and each member holding that batch says so once. **A joiner whose invite's
snapshot went over a hole gets that batch by a holder's fresh snapshot, never by a lookup:** the hole lies below the
joiner's floor, and a lookup returns nothing outside the asker's range (§9.3).

**An assistant's batch that only one of two builds reads can name an honest inviter too** (§5.4): the snapshot holds it,
and the checker, which holds it unread, finds that snapshot wrong. Accepted: it is said once, and the fresh snapshot loses nothing.
Waiting instead would let one such batch end every check in the cart.

### 7.6 Re-key

**When:** at a root entry (§4.3).

1. **The device that writes the root entry,** once it lands in the private vault, writes in the same act one re-key in
   **every** cart its account is in. **Any device of the account, the writer included,** finding a cart that lists an
   older derivation of its key writes one too; one lands, and the rest meet `403` and find their key listed. **Three
   entries are not persisted before their first send** (`SPEC.md` §13.3): a re-key, the rotate that follows a leave or
   drops expired invites (§6.1, §7.7), and a crossover invite, whose `s` the record holds (§7.3). The cart's state owes
   each, not one device's act, so each is composed afresh from the log, which says whether one landed.
2. **The entry:** signed by the listed (old) key; new keys from the current root; proof by the new key; floor unchanged;
   every `link` and `qr` invite removed; in version 3, its answer as it stands, a yes with the assistants' keys the new
   root gives; slots for every seat, its own to its new HPKE key. **Whatever the answer, or none,** the writer reads the
   log, as the old key up to the re-key that replaced it, then as the key that entry lists (§9.2). Still listed by its
   old key, it writes a fresh one.
3. **Until it lands, the account's devices seal nothing new in that cart** (§7.1).
4. **The old key cannot undo it:** it only reads the log, up to that re-key (§9.2), and no entry may list it again (§6.4).
   Members check both.
5. **Under honest code it cannot get ahead of it, nor erase a vault of one:** the removed device has no newer root, and
   learns its removal before any cart request (§7.1).
6. **Under modified code it can** (§12, limit 1). If it erases a vault of one, the account's devices see their own
   membership's leave and keep a personal copy (§7.8): nothing is lost on a device that had synced the cart. If it
   re-keys first, the old key reads up to that re-key, so the account sees what happened. **A device calls the seat taken
   only after re-applying its private vault's head and finding that no root the account has had derives the listed key;**
   until then it waits. Then it tells the person once, calmly, that their old phone holds their seat, and keeps what it
   has synced as at a removal; another member can remove that seat and invite them again.

### 7.7 Leave and removal

**Leave** (owner authentication): the device uploads its pending batches and the delete of its name object, fetches to
the end, **persists the leave entry** (`SPEC.md` §13.3), makes the personal copy (K8), and only then sends the leave.
**Once it lands, the device reads to its range's end with its last key** (§8, §9.2) and completes the copy. **The copy's
ids derive from the vault id and the member id,** and from the copy key where there is one (K8), so a leave's and a
removal's copies, on any device of the account, are one. **The last member's leave is the erase, which drops every
batch** (§7.8), so it completes its copy before sending, fetching again after a `409`. **The first remaining member to
apply a leave writes a rotate** before sealing anything new, unless a generation-starting entry already follows it,
since the leaver drew the leave's generation (`SPEC.md` §6.7 step 5). In an open cart it writes it at its next tick, also
with nothing to seal (§7.10). **A leave replaces a join, a redeem or a take-up
that is seated and waits for its snapshot,** and nothing else; a link of the same vault opened meanwhile carries that
act on.

**Remove** (owner authentication): removes the memberships chosen and every invite the drop rules name (§6.1). **On `409`** the writer re-signs,
removing only whom the person chose, those still present; a membership that joined meanwhile stays, and is shown. **In the
same act the remover uploads the delete of each removed member's name object.** A crash between them leaves a name object
no reader shows (names are read from current members): accepted. A removed account's devices verify removal from the clear
part (`SPEC.md` §6.7 step 3), complete their copy from their range (§8), and show one calm notice.

### 7.8 Erase

**The last membership's leave is the erase:** it removes every invite, crossover ones included, carries no slot, commitment
or previous secret, and ends the log. The service drops every batch and keeps the log as the tombstone, served to every
membership ever listed, up to the entry that removed it. A removed member loses the batches it had not yet read: accepted.
**No device wipes:** a member who leaves keeps a personal copy. A missing vault is reported (`SPEC.md` §6.8).

### 7.9 Concurrency

| Race | What happens, and its cost |
|---|---|
| Two devices of one account create one cart | One vault id: the second meets `409` and carries on (§7.2). No cost. |
| A share is interrupted by a root entry | Genesis with the root whose key gives the record's vault id, then a re-key at once (§7.2). No cost. Where that entry gave the private vault its first upper secret, the record is ended, and the person shares again. |
| Two devices of one account redeem one invite | Same root: one membership; the second finds itself seated. Different roots: the loser adopts the winner's record from the private vault (§7.5). No cost. |
| Two people hold one invite | The second is told *"already used"* (reason 1), ends its record and asks again: visible. |
| An invite expires mid-join | `403` reason 3, or `409` then a dropped invite. One more link. |
| A removal races a join | Removal first: the join is refused. Join first: the removal re-signs (§7.7). |
| A leave or re-key races an invite | The loser re-signs on the new head; a `link` or `qr` invite survives only if written after. A crossover invite can no longer be written: the opening is over (§6.4). |
| Two members remove each other; two last members leave | The second meets `403`, or `409` and, after fetching again, its leave becomes the erase. Copies are kept. |
| A revocation races a join | Revocation first: the join gets `403` reason 2. Join first: §7.3's notice; the joiner keeps what it read. |
| A leave races a removal of the same account | The leave meets `403`. Both copies have the same ids: one cart. |
| Two devices of one account cross one cart | One genesis, whose bytes say which device wrote it. Only that device draws the secrets; the rest find them in the record, and the same secrets give the same invite ids, listed once (§7.3). |
| Two members cross one cart at once | Two vaults; the relay keeps the first mark, and the other founder erases its vault and crosses by it (§7.3). No cost. |
| A yes races the same membership's withdrawal, from another device | The withdrawal stands, in either order: a yes refused by it is not signed again (§7.10). |
| An entry that closes the cart races an assistant's batch | The entry first: the batch gets `403`, and waits. The batch first: it stands. |

### 7.10 Answers, and when assistants work

**Giving a yes, and taking it back.** A yes goes in a share's genesis or in a join, or later in an answer entry; an
answer of none takes it back. Each is that membership's own, behind the owner's authentication or, in a join, the
joiner's confirm. Assistants are out from the entry that closes the cart, which has no slot for them.

**A yes is given by someone who is there.** In a genesis or a join it goes with that act, and lands or fails with it. In
an answer entry it is sent while the person's act lasts, and resent as any write (`SPEC.md` §13.3). After a `409` it is
signed again only if the log shows no other answer by this membership since the head the person was shown; a re-key is
no answer. **One that is not in the log when the act ends is dropped,** and the app says so: it is never sent later. A
withdrawal is sent, and signed again, until the log shows none, whatever restarts come between. It waits for no other
act of the device's in this cart, and goes before any but an owed re-key. **It needs a yes in the log:** where the log
shows none, nothing is sent, and a yes another phone of the account has on its way lands and is shown.

**The assistants' names.** Each full device keeps its member's list of them (K9) as the private log has it: it uploads
the list with a yes, and whenever an assistant is added or removed, and any that finds it wrong writes it again. A
reader shows a membership's list only while its answer is yes.

**What an assistant waits for.** It writes batches and nothing else: no entry, no snapshot, no check of one (§7.5), no
record in the private vault. So where a member must act before it seals, an assistant waits until a full device has: for
the drop of an expired invite (§6.1), the rotate after a leave (§7.7), and an owed re-key (§7.6). It takes a cart up as
§7.5 has another device of the account do, under the assistants' id. **On a `403` it sends the cart nothing more in that
tick,** keeps what it holds and its queued batches, and asks again at a later one: the cart is not open, or its key is
not listed yet. It asks under one key, the one its current assistant root gives, since a key a re-key replaced is
answered `403` (§9.2): so its take-up is one read from index 0 to the head, and while a re-key is owed it reads nothing
new either.

**In an open cart the wait for a rotate is short.** A full device writes the one owed after a leave, or once an unused
invite has expired, in its next tick, also when it has nothing to send. What makes one owed is as before. Several may
write it at once: the first lands, and the others are answered `409`, read, and find nothing owed. In a cart that is not
open, a full device writes it before its own next batch, and no sooner.

**Before an assistant is added to an account** (`SPEC.md` §6.9 step 3), the full device that adds it fetches its private
vault to the end, under a generation with an upper secret, and reads the log of **every cart its records name, ended
ones too,** trying each root (§7.5 step 1):

| What the log says | Then |
|---|---|
| The membership is a seat, under a key that a root from an upper secret derives | It holds nothing back. |
| It is a seat under an older key | It holds the addition. Where the record stands, the re-key ends that (§7.6). Where the record is ended, as when this account could not open an entry (§6.5), it lasts until another member removes the seat. |
| It is a seat under a key that no root derives | It holds the addition, until another member removes the seat. |
| It was a seat, and is over | It holds nothing back. |
| No seat, and no entry ever listed the membership, whose key the service then answers `403` (§9.2): a share or a join that did not land | **The act that adds the assistant ends the record first,** reads the log once more, and goes on. The person can share or join again. |

**No device sends such an act later.** From version 3 on, a device sends a genesis or a join only when it has also
fetched its private batches to the end in the same tick, beside the head §7.1 asks for. So it has read that the record
is ended, and that the vault has an upper secret, under which it founds and joins by no older root (§7.2).

**An account whose private log is version 3 takes up no relay cart and founds no crossover** (§7.3): what either writes
in the private vault opens a cart, or another member's seat in one.

**Nor while something a relay cart left in the private vault's history still opens a cart.** The history keeps what a
record has since cleared (§7.3 step 6), and an assistant reads all of it. Two things can open one, and an account with
no relay cart in its history has neither, and waits for nothing here:

- **A relay key,** with which the relay serves the cart, or the mark and the member's own invite secret. An account that
  ever held one waits until the relay, the whole service, has ended: a date the build holds, since no build talks to it
  after.
- **A crossover secret,** while its invite is a seat. Only the account whose device drew them, the founding
  membership's, has them in its history. The log says which are seated: every invite of kind 3 in a cart vault the
  account founded. **It waits until each is used, dropped or past its `not_after`.** The act that adds the assistant
  drops none by itself: that would shut out a member who has not crossed yet. A person who wants the assistant sooner
  revokes the invite (§7.3). In a cart the account has left it can revoke nothing, and its log read ends at its own
  leave (§9.2), but a log read signed as the invite is answered `403` with the reason (§6.4), or `410` once the cart is
  erased.

## 8. The floor and the range rule

- **A membership's range** is the arrival sequences `(floor, end]`: `floor` from its genesis (0), its join (the invite's),
  or a crossover join (0), carried unchanged by every re-key; `end` unbounded while current, and fixed when the entry that
  removes it lands (§6.4).
- **An assistant's range** is its membership's, while the cart is open and the membership current; otherwise it has
  none.
- **The service** answers a batch read or lookup only within the requester's range. It refuses `400` a read whose `after`
  is below the floor; a lookup returns nothing outside the range.
- **A floored device,** a new device of the account included, fetches from the floor, and never treats a covered batch as
  missing: the inviter applied everything through `F` (§7.3), and the stream has no gaps (`SPEC.md` §10.2). Members check
  that (§7.5).
- **The claim stays "doesn't send":** the floor guards nothing a member's keys cannot reach. A forward key cut can come
  later as an entry kind (§10.3).
- **What a snapshot carries:** every create and every tombstone; whole, the state of every object not deleted, and of every
  object that crossed out with its cascade (K3, §12 limit 5). A crossing is an object that leaves the cart for another,
  with its children; a check-off is not one.

## 9. The service's API

### 9.1 Transport

`SPEC.md` §13.1 whole, with paths under `/v2`. `{v}` is 22 base64url characters.

### 9.2 Authenticating every request

```
Aeyo-Auth:  base64url( authoriser u8 || principal id 16 || signature 64 )

signed bytes = "aeyo-cart/2 request"
    || u16(len(method)) || method
    || u16(len(target)) || target
    || vault_id || u8(authoriser) || principal id || H(body)
```

`method` and `target` are as in `SPEC.md` §13.2, with `/v2/` in the target; `H(body)` is SHA-256 of the body's bytes, and
of zero bytes when there is none. The signature is Ed25519, verified by `SPEC.md` §4.5's one rule. Format 2 has no code, so
authoriser `2` is refused, as is every value but `1` and `3`. The header's text is strict base64url of 81 bytes, 108
characters.

| Authoriser | Principal | Key | May |
|---|---|---|---|
| `1` membership, current | its id | its current signing key | everything §9.3 lists for a membership |
| `1` membership, removed | its id | its last signing key | read the log up to the entry that removed it, also after an erase; read and look up batches in its range |
| `1` membership, superseded key | its id | a key a re-key replaced | read the log up to that re-key |
| `1` membership's assistants, the cart open | the assistants' id | their listed signing key | read the log; read, look up and upload batches in their range (§8) |
| `1` membership's assistants, otherwise | the assistants' id | any | nothing: `403` reason `0` |
| `1`, founding | the id genesis adds | the key genesis adds | `POST /v2/carts` |
| `3` invite, live | its id | its signing key | read the log; append one join naming it. **No batch read.** |
| `3` invite, used, dropped or expired | its id | its signing key | nothing: answered `403` with its reason (§6.4), which the joiner tells the person (§7.5) |

An invite is actor `2` in an entry (§6.2) and authoriser `3` in a request: authoriser `2` is format 1's code
(`SPEC.md` §13.2), which this format has not and refuses.

A re-keyed membership's old key authenticates that log read and nothing else. `SPEC.md` §13.2's replay argument holds.
Which of the authorisers above may do what is the service's to decide; a signature proves only who signed.

### 9.3 Endpoints

| Method and path | Auth | Request | Response | Errors |
|---|---|---|---|---|
| `POST /v2/carts` | founding | a genesis | `201` | `409`: the id holds a genesis. `400`. |
| `GET /v2/carts/{v}/log?from={i}` | membership; assistant, the cart open; removed membership to its removal; superseded key to its re-key; live invite | | `200`: entries | `403` with reason (§6.4); `410` to an invite after an erase |
| `POST /v2/carts/{v}/log` | the entry's actor, never an assistant | one entry | `201`: index | `409` with head; `403` with reason; `400`; `410` |
| `POST /v2/carts/{v}/batches` | the envelope's membership, current, or its assistants, the cart open | one envelope | `201`: arrival sequence | `409` reason `1` generation (with head), `2` `(membership id, tag)` holds another envelope, `3` an assistant's `latest` is too far ahead; `403`; `400`; `410`; `413` |
| `GET /v2/carts/{v}/batches?after={seq}[&wait=30]` | membership, current or removed; assistant, the cart open | | `200`: a page, in range | `400`: `after` below the floor; `403`; `410` |
| `POST /v2/carts/{v}/batches/lookup` | membership, current or removed; assistant, the cart open | `u8` count 1 to 64, then `membership id 16 ‖ tag 16` each, strictly ascending | `200`: a page, in range | `400`, `403`, `410` |
| `GET /time` | none | | `SPEC.md` §13.3's | |

**An upload,** in one step with storing it (`SPEC.md` §10.1): (1) the requester is current and is the header's
membership, the version is its own (§5.1), and the vault id is the path's; (2) an identical envelope is stored: `201`
with its sequence; (3) `(membership id, tag)` holds another envelope: `409` reason 2; (4) the generation is not current:
`409` reason 1; (5) an assistant's `latest` is more than 60 seconds after the service's time: `409` reason 3, with what
follows it in `SPEC.md` §10.1; (6) store. **The assistants of a cart have one share of the space here too,** all of them
together, those of members since gone included, as `SPEC.md` §13.3 has it. **An assistant's envelope is at most 1 MiB here too:**
a member's snapshot carries every operation whole, so one longer than a part can hold would end every invite. Bodies,
pages, the 16 MiB limit, `413`, lost answers and the waiting read are `SPEC.md` §13.3's, but for two rules. **For a
removed requester, a page's head is its removal entry.** And since the service knows no devices, **a waiting read is
held while no batch in the requester's range is after `seq`:** a device's own upload answers its own waiting read, one
extra round trip, accepted.

**The service refuses** whatever breaks §5.1, §6.4, §8 or §9.2.

## 10. Bounds, sizes, and now or later

### 10.1 Bounds

**At most 32 seats: memberships plus seated invites, expired ones included.** With one use, as the app writes, a join
turns an invite's seat into a membership and never raises the count. A cart of 32 memberships admits no invite; one of
31, one invite at a time. **An entry is at most 4,096 bytes.** Both caps are the service's. **The 32 of an open cart
(§0) is the format's,** since every member derives the slots from it. It leaves assistants out before it keeps a person
out, and no entry has more than 32 slots.

### 10.2 Sizes, in bytes

| Object | Size |
|---|---|
| Entry head (nothing added or removed) | 124 |
| Genesis | 124 + 64 + 1 + 96 + 64 = 349 |
| **Join, 32 seats (the largest entry)** | 124 + 64 + 16 + 1 + 32 × 96 + 48 + 64 + 64 = **3,453** |
| Invite; re-key; rotate; remove one, at 32 seats | 3,415; 3,437; 3,309; 3,229 |
| Version 3 | 1 more in every entry, 65 more with a yes: a join of 32 slots, 3,518; a yes of 32 slots, 3,374; an answer of none, 3,310 |
| Erase | 205, plus 16 per invite it removes |
| Entry cap (service) | 4,096 |
| Envelope | at most 16 MiB, an assistant's 1 MiB; header 86, an assistant's 92; inner fixed 58 + 4 + signature 64; tag 16; a snapshot part 4 more, the last its coverage too; at least 4,096 |
| Coverage | 4, plus per lane 66 and 16 per range; 50 lanes of one range: 4,104 |
| Link | at most 141 bytes; at most 207 characters with the prefix |

A log grows two entries per invite and one per re-key; a joiner reads it whole.

### 10.3 What format 2 fixes now, and what can come later

**Fixed before the first vault:** every byte of §5 and §6, every derivation and label of §4, the kinds, the request
signature, the coverage layout, the floor's meaning. A change is a new format (`SPEC.md` §5.1, §6.5).

**Cheap to change:** what members do not check (both caps, lifetimes, the invite floor's bound); uses, a checked count;
crossover `not_after`, a value.

| Later | Cost of adding it later |
|---|---|
| A forward key cut; a log checkpoint for long logs; a recovery-code override (§12, limit 1) | Each a new kind: every member of a cart that uses it must update first, or its build stops at that entry. |
| Pruning behind snapshots (M6) | A service and client change. |
| Withholding and fork detection (draft 0.3) | `prev` per lane is there from batch 1. |

## 11. Decisions

| F | Decision | Why |
|---|---|---|
| F1 | Membership keys: Ed25519 and X25519 from root and `j` | Derived keys cannot be hardware-bound. |
| F2 | The id is fixed by the first key | A re-key is succession. |
| F3 | Lanes sealed; a hashed tag, no key | Devices stay unnamed; clone refusal and gap fill keep working. |
| F4 | Sign when sealing | A queued batch survives a re-key. |
| F5 | Seven kinds on one counted layout; an eighth, and one field, in version 3 | Checkable field by field; drop rules sit in the entry. |
| F6 | 32 seats, members and seated invites together | A join never raises the count (§10.1). |
| F7 | The invite names its snapshot; coverage names memberships, and is checked for completeness | The joiner knows which to apply, and who added what; a fresh snapshot repairs a miss; a missing one is said. |
| F8 | `F` after the inviter's own uploads | Its last edits stay behind the cut. |
| F9 | A freshness rule on every cart request | It alone holds an honest removed device. Cost: a private-vault read per tick with a cart request, and the operator links each membership to its account and device (§2.3). |
| F10 | Any device of the account, the writer included, completes a re-key | The removing device can die between the vaults. |
| F11 | A removal on `409` removes only whom the person chose | Unlike `SPEC.md` §6.4: a new member is no thief's device. |
| F12 | Join expiry, caps and the invite floor's bound: the service's checks only | They stay changeable. |
| F13 | No extension field | Advisory data rides a batch (`SPEC.md` §5.1). |
| F14 | `uses` is a checked count; the app writes 1 | A later multi-use invite stops no build. |
| F15 | Crossover invites only at a vault's opening | They outlive a leave, a re-key and a removal of anyone but the founding membership (the removed member's own among them, §12, limit 6): a later one would be a lasting way back in. |
| F16 | "In already" is a seat, read as the membership | Records show attempts. |
| F17 | Crossover secrets stored before the first invite; a second genesis writes none | No stranded seat. |
| F18 | A leave deletes its name, persists, copies, sends, then completes; copy ids from vault and member id | One whole copy. |
| F19 | A replaced key reads the log to its re-key | It sees the re-key. |
| F20 | A removed reader's page head is its removal entry | Pages apply. |
| F21 | `s` persisted with its invite; revocation is a rotate | No orphan seat. |
| F22 | The crossover trusts Aeyo, once, to introduce the members | The mark is all a crosser has. |
| F23 | A link is a key; the costs in §2.2, §7.8 and §9.3 | Accepted. |
| F24 | An assistant is its member's device, never a seat | It goes when its member goes, and removing it from the account reaches every cart by the re-key. |
| F25 | Everyone says yes, once each, for every assistant | An assistant hands a cart to its maker: each member decides that for what they wrote. Asking again for each one would tire people. |
| F26 | *Open* is derived, never written, and every yes lists keys | Nothing can disagree with the answers, and nothing has to follow an account that adds its first assistant or removes its last. |
| F27 | Assistants have an id of their own, fixed by the membership's | The service and a reader know who signed from the bytes that already say so, and a lane outlives a re-key. |
| F28 | The first yes starts version 3 | A cart where nobody says yes keeps working with every app. |
| F29 | An assistant's lane begins with its assistants' id's first 8 bytes | A reader that has seen no lane, as a joiner has, gives the same verdict as the rest. |

## 12. Limits

1. **A re-key holds only for honest code until it lands.** The removed device holds every secret its account held for the
   cart, so nothing checkable tells it from the account: under modified code it can get ahead of the re-key, or erase a
   vault of one. Ahead of the re-key it can also write an invite and join it, seating a membership of its own, under no
   root of the account, which a re-key does not drop, since it drops invites and not memberships: a member who sees it
   removes it. **Accepted under `SPEC.md` §2.4, at a stated price:** an erased vault of one forks with nothing lost on a
   device that had synced the cart; a taken seat reads later writes until any member removes it, and the account is told
   once (§7.6). The re-key itself cannot be undone. **What would reopen it:** an audit or the published claim requiring
   more. The upgrade, not drafted, is a new entry kind: a per-membership override public key derived from the recovery code
   (`SPEC.md` §8.2) and `j`, whose signature beats any re-key or leave, and which only that signature changes. It costs an
   escrow read behind biometry (`SPEC.md` §8.4) at each share and join and 32 bytes a
   membership.
2. **A leave keeps the crossover invites, and the last member out erases.** The erase wins (§7.8): a member who has not
   crossed keeps the copy the relay holds.
3. **Invite expiry at a join is the service's to check,** by its own time, which members cannot check. They drop an expired
   invite they see (§6.1).
4. **A crossover invite lasts until the relay's retirement.** Its `not_after` is a build constant past it: it dies at use,
   removal, revocation or expiry, or when its account is found already seated. Until then an uncrossed member's slot, and
   the relay operator's silent read (§2.2), stay.
5. **A joiner reads state, not history.** The snapshot holds the state of §8 at the inviter's `F`: a joiner reads whole
   every object the snapshot carries whole, never an earlier edit, and never the content of what a person deleted for good.
   **A thing in the trash is not deleted yet:** the snapshot carries it whole, with its mark, and an honest app does not
   show a joiner what was marked before they joined. Emptying the trash before an invite keeps it from them. This rests on
   a create carrying no user text (K4).
6. **A removed member can come back with its own unused crossover invite,** which a removal keeps (§6.1): one who
   joined by a link and has not used its own secret can join again, once and visibly, and reads from floor 0. An honest
   device does not (§7.5). Removing it again ends it, since that invite is spent.
7. **A member that joined over a hole asks for that batch at every run, and checks no one's snapshot** (§7.5). The batch
   lies below its floor, so no lookup brings it. What it held comes by a holder's fresh snapshot; the hole itself stays.
   The members without it go on checking. And an inviter whose own snapshot went over the hole can name the next honest
   inviter once, if that invite comes before any holder's fresh snapshot: its rebuild starts from its own. Its fresh
   snapshot is its next base, so it ends there.
8. **A batch held for an inner version a device cannot read ends that device's invites** until it can read it (§7.3):
   its snapshot cannot say what the batch holds. A member on newer code than the rest, or on modified code, can stop
   every other member's invites this way, for as long as the batch is held.
9. **A service that answers one page with a wild arrival sequence moves the reader's fetch position past it,** and the
   batches between are not asked for again by sequence. A lying service can withhold them anyway (§2.2).
10. **A joiner whose snapshot never comes keeps its own edits until it does,** and a removal it asks for meanwhile is
    `Busy`; its leave replaces the join (§7.7). **A check over a very long stretch between two snapshots,** about 16,000
    batches or 250 MB, may not finish within a run: the cart still syncs, and the check waits.
11. **One member who never answers keeps assistants out,** and an app that does not know version 3 stops at a cart's
    first yes, whoever gave it, and asks for an update. **An open cart has 16 members at most,** and an invite counts
    against it while it is seated: each yes takes a slot of its own.
12. **An assistant removed from its account, on modified code, still works in open carts until each re-key lands,** as
    limit 1 has it for a removed device, but only as an assistant. **It can rewrite items,** as any member can, and its
    writes stand.
13. **An assistant can wait long:** its batches stay queued while the cart waits for a full device (§7.10), or is
    closed. **Once assistants have filled their share of a cart, none writes there again,** a new one included: a share
    that one assistant filled stays filled after its removal.
14. **A member who leaves, or is removed, keeps a copy, and their assistants read it,** and any they add later, whatever
    the others answered (§2.2). A yes covers the cart, and never what a member already holds.
15. **A joiner may never get a batch of an assistant's that the inviter held** (§5.4). And a member whose app is older
    than the inviter's can call an honest snapshot faulty over one: it then writes a fresh snapshot, which harms
    nothing.
16. **A join still in the network when an assistant is let in can seat a membership its assistants open.** One that
    another phone of the account sent under an older root, and that lands after the last read of that cart's log
    (§7.10), lands under a key the account's assistants derive: they act there as the member, whatever anyone answered.
    No phone of the account holds the seat, its record having ended, and only another member can remove it.
