# Aeyo vault protocol: the published half

How Aeyo's apps keep a person's private data in sync without Aeyo, or anyone else, being able to read it. This
repo holds the part a privacy claim cannot be checked without:
- **the protocol spec:** the wire format, sealing, keys, pairing, recovery, and the vault service's API;
- **later, the sealing code:** the code that decides what leaves a person's device.

⚠️ **Everything in this repo is meant to be published.** Once the spec is accepted, it becomes a public repo.
So every file added here is written to be read by anyone:
- no merge rules, which are the closed kernel's;
- no service internals beyond the API;
- no secrets.

The line between the two halves is a repo boundary, never a filter.

- `SPEC.md`: the protocol, a draft until it is accepted.
- `CHECK.md`: how anyone can check, with an intercepting proxy, that what their device sends is ciphertext.
