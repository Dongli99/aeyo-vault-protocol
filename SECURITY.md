# Audits, reviews, and the range for testing

## Audits we know of

None yet. **No independent firm or researcher has audited this code.**

Anyone may review this code without telling Aeyo, so this list cannot be complete. It holds the audits Aeyo can point
to. An audit is added, with its date and its auditor, whatever it found, when:
- the auditor is a named security firm, or a named researcher with a public record in the field;
- its report names the commit it read;
- its report is public.

Beside it goes what was changed because of it. What an audit found holds only for the commit it read.

**One review, which is not an audit:** on 2026-11-18, an AI model was given version 1's spec and sealing code as they
stood that day, and the claim, and none of its authors' reasoning. It changed §7 and §8.4 (`SPEC.md` §15).

**A second, of format 2, which is not an audit either:** on 2026-12-14, two AI models, working apart, were given format
2's spec and code as they stood that day (`c325992`), the service's half of it, and the claim, and none of its authors'
reasoning. Each re-derived the vectors it tried from the text, and all matched. They changed `CART.md` §4.3 (a change
that sets new code keys is a root entry), §5.1 (a reader refuses a lane's first batch with a `prev`), the service (an
envelope's length must be a size class, and an append holds the log's state), and the text of §2, §5.4, §6, §7, §9.2
and §12.

**A third, of the device's side of format 2, which is not an audit either:** on 2026-12-16, two AI models, working apart, were
given format 2's spec as it stood that day (`04c4d2d`), the code that keeps a shared cart on a device and the service's half,
neither of which is in this repo, and none of its authors' reasoning. Every failing test they gave was run again, and failed
as they said. They changed `CART.md` §5.4 (a coverage's ranges are never counted out: one range no one could have written
stopped a reader at every launch), §7.3, §7.5 and §7.7, the limits in §12, `cart::snapshot::merged`, and `SPEC.md` §13.3 (a
response without `Aeyo-Time` is no answer).

## Reviewing it with an AI

An AI model can read this whole repo, and that is a review anyone can run.
- **Give it the code and the claim:** this repo, and `SPEC.md` §2 and §3. The service learns only ciphertext, plus the
  metadata §3 lists.
- **Do not give it an argument for the code.** A review that starts from the authors' reasoning tends to repeat it.
- **Where it might start:**
  - `SPEC.md` §4.4: a new device's HPKE key serves PSK mode for one message and base mode after it, which RFC 9180
    allows without a formal proof for modes used in parallel;
  - `SPEC.md` §4.6: `hpke` has no published audit, and `ring`'s audit status is not established here.
- **A finding comes with a test that fails against this code:** a test in `tests/`, or a vector the crate mishandles.
  `cargo test` runs everything. Without a failing test, a finding is a question.

## The range

The service is live, and this spec describes its API, but its code is not published. The range is about what you may
test against, not about which code is public.

**In range:**
- this repo: the spec, the crate and its vectors, built and run on your own machine;
- what your own device sends, captured as `CHECK.md` describes;
- your own vault on Aeyo's vault service, used through the app, at the pace a person uses it.

**Out of range:**
- anyone else's vault, data or device, or any attempt to reach them;
- load, flooding, fuzzing or scanning of Aeyo's servers. Test the format against the vectors and your own build;
- social engineering of Aeyo, or of anyone who uses it.

**Safe harbor:** Aeyo will not take legal action over research that stays in this range and is reported to Aeyo first.

## Reporting a problem

Write to hello@aeyo.app, with the failing test. Please give Aeyo time to fix a problem before you publish its details.
