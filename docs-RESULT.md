## Independent verification: result

**Twelve vectors, twelve matched, no divergences.** Posted against the plan above, so the comparison is with a committed comparator rather than one chosen after seeing the result.

### What I ran

A verify-only implementation of the protocol layer, in Go 1.27.5, against `spec/drafts/vectors/` at `e55b4853be7e7027ae7e216a0c1335228bb8d0d6`. The ML-DSA-87 primitive is `github.com/cloudflare/circl/sign/mldsa/mldsa87` v1.6.5. Neither published implementation uses Go, and the protocol layer was written from the draft and the vector files rather than from their code.

| vector | expected | produced |
|---|---|---|
| PQ-D01, PQ-D02, PQ-D03 | `PROFILE_DOWNGRADE` | `PROFILE_DOWNGRADE` |
| PQ-X01 | `invalid ed25519 signature` | `invalid ed25519 signature` |
| PQ-X02 | `invalid signature` | `invalid signature` |
| PQ-C04, PQ-C05 | `credential valid` | `credential valid` |
| PQ-C01 | valid, payload known | payload reproduced byte for byte, both signatures verify |
| PQ-C02 | `invalid ed25519 signature` | `invalid ed25519 signature` |
| PQ-C03 | `invalid ml-dsa signature` | `invalid ml-dsa signature` |
| PQ-XV-NODE-1, PQ-XV-PY-1 | valid | credential and checkpoint both verify |

Two details worth recording. The constructed payload matched the `payload_hex` in PQ-C01 exactly, which fixes the field encoding independently of the signatures. And the verifier is not a no-op: corrupting the first byte of PQ-C04's Ed25519 signature turns it into `invalid ed25519 signature` and the divergence is caught.

### What this does not establish

`PQ-E`, `PQ-R` and `PQ-L` from the section 6 plan are not published, so nothing here says anything about evidence checkpoints under attack, key rotation, or classic regression with PQ code installed. Signing is untested, since this implementation does not sign. The cross-verification vectors cover the checkpoint's signature, not its coverage: no chain is supplied, so the section 3.3 recomputation over `record_count` records is not exercised.

### Three gaps found

**1. `expected_pq_public_key` is in the vectors, absent from the draft, and never exercised.** Every one of the seven policy vectors carries it in `inputs.verifier`, and the draft does not mention it once. No vector presents an artifact whose PQ key differs from the verifier's expectation, so the rejection rule for a swapped or substituted PQ key is undefined. This is the one gap I would treat as security-relevant rather than bookkeeping: a verifier that ignores the expected key accepts any self-consistent credential, which is the shape the downgrade work exists to prevent. The draft states the concept once, as a trusted-key pair, and does not say what a mismatch produces. **Reported to the maintainer privately, before this comment, under the disclosure path in `SECURITY.md`.** I did not treat it as a live vulnerability, because I could not demonstrate one and I will not claim more than I tested.

**2. Checkpoint coverage is signed but not tested.** The cross vectors carry a checkpoint with `head_hash` and `record_count`, and its signature verifies. Nothing recomputes the chain, so a checkpoint that covers fewer records than it claims is not caught by these vectors. Section 3.3 makes coverage the property that matters, and it has no vector yet.

**3. The canonical-number rule is only defined for integral values.** Every number in every vector is integral, where dropping the trailing `.0` is enough. A fractional `expires_at` or `timestamp` has no vector, so two implementations could agree on all twelve vectors and still disagree on the first non-integral value they see. One vector with a fractional timestamp would close it.

### The threat model

On downgrade, the vectors do establish the ordering that section 3.4 relies on: D01 to D03 are rejected as `PROFILE_DOWNGRADE` and not as a signature failure, so the profile requirement is checked before any signature and a stripped or weaker-declared artifact cannot be walked down. D02 is the sharper of the three, since the artifact claims the hybrid profile and is rejected for the empty component rather than for the claim.

On cross-profile replay, X01 and X02 establish that the profile field inside the signed message does its job in both directions: a classic signature cannot ride on a hybrid payload, and a hybrid signature does not verify as classic. X02 also confirms the ordering from the other side, since under a hybrid requirement the same artifact is rejected as a downgrade before verification runs.

What the vectors do not establish is that the downgrade surface is closed. Gap 1 is exactly a hole in it, and the absence of `PQ-E` means the evidence half of the profile has no adversarial vector at all.

The implementation is public at https://github.com/Selliksss/mandata-pq-verify, and the run reproduces from a clean clone with `./run.sh` against the pinned commit. I will run the remaining groups when they are published.
