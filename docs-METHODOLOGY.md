## Independent verification plan for `MMF-PQ-HYBRID-1`

I maintain Clearance, a crash-test harness for payment-capable agents, and I offered to run an independent check on this profile. This is the plan I will follow, posted before the first run so the result is checkable rather than asserted.

### Scope

Verify-only. I am not implementing signing, and I am not reimplementing ML-DSA. The primitive comes from a library, named in the result; what I write is the protocol layer, taken from this draft and the vector files. I have read the draft's prose and the vectors. I have not read the logic of `ts/src/pq.ts` or the Python side, and if a vector turns out to be ambiguous I will say which sentence left it open rather than reading their code to settle it.

### Stack

Go, with `github.com/cloudflare/circl/sign/mldsa/mldsa87` (BSD-3-Clause). Neither implementation uses it, which is the point. If it turns out not to cover a construction this profile needs, I will say so before running anything rather than swapping the primitive mid-run.

### The subset

The twelve vectors published under `spec/drafts/vectors/` at `e55b4853`:

| file | vectors |
|---|---|
| `pq-credential-policy.json` | PQ-D01, PQ-D02, PQ-D03, PQ-X01, PQ-X02, PQ-C04, PQ-C05 |
| `pq-credential-sign.json` | PQ-C01, PQ-C02, PQ-C03 |
| `pq-cross-node.json` | PQ-XV-NODE-1 |
| `pq-cross-python.json` | PQ-XV-PY-1 |

`PQ-E`, `PQ-R` and `PQ-L` from the section 6 plan are not published yet, so they are outside this run. I will name them as untested in the result rather than letting their absence read as a pass.

### The comparator

Two fields per vector, and both have to match:

1. the verdict, and
2. the reason string, exactly as the vector states it.

A rejection for the wrong reason is a divergence, not a pass. That is the substance of section 3.4. PQ-D01 through PQ-D03 must fail with `PROFILE_DOWNGRADE` rather than a generic signature error, and the two hybrid components must fail distinguishably, `invalid ed25519 signature` against `invalid ml-dsa signature`.

### The threat model

Separately from the vectors, I will review the downgrade and cross-profile replay sections of the draft and say which claims the vectors do and do not establish. A passing vector shows the implementation rejects one shape. It does not show that shape is unattackable, and the two should not be read as the same statement.

### What I will count

Vectors attempted, verdicts matched, reason strings matched, and divergences, each with its vector ID. Ambiguities in the draft go on the same list, because part of a reviewer's job is saying which sentence did not determine an answer.

### What I will report if the implementation holds

The same comment, with the same specificity: the count, the comparator, the vectors, the stack, and what I did not test. A pass is a result and it will be stated as plainly as a break would be. If a divergence looks security-relevant it goes to shedrack.aji@doztra.ai under SECURITY.md first, and stays private until it is fixed.

### Environment

A clean clone pinned to the commit above, in an isolated directory, with no network access during the run beyond fetching the Go module once.
