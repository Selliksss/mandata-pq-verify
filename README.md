# mandata-pq-verify

An independent, verify-only implementation of Mandata's `MMF-PQ-HYBRID-1` profile (hybrid Ed25519 +
ML-DSA-87), run against the profile's published vectors.

**Not affiliated with Mandata.** This is a third-party check, written for the call for independent
validation in [mandataformat/mandata#48](https://github.com/mandataformat/mandata/issues/48). The
profile itself is marked `EXPERIMENTAL` and not for production, and nothing here changes that.

## What it does

It verifies credentials and checkpoints under the profile, and it reports the verdict together with
the reason string, because the profile's section 3.4 is about *why* something is rejected and not
only whether. A rejection for the wrong reason counts as a divergence.

It does **not** sign, and it does **not** reimplement ML-DSA. The PQ primitive is
[`github.com/cloudflare/circl/sign/mldsa/mldsa87`](https://pkg.go.dev/github.com/cloudflare/circl/sign/mldsa/mldsa87),
chosen because neither published implementation uses Go.

## Reproduce

```bash
./run.sh
```

`run.sh` clones Mandata at the pinned commit, checks it out, and runs the verifier against
`spec/drafts/vectors/` and `spec/vectors/`. Expected output:

```
vectors run: 12   matched: 12   divergences: 0
```

Pinned commit: `e55b4853be7e7027ae7e216a0c1335228bb8d0d6`

## Scope

Covers the twelve published vectors:

| file | vectors |
|---|---|
| `pq-credential-policy.json` | PQ-D01, PQ-D02, PQ-D03, PQ-X01, PQ-X02, PQ-C04, PQ-C05 |
| `pq-credential-sign.json` | PQ-C01, PQ-C02, PQ-C03 |
| `pq-cross-node.json` | PQ-XV-NODE-1 |
| `pq-cross-python.json` | PQ-XV-PY-1 |

Not covered: `PQ-E`, `PQ-R` and `PQ-L` from the section 6 plan are unpublished; signing is untested;
and the cross-verification vectors cover a checkpoint's signature but not its coverage, since no
chain is supplied.

## The verifier can fail

`N/N matched` means nothing until the verifier has been shown to reject. Corrupting the first byte of
PQ-C04's Ed25519 signature turns the run into a divergence with reason `invalid ed25519 signature`.
That check was run before the result was written up.

## Result

See [`docs-RESULT.md`](docs-RESULT.md) for the full result and the three gaps a clean run does not
close. One of them, the unexercised `expected_pq_public_key`, was reported privately to the maintainer
first, as the posted methodology said it would be.

## Layout

- `main.go` — the protocol layer. Written from the draft and the vector files, not from the reference
  implementations.
- `docs-METHODOLOGY.md` — the plan, posted under the issue before the first run.
- `docs-RESULT.md` — the result.

## License

MIT. See `LICENSE`.
