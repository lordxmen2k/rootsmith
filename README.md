# RootSmith

**Self-hosted, quantum-safe security for people and small organisations.**
No certificate authority. No browser trust store. No cloud provider. No
consortium of nodes validating each other's blocks. You are the trust
anchor.

RootSmith is an open-source toolkit for securing your own data and your
own channels with post-quantum cryptography, and for letting an AI agent
act on your behalf without being able to act *for* an attacker.

```sh
pip install pqcrypto
python -m rootsmith.demo
```

The demo runs the whole system against itself and prints what happened.
No certificate authority, browser, cloud provider or network service is
contacted at any point.

---

## Why this exists

Three dependencies are baked into ordinary web security, and all three
are corporate:

| Dependency | Who controls it today | RootSmith's answer |
|---|---|---|
| Who may say a certificate is valid | a browser vendor's root store, or a commercial CA | you forge your own root; the leaf certificates it signs are the only thing anybody trusts |
| Who may say a name resolves to a host | the DNS root zone operator | out of scope: DNSSEC has its own post-quantum migration, and RootSmith does not touch it |
| Who may say a machine is trustworthy | the attestation service of the cloud that hosts it | your own hardware attestation, or none |

This project is for the case where none of those are acceptable: a
clinic that wants its patient records encrypted under keys it holds, a
law firm that cannot send records to a third party's certificate
authority, a person who wants their own infrastructure to survive both
a quantum computer and a company going out of business.

It is also for the case where the thing holding the credentials is an
AI agent, which is the actual hard problem now.

## What it does

```
   the model proposes            a signer signs              a monitor disposes
   (no key, no authority)         (holds the key)             (deterministic)
   ┌───────────────────┐          ┌──────────────────┐        ┌───────────────────┐
   │ intent.propose()  │          │ intent.sign()     │        │ monitor.check()   │
   │  action           │  ──────► │  ML-DSA + Ed25519│  ────► │  recomputes the   │
   │  resource         │          │  over the intent  │        │  action from the  │
   │  context digests  │          │  + request bytes │        │  request bytes    │
   └───────────────────┘          │  + transcript    │        └───────────────────┘
                                  └──────────────────┘
```

The separation is the design. The model never holds a key and never
decides whether an action is permitted. A test in
`tests/test_boundaries.py` walks the syntax tree of the model-facing
module and fails if it can reach the keystore, the signature
backends, or any signing identifier. A boundary that is only a
convention is not a boundary.

### The five pieces

**A trust domain you own.** `rootsmith cert` creates a self-signed
root with a composite post-quantum signature, and issues leaves under
it. Nothing outside your directory needs to exist.

**A mutually authenticated post-quantum channel.** `rootsmith channel`
implements RSCP/1: an ML-KEM-768 key agreement combined with X25519,
both peers authenticated with certificates from your trust domain,
records sealed with AES-256-GCM, and a transcript that both sides hash
identically. It is deliberately small enough to read in full. The
agreement keys are generated for each handshake and thrown away when
it ends, so a later compromise of an identity key does not expose the
traffic of earlier sessions.

**Signed intents.** `rootsmith intent` produces a structured statement
of what is about to happen — the action, the resource, the parameters,
which context was read — bound cryptographically to the exact request
bytes and to the channel transcript. A signed intent cannot be
replayed against different content.

**A reference monitor that the model cannot argue with.**
`rootsmith monitor` recomputes the action from the request's own method
and path and compares it with what the signed intent claimed, checks
that the intent's description of the context matches what the runtime
actually observed, refuses known-untrusted context, and enforces a
policy whose action space may only shrink.

**Data at rest, and an audit trail.** `rootsmith sealed` wraps a random
data key under an ML-KEM shared secret and encrypts the payload with
AES-256-GCM; rewrapping rotates the wrapping key without touching the
payload. `rootsmith audit` maintains a hash-chained log, a Merkle root,
and a seal made with SLH-DSA — the hash-based post-quantum signature,
whose security reduces to preimage resistance, so it does not depend on
a lattice conjecture holding.

## The quantum argument, stated precisely

"Quantum safe" is usually a vague claim. Three things in RootSmith are
specific.

**AES-256 is not weakened in any practical way.** Grover's algorithm
turns an *n*-bit key search into roughly an *n*/2-bit search, so
AES-256 retains about 128 bits against a quantum adversary. The bulk
cipher was never the problem.

**Lattice signatures are strong but conjectural.** ML-DSA reduces to
worst-case lattice problems. That is a deep and well-studied
reduction and it is the right default for performance, but it is a
conjecture about algebra, not a proof of impossibility.

**Hash-based signatures are not conjectural.** FIPS 205 makes a
resource claim rather than a bit count: the computational resources
needed to break SLH-DSA are *greater than or equal to* those needed to
break the block cipher. At category 5 that means breaking SLH-DSA is no
easier than breaking AES-256. That is the sense in which something is
"not crackable".

The cost is size: an SLH-DSA signature is 7,856 bytes at category 1
and 49,856 at category 5, against 2,420 for ML-DSA-44. RootSmith
therefore uses **composite ML-DSA plus Ed25519 for live channels and
certificates**, and reserves **SLH-DSA for roots, audit seals and
anything whose verification must outlive the migration**. A hybrid
signature means the channel keeps working while one algorithm is
retired, and the classical half is the one that will eventually be
forgeable — which is exactly why it must never be the only one.

## What is verified, and what is not

Honest accounting, because the difference matters.

**Verified by the test suite (71 tests, all passing).**

- ML-KEM-768, ML-DSA-65 and SLH-DSA-SHA2-128s round-trip and detect
  tampering.
- A composite signature fails if any component fails.
- An `"any"`-policy suite with no quantum-resistant member is refused
  at construction time.
- A missing post-quantum backend raises rather than falling back.
- A root self-verifies; a leaf verifies under its root and fails under
  another.
- A tampered certificate, an expired certificate and a
  classical-only certificate are all rejected.
- A signed intent bound to different request bytes is rejected; a
  tampered intent is rejected; an expired intent is rejected.
- The monitor refuses a mismatched action, an ungranted tool, a path
  outside the grant, a misdescribed context and known-untrusted
  context.
- A policy that widens the action space is refused; one that narrows it
  is accepted; one that drops a known-untrusted digest is refused.
- A channel record corrupted in flight is refused; a record replayed out
  of order is refused; a client pinned to the wrong root is refused
  during the handshake.
- The channel's agreement keys are generated per handshake: the same
  identity twice derives two different session keys, and no long-term
  key reaches the key derivation at all.
- A peer that offers a low-order Diffie-Hellman key is refused rather
  than allowed to collapse the classical half of the agreement.
- Sealed data opens, fails with the wrong key, and rejects a modified
  ciphertext; rewrapping leaves the payload ciphertext byte-identical.
- The audit chain detects alteration and deletion; the seal detects a
  changed log and a truncated log.

**Not done, and stated plainly.**

- **The channel is not audited.** RSCP/1 is an independent
  implementation of a small protocol, and it has had exactly one
  reviewer: me. Do not put it on the public internet.
- **The file keystore is not a hardware boundary.** On a machine where
  the agent runs with the same privileges as everything else, an
  attacker who can read the agent's memory can probably read the key
  files. The backend exists so the architecture is right and so the key
  can move behind a real boundary later; implement `KeyCustody` for
  your HSM or token and nothing above it changes.
- **Prompt injection is not solved.** The scrubber is best-effort and
  says so. The closed surface is that the credential never enters the
  model's context at all.
- **The certificate format is not X.509.** It is a deliberate choice:
  the deployed X.509 toolchains cannot sign with ML-DSA, and this
  project needs one trust domain, not a general PKI.
- **Data at rest has no forward secrecy.** A sealed file is wrapped to
  a long-term recipient key, because that is what makes rewrapping
  possible without touching the payload. A later compromise of the
  recipient's ML-KEM private key opens every file ever sealed to it.
  The channel does not have this property; the sealed envelope does,
  and the difference is deliberate.
- **No independent review.** Nothing here has been audited by anyone
  but its author.

## Install and run

```sh
pip install pqcrypto            # the only runtime dependency beyond the stdlib
pip install -e .                # or: export PYTHONPATH=src
python -m rootsmith.demo
```

Requires Python 3.9 or later. The post-quantum backend is `pqcrypto`,
which wraps liboqs and implements FIPS 203, 204 and 205.

### A five-minute tour

```sh
# 1. forge a trust domain
rootsmith anchor init --dir ./vault --name "Clinic Root"

# 2. issue a leaf for the server
rootsmith anchor issue --dir ./vault --id server --name "clinic-api" \
    --out server.json

# 3. the model proposes an action, bound to the bytes it is about to send
rootsmith intent propose --actor agent://planner --subject patient/42 \
    --action http:GET --resource /patients/42/discharge \
    --params '{"path":"/patients/42/discharge"}' \
    --request examples/request.bin --out intent.json

# 4. a signer, holding the key the model cannot reach, signs it
rootsmith intent sign --dir ./vault --id server --intent intent.json \
    --out intent.signed.json

# 5. the monitor decides
rootsmith monitor check --policy examples/policy.json \
    --intent intent.signed.json --request examples/request.json

# 6. and the intent verifies on its own terms
rootsmith intent verify --cert server.json --intent intent.signed.json \
    --request examples/request.bin
```

`rootsmith --help` lists the rest: `channel serve`, `channel client`,
`sealed wrap`, `sealed unwrap`, `sealed rewrap`, `audit append`,
`audit verify`, `audit seal`, `audit check`, and `algorithms`.

## The dependency ledger

The claim "without relying on corporations" is worth exactly as much as
the list of things it excludes. See `docs/DEPENDENCIES.md` for the
full accounting.

| Dependency | Status |
|---|---|
| A certificate authority | **none** — you are the CA |
| A browser or OS trust store | **none** — your root, pinned by you |
| A cloud provider's attestation service | **none** — your own hardware, or none |
| A DNS operator | **none** — DNSSEC is out of scope and untouched |
| A ledger or consensus network | **none** |
| A commercial PKI or HSM | **none required** — the file backend is enough to start; swap in hardware behind the same interface |
| A post-quantum library | **`pqcrypto`** — open source, wraps liboqs, NIST standard algorithms |
| A symmetric cipher | **`cryptography`** — AES-256-GCM and X25519 |
| Anything that phones home | **none** — no telemetry, no network calls outside the channel you open yourself |

## Licence

Apache License 2.0. See `LICENSE`.

## Documentation

- `docs/ARCHITECTURE.md` — how the pieces fit, and why each choice
- `docs/THREAT-MODEL.md` — what is defended, what is not, and the
  attacks the design does not stop
- `docs/DEPENDENCIES.md` — the full list of what RootSmith needs and
  what it refuses
