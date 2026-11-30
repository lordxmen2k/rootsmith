# Dependency ledger

"Without relying on corporations" is a claim that is worth exactly as
much as the list of things it excludes. This is that list, audited.

## What RootSmith needs

| Dependency | Licence | Why | Can it be replaced? |
|---|---|---|---|
| `pqcrypto` | MIT | Wraps liboqs; implements FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA) | Yes — `rootsmith.pqc` is a thin registry over it. Any liboqs binding works. |
| `cryptography` | Apache-2.0 / BSD | AES-256-GCM and X25519, both classically safe against quantum search | Yes — these are the only two primitives used from it |
| Python standard library | PSF | Hashing, HMAC, sockets, JSON | — |

Two third-party packages. Both open source, both auditable, neither
requires an account, a licence server, a phone-home, or a network.

## What RootSmith refuses to depend on

| Dependency | Where it normally comes from | RootSmith's position |
|---|---|---|
| A certificate authority | a commercial CA, or the WebPKI | **none** — `rootsmith anchor init` forges a self-signed root; nothing outside your directory is trusted |
| A browser or OS trust store | a browser vendor | **none** — your root is pinned by your code, in `ChannelConfig.root` |
| A public transparency log | a CT log operator (Google, Cloudflare, Let's Encrypt) | **none** — the audit log is yours; the chain is local |
| A consensus network or ledger | a blockchain | **none** — there is no chain, no consensus protocol and no validator set anywhere in this codebase |
| A cloud attestation service | the cloud provider's attestation infrastructure | **none** — attested TLS is optional and you would verify against your own hardware |
| A DNS operator | the DNS root zone operators | **none** — DNSSEC is explicitly out of scope and untouched by this project |
| A commercial PKI or HSM | a vendor | **not required** — the file backend is sufficient to start; `KeyCustody` is the interface for hardware |
| A timestamping authority | a commercial TSA | **none** — the audit seal carries its own signed timestamp in the entry |
| A key management service | a cloud KMS | **not required** — keys live in the local keystore |
| An identity provider | Okta, Auth0, Entra | **none** — the trust domain is a directory of your own |
| A model provider | an AI vendor | **none** — the model is a proposer and is not trusted with anything |

## What RootSmith does contact

Only the peer it was told to connect to. There is no telemetry, no
update check, no phone-home, no crash reporter and no licence
validation. Running the demo on a machine with its network cable
removed produces identical output.

Verify it:

```sh
python -m rootsmith.demo          # no network required
```

## Why not a blockchain

Three reasons, and the first is the only one that matters.

**It does not address the quantum threat.** A blockchain orders
records. The quantum adversary breaks signatures. Put a certificate on
a chain, sign it with RSA, and the chain does not help. Sign it with
ML-DSA and the chain is redundant.

**The problem it was meant to solve was already solved.** The
append-only, publicly auditable certificate log is Certificate
Transparency, standardised in RFC 6962 and RFC 9162, and deployed
since 2013. The blockchain-PKI literature from 2014 to 2019 — Certcoin,
CertLedger, BlockPKI, CertChain — was written because the authors
believed CT's log operators were a centralised trust problem. The
research since has gone the other way: transparency logs with multiple
independent operators and witnesses, not consensus networks.

**It made the revocation problem worse.** Revocation is the one
operation that must be mutable and expirable. The most careful
blockchain-PKI proposal states plainly that designing a satisfactory
revocation system "has proven to be an extremely challenging task" and
puts it outside the scope of the paper.

RootSmith keeps the property the blockchain instinct was reaching for
— an append-only, publicly auditable record of what was issued — and
implements it as a hash-chained log with a Merkle root and a
post-quantum seal. That is the same security property with a
mechanism that can actually express revocation.

## What a blockchain would still be good for

If the trust domain spans organisations that do not share a directory
and do not trust each other's operators, a distributed anchor is
reasonable. That is a different problem from "secure my own data
without a corporation", and RootSmith does not solve it. Writing a
credential to a public ledger does not make the credential
unforgeable; it only makes the revocation harder.
