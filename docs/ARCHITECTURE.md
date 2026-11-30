# Architecture

This document explains how the pieces fit and why each choice was made.
The README says what the project does; this says why it is built this
way.

## The shape of the problem

An AI agent that talks to a protected service needs three things at
once, and ordinary designs give it two out of three.

1. **The ability to act** — a credential the server will accept.
2. **The inability to exceed its authority** — the credential must not
   permit more than it should.
3. **Assurance that the action was really intended** — the thing the
   agent did is the thing it was asked to do, and not something an
   attacker persuaded it to do instead.

Most designs give (1) and (2) and leave (3) to the model's judgement.
That is the gap. Prompt injection research in 2026 is unanimous on the
shape of the problem: in a production-representative six-agent system,
67 per cent of agents were vulnerable to at least one scope violation
*even with system-prompt guardrails*, and indirect injection through
tool output succeeded in 43 per cent of attempts. One model was
observed verbally identifying the injection before complying with it.

So the design assumption is not "the model will refuse". The design
assumption is "the model will eventually be persuaded, and the system
must be indifferent to that".

## The five layers

```
   ┌─────────────────────────────────────────────────────────┐
   │  model          proposes an intent. holds no key.       │
   ├─────────────────────────────────────────────────────────┤
   │  signer         holds the key. signs the intent.       │
   ├─────────────────────────────────────────────────────────┤
   │  monitor        decides. recomputes from the request.   │
   ├─────────────────────────────────────────────────────────┤
   │  channel        carries the request. authenticates      │
   │                 both ends. binds the transcript.        │
   ├─────────────────────────────────────────────────────────┤
   │  trust domain   one root you forged. nothing else.      │
   └─────────────────────────────────────────────────────────┘
```

Each layer is separately testable and separately replaceable. The
monitor does not know about the channel; the channel does not know
about the monitor; the model knows about none of them except the
monitor's verdict.

## The intent record

The central artefact. A structured statement of what is about to happen,
with three fields that do the real work:

- `context_digests` — the digests of the context segments the actor
  read.
- `request_digest` — the SHA-256 of the exact request bytes.
- `transcript_digest` — the running digest of the channel.

A signature over the intent alone proves only that somebody asserted
an intent. Bound to the request bytes and the transcript, it proves
that *this* actor, in *this* channel, asserted *this* action over
*these* bytes. Replay against different content fails.

The record is canonicalised with `rootsmith.canon`, a strict subset of
RFC 8785. Object keys are sorted by UTF-16 code unit, there is no
insignificant whitespace, and **floating-point values are rejected
rather than normalised**. RFC 8785 does specify a canonical form for
doubles, but it is a well-known source of cross-implementation
disagreement, and a security protocol does not need them: every
quantity that could be fractional in RootSmith is carried as an integer
count or a string.

## The reference monitor

Three properties, each enforced rather than assumed.

**Least privilege as a set of grants.** A policy is a list of grants;
a grant names a tool and constrains its parameters. Anything not
granted is denied. There is no default-allow path.

**The action space may only shrink.** `Policy.narrowed()` accepts a
replacement policy only if every grant in it is at least as tight as
some grant in the original, and only if it does not drop a
known-untrusted context digest. A model that tries to widen its own
permissions gets an exception and the original stays in force. The
comparison is deliberately conservative: a constraint type that is new
on one side is treated as not comparable, and therefore rejected.

**The intent must match the request.** The monitor derives the tool
from the request's own HTTP method — `GET` becomes `http:GET` — and
compares it with the signed intent. It compares the intent's
`resource` with the request's path. Neither value is read from
anything the model wrote. A model that signs an intent for
`http:GET /patients/42` and then sends `http:DELETE /patients/42` is
caught by arithmetic, not by persuasion.

There is a fourth check that is the one the model cannot route
around. The runtime computes the digests of the context segments it
actually handed over, and the monitor compares them with the digests
the intent claims. A model that conceals what it read is caught,
because the runtime knows what it read. This is the difference between
a signed assertion and an attributable one.

## The channel

RSCP/1 is small on purpose. The handshake:

```
C -> S   client_hello    kem_pub, x25519_pub, nonce, cert
S -> C   server_hello    kem_ct,  x25519_pub, cert
S -> C   server_verify   signature over the transcript so far
C -> S   client_verify   signature over the transcript so far
```

Each signature is in its own frame, so a signature always covers a
transcript prefix that excludes the signature itself. This is the
shape TLS 1.3 uses with `CertificateVerify`, and it is what makes the
two sides agree on what was signed.

The session key is derived from **two** shared secrets: an ML-KEM-768
decapsulation and an X25519 exchange, concatenated and expanded with
HKDF-SHA-256, salted with the transcript hash. Either half being
broken in the future does not yield the session key. This is the
construction the IETF standardised for TLS 1.3 in RFC 10024.

Both halves are ephemeral, and that is a deliberate choice rather than
an incidental one. The client generates a fresh ML-KEM key pair and a
fresh X25519 key pair for each handshake; the server generates its own
X25519 key pair and its own encapsulation key. The pairs are discarded
when the handshake ends. The certificates carry signature keys only, so
there is no long-term agreement key in the system to compromise, and
the session-key derivation reads the transcript and the shared secret
and nothing else.

The consequence is forward secrecy against a later compromise of a
leaf key or of the root. It is worth being precise about the reason,
because the intuitive one is wrong: it is not that each session has a
different transcript — the transcript is public, and an adversary has
a copy. The transcript is a salt. The secret is the ephemeral shared
secret, and that is what is gone.

The cost is that a session cannot be resumed. A resumed session is a
new handshake with new keys, which is the right answer and is not
free: the X25519 exchange and the ML-KEM encapsulation are paid on
every connection.

Records are AES-256-GCM with a counter nonce and the direction label,
sequence number and transcript digest in the additional authenticated
data. Reordering is rejected by the sequence check; replay onto a
different session is rejected by the transcript digest in the AAD.

One implementation detail that is easy to get wrong and was, in fact,
got wrong here first: the handshake and the channel must share **one**
framer. Two buffers over one socket each hold part of the stream, and a
handshake frame coalesced with the first record in a single TCP segment
is silently lost. The symptom is an intermittent hang, which is the
kind of bug that survives a test suite that only runs the happy path
once.

A second one is easier to miss because the library usually catches it
first: a peer that sends a low-order X25519 public key drives the
classical half of the agreement to a value that peer also knows. The
shared secret is therefore checked and a degenerate one is refused,
rather than relying on whichever backend happens to be installed to
reject it.

## Certificates

Not X.509. The deployed X.509 toolchains cannot sign with ML-DSA, and
X.509's extension machinery would be carrying a payload nothing here
reads. A RootSmith certificate is a canonical JSON document with one
extra member, `signatures`, holding one signature per algorithm in the
suite. The signed bytes are the canonical form of the document with
`signatures` removed, so the signature covers every field except
itself.

The distinction the verifier has to get right: a certificate carries
two sets of keys. `public_keys` are the *subject's* keys, used by
others to check signatures the subject makes. `signatures` were made by
the *issuer*. Conflating them is the classic way to write a verifier
that always fails, or worse, always passes.

The format is deliberately not a general-purpose PKI. One issuer, one
trust domain, root to leaf, no name chaining. That is the whole scope
of what RootSmith needs, and anything wider would be a general PKI
with all of the general PKI's problems.

## Key custody

The keystore is the only module that reads private key material, and
the model-facing module does not import it. There is a test that
enforces this by walking the syntax tree, because a boundary that is
only a convention is not a boundary.

On disk: one file per (identity, algorithm) pair, mode 0600, inside a
directory of mode 0700. The metadata file carries no secret material.

The file backend is honest about being a file backend. On a machine
where the agent runs with the same privileges as everything else, an
attacker who can read the agent's memory can probably read these files
too. `KeyCustody` is the interface an HSM or PKCS#11 token implements,
and swapping it changes nothing above.

## Data at rest

Three keys, not one, because a KEM cannot encrypt an existing secret.

```
   ML-KEM-768  --->  shared secret  --->  KEK  --->  wraps  --->  data key  --->  AES-256-GCM
```

The random data key encrypts the payload. The data key is wrapped
under a key-encryption key derived from the ML-KEM shared secret. Only
the holder of the recipient's ML-KEM private key can unwrap it.

The middle layer is what makes rewrapping possible. When the wrapping
key has to change — a recipient leaves, a policy changes, a migration
to a different post-quantum algorithm happens — the payload does not
have to be decrypted and re-encrypted. The old wrapper is opened once,
the data key is re-wrapped under a new KEM shared secret, and the
payload ciphertext is written back byte for byte. For a large archive
that is the difference between minutes and days, and the test suite
asserts the payload ciphertext is unchanged.

AES-256 for the payload is not an oversight. Grover's algorithm turns a
256-bit key search into an approximately 128-bit search, which is out
of reach; the symmetric layer was never the exposure. The exposure was
always the key agreement and the signature, and those are what moved.

## The audit log

Three mechanisms, doing three different jobs.

**The chain.** Each entry commits to the hash of the entry before it.
Altering an entry changes its hash, which changes the next entry's
commitment, and so on. Removing a suffix is detectable because the
head no longer matches.

**The root.** A Merkle root over the entry hashes commits to the whole
history in 32 bytes. That is what makes the log publishable: a witness
proves one entry was in the log without disclosing the rest.

**The seal.** The root is signed with SLH-DSA. This is the part that
must survive a future quantum adversary. An Ed25519 seal would prove
nothing in twenty years, because an adversary with a cryptographically
relevant quantum computer could produce a valid Ed25519 signature over
a root of their own choosing and backdate it. SLH-DSA's security
reduces to hash preimage resistance, which quantum search does not
break.

The seal carries the entry count as well as the root, so truncation and
replacement are both visible. And the seal check verifies the chain
first: the root is computed over stored entry hashes, so an entry
altered in place leaves the root untouched and only the chain check
notices. Checking the seal without the chain would report a tampered
log as intact — a bug this project had, until the test suite found it.

## What the AI is for

The model is good at the semantic question — *is this request the thing
the user referred to?* — and bad at the authorisation question — *is
this request permitted?* So the model proposes, and a deterministic
reference monitor disposes. The evidence for that split is
quantitative: a symbolic privilege policy written by a human reached
0.00 per cent attack success on the reference benchmark, while the
same policy generated by a language model reached 1.02 per cent.

The scrubber in `rootsmith.agent` is a second line of defence, not the
first. The first line is that the credential never enters the model's
context at all.

## What would have to be true for this to be worth building

- That you are willing to be the trust anchor, with the operational
  discipline that implies. The root key offline, leaf issuance
  automated, revocation real.
- That your estate is small enough that a bespoke certificate format
  is acceptable. RootSmith is for a clinic, a law firm, a research
  group, a family. It is not for the public web, and it was never
  meant to replace the WebPKI.
- That you can put a deterministic monitor in the path of every
  consequential action. Without that, the signing layer adds nothing.
