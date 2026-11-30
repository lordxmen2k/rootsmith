# Threat model

What RootSmith defends, what it does not, and what an attacker would
have to do. The point of this document is to make the second list as
long as the first.

## The adversary

Three adversaries, in increasing order of capability.

**A.** An attacker with network access and no credentials. Can read
traffic if it is not encrypted, can attempt to intercept a handshake,
can replay.

**B.** An attacker who can put text in front of the agent. It can
publish a web page, send an email, return a document from a tool, or
own a domain the agent fetches. It cannot run code on the agent host
and cannot read the agent's memory. This is the indirect prompt
injection adversary, and it is the one the design is built around.

**C.** An adversary who has compromised the agent process: it can read
the agent's memory, read its context window, observe its tool calls,
and cause it to emit anything. It has not broken the cryptography; it
has taken over the thing that holds the authority.

**D.** A future cryptographically relevant quantum computer (CRQC). It
can factor RSA moduli and compute discrete logarithms, and it can
break any signature whose security rests on those problems. It cannot
break AES-256 at any useful cost, and it cannot break a hash-based
signature.

## What is defended

### Against A

| Property | Mechanism | Test |
|---|---|---|
| Traffic confidentiality | AES-256-GCM records under keys derived from ML-KEM-768 + X25519 | `test_channel.py` |
| Server authentication | Leaf certificate under the pinned root, ML-DSA + Ed25519 signature over the transcript | `test_a_client_pinned_to_another_root_is_refused` |
| Client authentication | The same, in the other direction, in `client_verify` | `test_both_peers_agree_on_the_transcript` |
| Replay and reordering | Sequence check plus the transcript digest in the AEAD additional data | `test_a_record_out_of_order_is_refused` |
| In-flight modification | AEAD tag over the exact bytes | `test_a_forged_record_is_refused` |

### Against B — the interesting case

This is the adversary the architecture exists for.

| Property | Mechanism |
|---|---|
| The agent cannot leak a credential it does not hold | The key is in the keystore; the model-facing module has no import path to it, enforced by a syntax-tree test |
| The agent cannot exceed its authority | A policy grant list with no default-allow path; anything not granted is denied |
| The agent cannot widen its own authority | `Policy.narrowed()` accepts only shrink-only replacements, and the original stays in force on refusal |
| The agent cannot perform an action it did not declare | The monitor derives the tool from the request's own method and compares it with the signed intent |
| The agent cannot hide what it read | The runtime digests the context it actually supplied; the monitor compares that with the intent's claim |
| The agent cannot act on known-untrusted context | The taint set is checked against the intent's context digests |
| The agent cannot reuse a signed intent for different bytes | The signature covers the request digest and the transcript digest |

Against B, RootSmith does not try to detect the injection. It makes
the injected instruction harmless: the agent can be persuaded to
*propose* anything, and the proposal still has to survive a monitor
that recomputes the action from the request and compares it against a
signature the model never made.

That is the whole bet, and it is a bet that is supported rather than
hoped for: the published defences that detect injection leave a
residual, and the architectural defences that bind authority to effect
are what the literature converges on.

### Against C — a compromised agent

Partial, and the limits are worth stating precisely.

RootSmith does not defend the agent's *judgement*. A compromised
agent can propose a wrong action, and if that action is within the
policy's grants and consistent with the request bytes, the monitor
will allow it. What RootSmith prevents is the agent exceeding the
authority you granted it.

It also cannot prevent the agent from lying about context digests in
an intent record — the monitor catches that only when the runtime's
observed digests differ from the claim. If the agent withholds the
tainted segment from the runtime entirely, the runtime never observes
it, and the monitor has nothing to compare. The mitigation for that is
the sandbox and the approval workflow, not this project.

### Against D — a quantum computer

| Property | Mechanism |
|---|---|
| Key establishment survives | ML-KEM-768 |
| Signatures survive | ML-DSA (FIPS 204) for live use; SLH-DSA (FIPS 205) where the claim must be "not crackable" |
| Bulk encryption survives | AES-256 retains about 128 bits against Grover search |
| Audit seals survive | The seal is made with SLH-DSA, whose security reduces to preimage resistance |
| A classical signature cannot be forged | Composite signatures mean the classical half is not sufficient |

The residual risk is the **anchor**. A post-quantum signature is only
as strong as the key that signs the certificate above it. If the root
is Ed25519, the chain is forgeable in twenty years regardless of the
leaves. That is why the root is signed with SLH-DSA and why the
migration of the anchor is a separate, dated project.

## What is not defended

**Prompt injection itself.** Not detected, not prevented, not
mitigated at the model. The scrubber removes credential-shaped strings
on a best-effort basis and says so. The mitigation is the
architecture: a persuaded model has nothing to steal and no authority
to misuse.

**A compromised endpoint.** If the machine the agent runs on is
compromised at the operating-system level, the model, the keystore
and the plaintext are all available. Hardware attestation narrows this
window; it does not close it.

**Traffic analysis.** Record sizes and timing leak what the traffic
is. The channel does not pad.

**Denial of service.** There is no rate limiting, no quota, no
proof-of-work. A peer can open a connection and send nothing.

**Forward secrecy.** The session keys are derived from the static
long-term key agreement and the transcript. Compromising a leaf key
later does not retroactively expose past sessions, because the
transcript differs — but there is no ephemeral-key exchange on the
Diffie-Hellman side, so a compromised static X25519 private key
combined with a recorded handshake would reconstruct the session. For
long-lived static identities this is a real limitation. The obvious
fix is an ephemeral X25519 key per handshake, which is not implemented.

**Rollback of the audit log.** The chain detects alteration and
deletion from the middle. An adversary that can rewrite the whole
log and re-seal it needs the seal key, so this is contained — but the
log's *anchor* has to be published somewhere the adversary cannot
rewrite, or the seal is only as good as its storage.

**Side channels.** The implementations are not constant-time. On a
shared machine with a hostile co-tenant this matters.

**The "any" signature policy.** A suite with a quantum-resistant
member and a classical member, verified under an `"any"` policy, is
only as strong as the classical member once a CRQC exists. RootSmith
refuses to *construct* an `"any"` suite with no quantum-resistant
member, but it cannot stop an operator from choosing `"any"` on a
mixed suite. Use `"all"`.

## Operational mistakes that void the design

The cryptography is the easy part. These are the ways to get hurt.

**Leaving the root key on a connected machine.** The root is the whole
trust domain. It should be offline, and leaf issuance should be an
occasional manual act.

**Letting the agent run as the same user as the keystore.** Then the
keystore is not a boundary. Run the agent under a different account,
and use a hardware backend.

**Skipping the monitor.** Signing intents and then executing them
without a monitor reduces RootSmith to a signing service with extra
steps. The monitor is the security.

**Trusting the scrubber.** It removes patterns, not malice. Treat it
as a hygiene measure.

**Using `"any"` on a mixed suite.** See above.

**Running the channel on the public internet.** RSCP/1 is not audited.
Use TLS 1.3 with post-quantum key exchange, and use RootSmith's
channel inside a private network or as a session layer over something
already audited.

**Forgetting that the anchor is the weak link.** A post-quantum
leaf under a classical root buys nothing after the CRQC arrives.
