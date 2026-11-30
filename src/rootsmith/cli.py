"""The ``rootsmith`` command.

Everything the library does is reachable from here, and every command
that needs a private key goes through the keystore. The commands that
an AI agent would be given access to -- ``intent propose`` and
``monitor check`` -- cannot reach key material at all.
"""

from __future__ import annotations

import argparse
import binascii
import json
import os
import sys
from typing import Dict, List, Optional

from . import canon
from .agent import Proposer, observe_context, scrub_context
from .audit import AuditLog
from .cert import build_root, issue_leaf, load_certificate, verify_certificate
from .intent import IntentRecord, bind_request, sign_intent, verify_intent
from .keystore import Keystore
from .monitor import Policy
from .pqc import ALGORITHMS, Kem, SignerSuite
from .sealed import open_data, rewrap, seal_data

DEFAULT_SUITE = ("ML-DSA-65", "Ed25519")


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _suite(names: str, policy: str = "all") -> SignerSuite:
    return SignerSuite([n.strip() for n in names.split(",") if n.strip()],
                        policy=policy)


def _state(directory: str) -> Keystore:
    return Keystore(os.path.join(directory, "keys"))


def _load(path: str) -> Dict:
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def _save(path: str, data: Dict) -> None:
    directory = os.path.dirname(os.path.abspath(path))
    if directory:
        os.makedirs(directory, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2, sort_keys=True)


def _read_bytes(path: str) -> bytes:
    with open(path, "rb") as handle:
        return handle.read()


# ---------------------------------------------------------------------------
# commands
# ---------------------------------------------------------------------------

def cmd_algorithms(args) -> int:
    print("%-22s %-12s %-10s %s" % ("algorithm", "kind", "standard",
                                     "quantum-resistant"))
    for name in sorted(ALGORITHMS):
        spec = ALGORITHMS[name]
        print("%-22s %-12s %-10s %s" % (name, spec.kind, spec.standard,
                                          spec.quantum_resistant))
    return 0


def cmd_anchor_init(args) -> int:
    directory = os.path.abspath(args.dir)
    os.makedirs(directory, exist_ok=True)
    keystore = _state(directory)
    suite = _suite(args.suite)
    keys = suite.keygen()
    keystore.put_suite("root",
                       {n: k.secret for n, k in keys.items()},
                       {n: k.public for n, k in keys.items()})
    root = build_root({"common_name": args.name}, suite,
                      {n: k.secret for n, k in keys.items()},
                      {n: k.public for n, k in keys.items()})
    root_path = os.path.join(directory, "root.json")
    _save(root_path, root.to_dict())
    print("trust domain created")
    print("  root certificate : %s" % root_path)
    print("  root key material : %s (mode 0600)"
          % os.path.join(directory, "keys"))
    print("  signing suite     : %s (policy %s)"
          % (", ".join(suite.names), suite.policy))
    print()
    print("Keep the root key offline. Everything else may be issued from it")
    print("and then the root can be moved to cold storage.")
    return 0


def cmd_anchor_issue(args) -> int:
    directory = os.path.abspath(args.dir)
    keystore = _state(directory)
    root = load_certificate(_load(os.path.join(directory, "root.json")))
    # the leaf's key suite; the certificate is signed with the root's
    suite = _suite(args.suite) if args.suite else _suite(
        ",".join(root.signer_algorithms))
    keys = suite.keygen()
    keystore.put_suite(args.id,
                       {n: k.secret for n, k in keys.items()},
                       {n: k.public for n, k in keys.items()})
    leaf = issue_leaf(
        root, {"common_name": args.name}, suite,
        {n: keystore.secret("root", n) for n in root.signer_algorithms},
        {n: k.public for n, k in keys.items()},
        lifetime_days=args.days)
    _save(args.out, leaf.to_dict())
    print("leaf certificate issued: %s" % args.out)
    print("  subject  : %s" % args.name)
    print("  key id   : %s" % args.id)
    print("  expires  : %s" % leaf.not_after)
    return 0


def cmd_anchor_verify(args) -> int:
    cert = load_certificate(_load(args.cert))
    issuer = load_certificate(_load(args.root)) if args.root else None
    problems = verify_certificate(cert, issuer=issuer)
    if problems:
        for problem in problems:
            print("  REJECTED: %s" % problem)
        return 1
    print("  certificate is valid")
    print("  subject      : %s" % cert.subject.get("common_name"))
    print("  issuer       : %s" % cert.issuer)
    print("  valid        : %s to %s" % (cert.not_before, cert.not_after))
    print("  algorithms   : %s (policy %s)"
          % (", ".join(sorted(cert.public_keys)), cert.signature_policy))
    return 0


def cmd_intent_propose(args) -> int:
    segments: List[str] = []
    if args.context:
        segments.append(_read_bytes(args.context).decode("utf-8", "replace"))
    parameters = json.loads(args.params) if args.params else {}
    proposer = Proposer(args.actor, args.subject)
    record = proposer.propose(
        action=args.action,
        resource=args.resource,
        parameters=parameters,
        justification=args.justification or "",
        context_segments=segments,
        ttl_seconds=args.ttl,
    )
    if args.request:
        transcript = b""
        if args.transcript:
            transcript = binascii.unhexlify(
                args.transcript.replace(":", "").strip())
        bind_request(record, _read_bytes(args.request), transcript)
    _save(args.out, record.to_dict())
    print("intent proposed (unsigned): %s" % args.out)
    print("  action    : %s %s" % (record.action, record.resource))
    print("  context   : %d segment(s) digested" % len(record.context_digests))
    if record.request_digest:
        print("  bound to  : request %s" % record.request_digest[:32])
    else:
        print()
        print("  This proposal is not bound to any request. Pass --request")
        print("  before signing, or the signer will refuse it.")
    print()
    print("This record cannot be executed. It must be signed by a component")
    print("holding the key, and then checked by the monitor.")
    return 0


def cmd_intent_sign(args) -> int:
    directory = os.path.abspath(args.dir)
    keystore = _state(directory)
    record = IntentRecord.from_dict(_load(args.intent))
    names = keystore.suite_for(args.id)
    suite = _suite(",".join(names))
    sign_intent(record, suite,
                {n: keystore.secret(args.id, n) for n in suite.names})
    _save(args.out, record.to_dict())
    print("intent signed: %s" % args.out)
    print("  signed with: %s" % ", ".join(suite.names))
    print("  bound to  : request %s, transcript %s"
          % (record.request_digest[:16], record.transcript_digest[:16]))
    return 0


def cmd_intent_verify(args) -> int:
    record = IntentRecord.from_dict(_load(args.intent))
    signer = load_certificate(_load(args.cert))
    publics = {}
    for name in record.signatures:
        try:
            publics[name] = signer.public_key(name)
        except Exception:
            pass
    request = _read_bytes(args.request) if args.request else None
    problems = verify_intent(record, publics, request_bytes=request)
    if problems:
        for problem in problems:
            print("  REJECTED: %s" % problem)
        return 1
    print("  intent is valid")
    print("  actor     : %s" % record.actor)
    print("  action    : %s %s" % (record.action, record.resource))
    print("  expires   : %s" % record.expires_at)
    return 0


def cmd_monitor_check(args) -> int:
    policy = Policy.from_dict(_load(args.policy))
    record = IntentRecord.from_dict(_load(args.intent))
    request = _load(args.request)
    observed = request.get("observed_context")
    decision = policy.check_intent(record, request,
                                  observed_context=observed)
    if decision.allowed:
        print("  ALLOW: %s" % decision.reason)
        return 0
    print("  DENY : %s" % decision.reason)
    return 3


def cmd_channel_serve(args) -> int:
    from .channel import ChannelConfig, serve
    directory = os.path.abspath(args.dir)
    keystore = _state(directory)
    suite = _suite(args.suite)
    root = load_certificate(_load(args.root))
    cert = load_certificate(_load(args.cert))
    config = ChannelConfig(
        root=root, certificate=cert, suite=suite,
        secrets={n: keystore.secret(args.id, n) for n in suite.names},
        peer_name=args.id,
    )

    def handler(channel):
        print("peer connected; transcript %s" % channel.transcript_digest()[:32])
        while True:
            data = channel.recv()
            if not data:
                break
            print("  received %d bytes" % len(data))
            channel.send(b"ack:" + data[:64])

    print("listening on %s:%d" % (args.host, args.port))
    serve(args.host, args.port, config, handler=handler)


def cmd_channel_client(args) -> int:
    from .channel import ChannelConfig, connect
    directory = os.path.abspath(args.dir)
    keystore = _state(directory)
    suite = _suite(args.suite)
    root = load_certificate(_load(args.root))
    cert = load_certificate(_load(args.cert))
    config = ChannelConfig(
        root=root, certificate=cert, suite=suite,
        secrets={n: keystore.secret(args.id, n) for n in suite.names},
        peer_name=args.id,
    )
    channel = connect(args.host, args.port, config)
    channel.send(args.message.encode("utf-8"))
    print("sent %d bytes" % len(args.message))
    reply = channel.recv()
    print("reply: %s" % reply.decode("utf-8", "replace"))
    print("transcript: %s" % channel.transcript_digest())
    channel.close()
    return 0


def cmd_sealed_wrap(args) -> int:
    plaintext = _read_bytes(args.infile)
    public = binascii.unhexlify(args.to.replace(":", "").strip())
    envelope = seal_data(plaintext, public, aad=args.aad.encode("utf-8"))
    _save(args.out, envelope)
    print("sealed: %s" % args.out)
    print("  envelope  : %d bytes" % len(json.dumps(envelope)))
    print("  payload   : %d bytes" % len(plaintext))
    return 0


def cmd_sealed_unwrap(args) -> int:
    directory = os.path.abspath(args.dir)
    keystore = _state(directory)
    envelope = _load(args.infile)
    # the ML-KEM secret is the first key held under this id
    secret = keystore.secret(args.id, "ML-KEM-768")
    plaintext = open_data(envelope, secret)
    if args.out:
        with open(args.out, "wb") as handle:
            handle.write(plaintext)
        print("opened: %s (%d bytes)" % (args.out, len(plaintext)))
    else:
        sys.stdout.buffer.write(plaintext)
    return 0


def cmd_sealed_rewrap(args) -> int:
    directory = os.path.abspath(args.dir)
    keystore = _state(directory)
    envelope = _load(args.infile)
    secret = keystore.secret(args.id, "ML-KEM-768")
    public = binascii.unhexlify(args.to.replace(":", "").strip())
    out = rewrap(envelope, secret, public)
    _save(args.out, out)
    same = out["ciphertext"] == envelope["ciphertext"]
    print("rewrapped: %s" % args.out)
    print("  payload ciphertext unchanged: %s" % same)
    return 0


def cmd_audit_append(args) -> int:
    log = AuditLog.from_dict(_load(args.log)) if os.path.exists(args.log) \
        else AuditLog()
    detail = json.loads(args.detail) if args.detail else {}
    entry = log.append(args.event, detail)
    _save(args.log, log.to_dict())
    print("appended entry %d: %s" % (entry.sequence, entry.event))
    print("  head: %s" % log.head())
    return 0


def cmd_audit_verify(args) -> int:
    log = AuditLog.from_dict(_load(args.log))
    problems = log.verify()
    if problems:
        for problem in problems:
            print("  REJECTED: %s" % problem)
        return 1
    print("  chain verifies (%d entries)" % len(log.entries))
    print("  head    : %s" % log.head())
    print("  root    : %s" % log.merkle_root())
    return 0


def cmd_audit_seal(args) -> int:
    directory = os.path.abspath(args.dir)
    keystore = _state(directory)
    log = AuditLog.from_dict(_load(args.log))
    names = keystore.suite_for(args.id)
    suite = _suite(",".join(names), policy="all")
    seal = log.seal(suite, {n: keystore.secret(args.id, n) for n in suite.names})
    _save(args.out, seal)
    print("sealed: %s" % args.out)
    print("  algorithm   : %s" % ", ".join(suite.names))
    print("  merkle root : %s" % seal["merkle_root"])
    print("  entries     : %d" % seal["entry_count"])
    return 0


def cmd_audit_check(args) -> int:
    directory = os.path.abspath(args.dir)
    keystore = _state(directory)
    log = AuditLog.from_dict(_load(args.log))
    seal = _load(args.seal)
    publics = {}
    for name in (seal.get("signatures") or {}):
        try:
            publics[name] = keystore.public_keys(args.id)[name]
        except Exception:
            pass
    problems = AuditLog.verify_seal(seal, log, publics)
    if problems:
        for problem in problems:
            print("  REJECTED: %s" % problem)
        return 1
    print("  seal verifies against the log")
    print("  root    : %s" % seal["merkle_root"])
    print("  entries : %d" % seal["entry_count"])
    return 0


def cmd_demo(args) -> int:
    from .demo import run_demo
    return run_demo(workdir=args.dir, verbose=True)


# ---------------------------------------------------------------------------
# parser
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rootsmith",
        description="Self-hosted, quantum-safe security with no corporate "
                    "trust anchor.")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("algorithms", help="list the available primitives")
    p.set_defaults(func=cmd_algorithms)

    p = sub.add_parser("demo", help="run the end-to-end demonstration")
    p.add_argument("--dir", default=None)
    p.set_defaults(func=cmd_demo)

    anchor = sub.add_parser("anchor", help="manage the trust domain")
    anchor_sub = anchor.add_subparsers(dest="subcommand", required=True)

    p = anchor_sub.add_parser("init", help="create a root and its keystore")
    p.add_argument("--dir", required=True)
    p.add_argument("--name", required=True)
    p.add_argument("--suite", default=",".join(DEFAULT_SUITE))
    p.set_defaults(func=cmd_anchor_init)

    p = anchor_sub.add_parser("issue", help="issue a leaf certificate")
    p.add_argument("--dir", required=True)
    p.add_argument("--id", required=True, help="key identity in the keystore")
    p.add_argument("--name", required=True, help="certificate subject")
    p.add_argument("--out", required=True)
    p.add_argument("--days", type=int, default=90)
    p.add_argument("--suite", default=None,
                   help="the leaf's key suite; defaults to the root's")
    p.set_defaults(func=cmd_anchor_issue)

    p = anchor_sub.add_parser("verify", help="verify a certificate")
    p.add_argument("--cert", required=True)
    p.add_argument("--root", default=None)
    p.set_defaults(func=cmd_anchor_verify)

    intent = sub.add_parser("intent", help="propose, sign and verify intents")
    intent_sub = intent.add_subparsers(dest="subcommand", required=True)

    p = intent_sub.add_parser("propose", help="propose an action")
    p.add_argument("--actor", required=True)
    p.add_argument("--subject", required=True)
    p.add_argument("--action", required=True)
    p.add_argument("--resource", required=True)
    p.add_argument("--params", default=None)
    p.add_argument("--justification", default="")
    p.add_argument("--context", default=None)
    p.add_argument("--request", default=None,
                   help="the request bytes this intent is bound to")
    p.add_argument("--transcript", default=None,
                   help="the channel transcript digest, hex")
    p.add_argument("--ttl", type=int, default=120)
    p.add_argument("--out", required=True)
    p.set_defaults(func=cmd_intent_propose)

    p = intent_sub.add_parser("sign", help="sign a proposal")
    p.add_argument("--dir", required=True)
    p.add_argument("--id", required=True)
    p.add_argument("--intent", required=True)
    p.add_argument("--out", required=True)
    p.set_defaults(func=cmd_intent_sign)

    p = intent_sub.add_parser("verify", help="verify a signed intent")
    p.add_argument("--intent", required=True)
    p.add_argument("--cert", required=True,
                   help="the certificate holding the signer's public key")
    p.add_argument("--request", default=None)
    p.set_defaults(func=cmd_intent_verify)

    monitor = sub.add_parser("monitor", help="check an intent against a policy")
    monitor_sub = monitor.add_subparsers(dest="subcommand", required=True)
    p = monitor_sub.add_parser("check", help="decide an intent")
    p.add_argument("--policy", required=True)
    p.add_argument("--intent", required=True)
    p.add_argument("--request", required=True)
    p.set_defaults(func=cmd_monitor_check)

    channel = sub.add_parser("channel", help="serve or connect")
    channel_sub = channel.add_subparsers(dest="subcommand", required=True)

    p = channel_sub.add_parser("serve", help="listen for peers")
    p.add_argument("--dir", required=True)
    p.add_argument("--id", required=True)
    p.add_argument("--cert", required=True)
    p.add_argument("--root", required=True)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8443)
    p.add_argument("--suite", default=",".join(DEFAULT_SUITE))
    p.set_defaults(func=cmd_channel_serve)

    p = channel_sub.add_parser("client", help="connect to a peer")
    p.add_argument("--dir", required=True)
    p.add_argument("--id", required=True)
    p.add_argument("--cert", required=True)
    p.add_argument("--root", required=True)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8443)
    p.add_argument("--message", required=True)
    p.add_argument("--suite", default=",".join(DEFAULT_SUITE))
    p.set_defaults(func=cmd_channel_client)

    sealed = sub.add_parser("sealed", help="protect data at rest")
    sealed_sub = sealed.add_subparsers(dest="subcommand", required=True)

    p = sealed_sub.add_parser("wrap", help="encrypt and wrap a file")
    p.add_argument("--in", dest="infile", required=True)
    p.add_argument("--to", required=True, help="recipient ML-KEM public key, hex")
    p.add_argument("--out", required=True)
    p.add_argument("--aad", default="")
    p.set_defaults(func=cmd_sealed_wrap)

    p = sealed_sub.add_parser("unwrap", help="decrypt a file")
    p.add_argument("--in", dest="infile", required=True)
    p.add_argument("--dir", required=True)
    p.add_argument("--id", required=True)
    p.add_argument("--out", default=None)
    p.set_defaults(func=cmd_sealed_unwrap)

    p = sealed_sub.add_parser("rewrap", help="rotate the wrapping key")
    p.add_argument("--in", dest="infile", required=True)
    p.add_argument("--dir", required=True)
    p.add_argument("--id", required=True)
    p.add_argument("--to", required=True)
    p.add_argument("--out", required=True)
    p.set_defaults(func=cmd_sealed_rewrap)

    audit = sub.add_parser("audit", help="the tamper-evident log")
    audit_sub = audit.add_subparsers(dest="subcommand", required=True)

    p = audit_sub.add_parser("append", help="append an entry")
    p.add_argument("--log", required=True)
    p.add_argument("--event", required=True)
    p.add_argument("--detail", default=None)
    p.set_defaults(func=cmd_audit_append)

    p = audit_sub.add_parser("verify", help="verify the chain")
    p.add_argument("--log", required=True)
    p.set_defaults(func=cmd_audit_verify)

    p = audit_sub.add_parser("seal", help="seal the chain quantum-safely")
    p.add_argument("--log", required=True)
    p.add_argument("--dir", required=True)
    p.add_argument("--id", required=True)
    p.add_argument("--out", required=True)
    p.set_defaults(func=cmd_audit_seal)

    p = audit_sub.add_parser("check", help="verify a seal against the log")
    p.add_argument("--log", required=True)
    p.add_argument("--seal", required=True)
    p.add_argument("--dir", required=True)
    p.add_argument("--id", required=True)
    p.set_defaults(func=cmd_audit_check)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args) or 0)
    except Exception as exc:
        print("error: %s: %s" % (type(exc).__name__, exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
