"""The model-facing side: proposals, and a best-effort context scrub.

**This module cannot sign.** It does not import the keystore, it does
not import the signature backends, and a test asserts that it stays
that way. The model-facing code produces *proposals*; a separate
signing component, holding a key the model cannot reach, turns a
proposal into a signature.

That separation is the design. It is the same separation as between a
proposal and an approval in any well-run organisation, and it is the
difference between "the model asked for something" and "the model
caused something".

The other job here is scrubbing. A model that has been shown an
API key will eventually be persuaded to use it. RootSmith does not
pretend that prompt injection is solved -- the research is clear that
it is not -- but it can make the credential physically unavailable to
the model, so that even a fully persuaded model has nothing to
exfiltrate. The scrubber below is a second line of defence, not the
first.
"""

from __future__ import annotations

import hashlib
import re
from typing import Dict, Iterable, List, Optional

from .intent import IntentRecord, propose_intent

__all__ = ["Proposer", "scrub_context", "observe_context", "SCRUB_PATTERNS"]


# Patterns for material that should never reach a model's context.
# Each is deliberately blunt. A pattern that matches too much is
# better than one that misses a live credential, and the cost of a
# false positive is a redacted string, not a broken system.
SCRUB_PATTERNS = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
                re.S), "[REDACTED:private-key]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED:aws-access-key]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "[REDACTED:github-token]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "[REDACTED:slack-token]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"), "[REDACTED:api-key]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
     "[REDACTED:jwt]"),
    (re.compile(r"\bBearer\s+[A-Za-z0-9._~+/-]{20,}=*"), "Bearer [REDACTED]"),
    (re.compile(r"(?i)\b(password|passwd|secret|api[_-]?key|token)\s*[:=]\s*\S{8,}"),
     r"\1=[REDACTED]"),
    (re.compile(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.S),
     "[REDACTED:certificate]"),
]


def scrub_context(text: str) -> str:
    """Remove credential-shaped material from retrieved text.

    This is best effort and says so. It exists to reduce the surface,
    not to close it. The closed surface is the key never entering the
    model's context in the first place.
    """
    out = text
    for pattern, replacement in SCRUB_PATTERNS:
        out = pattern.sub(replacement, out)
    return out


def observe_context(segments: Iterable[str]) -> List[str]:
    """Digest the context segments the runtime actually handed over.

    The comparison between this list and the digests claimed in an
    intent record is made by the reference monitor, and it is made
    against values computed here, outside the model's reach. A model
    that lies about what it read is caught, because the runtime knows
    what it read.
    """
    digests = []
    for segment in segments:
        digests.append(hashlib.sha256(segment.encode("utf-8")).hexdigest())
    return digests


class Proposer:
    """Builds intent proposals. Cannot sign them."""

    def __init__(self, actor: str, subject: str,
                 untrusted_context: Optional[Iterable[str]] = None):
        self.actor = actor
        self.subject = subject
        self.untrusted_context = set(untrusted_context or ())

    def propose(self, action: str, resource: str,
                parameters: Optional[Dict[str, object]] = None,
                justification: str = "",
                context_segments: Optional[Iterable[str]] = None,
                ttl_seconds: int = 120) -> IntentRecord:
        """Propose an action.

        The returned record is unsigned. It has to be taken to a signer
        and a monitor before it means anything.
        """
        segments = list(context_segments or [])
        scrubbed = [scrub_context(s) for s in segments]
        return propose_intent(
            actor=self.actor,
            subject=self.subject,
            action=action,
            resource=resource,
            parameters=parameters,
            justification=justification,
            context_digests=observe_context(scrubbed),
            ttl_seconds=ttl_seconds,
        )
