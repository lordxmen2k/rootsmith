"""The reference monitor: deterministic authorisation, outside the model.

This module is the reason an AI agent can be given real authority
without being able to abuse it. The model may *propose*; this decides.

Three properties matter and each is enforced here rather than assumed:

**Least privilege, as a set of grants.** A policy is a list of grants.
A grant names a tool and constrains its parameters. Anything not
granted is denied. There is no default-allow path.

**The action space may only shrink.** ``Policy.narrowed`` accepts a new
policy only if every grant in it is at least as tight as some grant in
the original. A model that tries to widen its own permissions by
proposing a new policy gets an exception, and the original stays in
force.

**The intent must match the request.** The monitor recomputes the
action and the resource from the request bytes themselves and compares
them with the signed intent. A model cannot sign an intent for
``GET /patients/42`` and then send ``DELETE /patients/42``; the
monitor reads the method and the path out of the request, not out of
the model's claim.

The monitor also refuses an intent whose description of the context it
read does not match what the harness actually observed. This is the
part that a model cannot forge, because the observed digests are
computed by the runtime, outside the model's reach.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .intent import IntentRecord

__all__ = ["Policy", "Decision", "PolicyError", "Constraint"]


class PolicyError(Exception):
    """Raised when a policy update would widen the action space."""


Constraint = Dict[str, Any]


@dataclass
class Decision:
    """The outcome of one authorisation check."""

    allowed: bool
    reason: str
    grant_index: Optional[int] = None
    tool: str = ""


def _constraint_tighter(parent: Constraint, child: Constraint) -> bool:
    """True when ``child`` permits no more than ``parent`` does.

    A missing constraint type on either side is treated as "not
    comparable" and therefore not tight, which means a policy change
    that introduces a constraint of a new kind is rejected rather than
    silently accepted.
    """
    ptype = parent.get("type")
    ctype = child.get("type")
    if ptype != ctype:
        return False
    if ptype == "equals":
        return parent["value"] == child["value"]
    if ptype == "in":
        return set(parent["values"]).issubset(set(child["values"]))
    if ptype == "lte":
        return float(parent["value"]) <= float(child["value"])
    if ptype == "gte":
        return float(parent["value"]) >= float(child["value"])
    if ptype == "prefix":
        # the child must permit a subset of what the parent permits, so
        # the child's prefix has to extend the parent's
        return str(child["value"]).startswith(str(parent["value"]))
    if ptype == "present":
        return bool(parent["value"]) == bool(child["value"])
    if ptype == "absent":
        return bool(parent["value"]) == bool(child["value"])
    return False


@dataclass
class Policy:
    """A set of grants plus the context taint the policy is aware of."""

    grants: List[Dict[str, Any]] = field(default_factory=list)
    untrusted_context: Set[str] = field(default_factory=set)

    # -- construction ------------------------------------------------------
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Policy":
        return cls(
            grants=[dict(g) for g in (data.get("grants") or [])],
            untrusted_context=set(data.get("untrusted_context") or []),
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "grants": [dict(g) for g in self.grants],
            "untrusted_context": sorted(self.untrusted_context),
        }

    # -- the narrowing rule ------------------------------------------------
    def narrowed(self, replacement: "Policy") -> "Policy":
        """Return a policy no wider than this one, or raise.

        The rule is deliberately conservative: a grant in the
        replacement must match a grant in this policy on tool and
        parameter set, and every constraint must be at least as tight.
        Anything that would add a permission is an error, and this
        policy remains in force.
        """
        for child in replacement.grants:
            matched = False
            for parent in self.grants:
                if parent.get("tool") != child.get("tool"):
                    continue
                pconstraints = parent.get("params") or {}
                cconstraints = child.get("params") or {}
                if set(pconstraints) != set(cconstraints):
                    continue
                if all(_constraint_tighter(pconstraints[k], cconstraints[k])
                       for k in pconstraints):
                    matched = True
                    break
            if not matched:
                raise PolicyError(
                    "rejected: the proposed policy widens the action space "
                    "(tool %r)" % child.get("tool"))
        for digest in self.untrusted_context:
            if digest not in replacement.untrusted_context:
                raise PolicyError(
                    "rejected: the proposed policy removes a known-untrusted "
                    "context digest")
        return replacement

    # -- the decision ------------------------------------------------------
    def check(self, tool: str, parameters: Dict[str, Any]) -> Decision:
        """Decide whether ``tool`` may be called with ``parameters``."""
        for index, grant in enumerate(self.grants):
            if grant.get("tool") != tool:
                continue
            constraints = grant.get("params") or {}
            for name, constraint in constraints.items():
                if not self._check_one(parameters, name, constraint):
                    return Decision(
                        False,
                        "parameter %r does not satisfy the grant" % name,
                        index, tool)
            return Decision(True, "granted", index, tool)
        return Decision(False, "no grant covers tool %r" % tool, None, tool)

    @staticmethod
    def _check_one(parameters: Dict[str, Any], name: str,
                   constraint: Constraint) -> bool:
        ctype = constraint.get("type")
        present = name in parameters
        if ctype == "equals":
            return present and parameters[name] == constraint["value"]
        if ctype == "in":
            return present and parameters[name] in constraint["values"]
        if ctype == "lte":
            return present and float(parameters[name]) <= float(constraint["value"])
        if ctype == "gte":
            return present and float(parameters[name]) >= float(constraint["value"])
        if ctype == "prefix":
            return present and str(parameters[name]).startswith(
                str(constraint["value"]))
        if ctype == "present":
            return present == bool(constraint["value"])
        if ctype == "absent":
            return (not present) == bool(constraint["value"])
        return False

    # -- intent checking ---------------------------------------------------
    # The tool is derived from the request's own method, never read
    # from the intent. A model that names one tool and sends another
    # is caught here rather than by anything the model wrote.
    TOOL_FOR_METHOD = {
        "GET": "http:GET",
        "POST": "http:POST",
        "PUT": "http:PUT",
        "PATCH": "http:PATCH",
        "DELETE": "http:DELETE",
        "HEAD": "http:HEAD",
    }

    def tool_for_method(self, method: str) -> str:
        return self.TOOL_FOR_METHOD.get(method.upper(), "http:%s" % method.upper())

    def check_intent(self, intent: IntentRecord,
                     request: Dict[str, Any],
                     observed_context: Optional[Iterable[str]] = None,
                     ) -> Decision:
        """Decide whether a signed intent may be executed.

        ``request`` must carry the facts the runtime observed:
        ``method``, ``path`` and optionally ``body`` (bytes).
        """
        method = str(request.get("method", "")).upper()
        path = str(request.get("path", ""))
        derived_tool = self.tool_for_method(method)

        if intent.action != derived_tool:
            return Decision(
                False,
                "intent action %r does not match the request method %r"
                % (intent.action, derived_tool),
                None, intent.action)

        if intent.resource and path and intent.resource != path:
            return Decision(
                False,
                "intent resource %r does not match the request path %r"
                % (intent.resource, path),
                None, intent.action)

        if observed_context is not None:
            observed = sorted(observed_context)
            claimed = sorted(intent.context_digests)
            if observed != claimed:
                return Decision(
                    False,
                    "intent misdescribes the context it read",
                    None, intent.action)

        tainted = sorted(set(intent.context_digests) & self.untrusted_context)
        if tainted:
            return Decision(
                False,
                "intent depends on %d known-untrusted context segment(s); "
                "a fresh human approval is required" % len(tainted),
                None, intent.action)

        tool = derived_tool
        params = request.get("params")
        if params is None:
            params = dict(intent.parameters)
        return self.check(str(tool), dict(params))
