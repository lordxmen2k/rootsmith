"""The architectural tests.

These are the ones that matter most. The rest of the suite checks that
the cryptography works; these check the property that makes the
cryptography worth having: that the component which *proposes* an
action cannot *sign* one.
"""

import ast
import pathlib

import pytest

import rootsmith.agent as agent

MODULE_DIR = pathlib.Path(agent.__file__).parent


def _imports_of(module_name: str):
    """Return the set of modules imported by a source file, absolutely."""
    path = MODULE_DIR / (module_name + ".py")
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                found.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.level:            # relative import
                found.add("." + (node.module or ""))
            elif node.module:
                found.add(node.module)
    return found


def test_agent_does_not_import_the_keystore():
    """The model-facing module must not be able to reach key material."""
    imports = _imports_of("agent")
    assert "keystore" not in imports
    assert ".keystore" not in imports


def test_agent_does_not_import_the_signature_backends():
    """Nor the primitives that could sign."""
    imports = _imports_of("agent")
    for forbidden in ("pqc", ".pqc"):
        assert forbidden not in imports


def test_agent_mentions_no_signing_entry_point():
    """A belt-and-braces check on the module's identifiers.

    This walks the syntax tree rather than grepping the text: the
    module legitimately contains the word "secret" inside a scrubbing
    pattern, and a substring search would flag that. What must not
    appear is an identifier or a call that reaches key material.
    """
    path = MODULE_DIR / "agent.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, ast.Attribute):
            names.add(node.attr)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            names.add(node.name)
    forbidden = {"sign", "sign_with", "secret", "private_key", "keygen",
                 "decaps", "encaps", "signatures", "load_private"}
    leaked = names & forbidden
    assert not leaked, (
        "the model-facing module defines or reaches %s" % sorted(leaked))


def test_only_the_keystore_reads_private_keys():
    """Key material is read in exactly one module."""
    readers = []
    for path in sorted(MODULE_DIR.glob("*.py")):
        if path.name in ("keystore.py", "demo.py", "cli.py"):
            continue
        source = path.read_text(encoding="utf-8")
        if ".secret(" in source or "SECRET_KEY" in source:
            readers.append(path.name)
    assert readers == [], (
        "private key material is read outside the keystore: %s" % readers)


def test_the_only_way_to_sign_is_the_keystore():
    """The keystore exposes signing; nothing else does."""
    from rootsmith.keystore import Keystore
    assert hasattr(Keystore, "sign")
    assert hasattr(Keystore, "sign_with")
    assert not hasattr(agent.Proposer, "sign")
    assert not hasattr(agent.Proposer, "sign_with")


def test_proposer_returns_an_unsigned_record():
    """A proposal carries no signature until someone else signs it."""
    record = agent.Proposer("agent://t", "subject").propose(
        "http:GET", "/x")
    assert record.signatures == {}
