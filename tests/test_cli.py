"""End-to-end tests of the command line.

These exist because the documented tour in the README is the thing
users will actually run. A test that only exercises the library would
not have caught a broken flow between ``propose``, ``sign`` and
``monitor``.
"""

import json
import os
import subprocess
import sys

import pytest

from rootsmith.pqc import pq_available

requires_pq = pytest.mark.skipif(not pq_available(),
                                 reason="post-quantum backend not installed")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src")


def _run(args, cwd):
    env = dict(os.environ)
    env["PYTHONPATH"] = SRC + os.pathsep + env.get("PYTHONPATH", "")
    result = subprocess.run(
        [sys.executable, "-m", "rootsmith.cli"] + args,
        cwd=cwd, env=env, capture_output=True, text=True, timeout=120)
    return result


@pytest.fixture
def workspace(tmp_path):
    request = tmp_path / "request.bin"
    request.write_bytes(b"GET /patients/42/discharge HTTP/1.1\r\n\r\n")
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps({
        "grants": [{"tool": "http:GET",
                     "params": {"path": {"type": "prefix",
                                         "value": "/patients/"}}}],
        "untrusted_context": [],
    }))
    request_json = tmp_path / "request.json"
    request_json.write_text(json.dumps({
        "method": "GET", "path": "/patients/42/discharge",
        "tool": "http:GET", "params": {"path": "/patients/42/discharge"},
    }))
    return tmp_path, request, policy, request_json


@requires_pq
def test_the_documented_tour_works(workspace):
    """Exactly the sequence the README prints."""
    tmp, request, policy, request_json = workspace
    vault = str(tmp / "vault")

    result = _run(["anchor", "init", "--dir", vault, "--name", "Clinic Root"],
                  str(tmp))
    assert result.returncode == 0, result.stderr
    assert os.path.exists(os.path.join(vault, "root.json"))

    result = _run(["anchor", "issue", "--dir", vault, "--id", "server",
                    "--name", "clinic-api", "--out", "server.json"], str(tmp))
    assert result.returncode == 0, result.stderr

    result = _run(["intent", "propose", "--actor", "agent://planner",
                    "--subject", "patient/42", "--action", "http:GET",
                    "--resource", "/patients/42/discharge",
                    "--params", '{"path":"/patients/42/discharge"}',
                    "--request", str(request), "--out", "intent.json"],
                   str(tmp))
    assert result.returncode == 0, result.stderr

    result = _run(["intent", "sign", "--dir", vault, "--id", "server",
                    "--intent", "intent.json", "--out", "intent.signed.json"],
                   str(tmp))
    assert result.returncode == 0, result.stderr

    result = _run(["monitor", "check", "--policy", str(policy),
                    "--intent", "intent.signed.json",
                    "--request", str(request_json)], str(tmp))
    assert result.returncode == 0, result.stderr
    assert "ALLOW" in result.stdout

    result = _run(["intent", "verify", "--cert", "server.json",
                    "--intent", "intent.signed.json",
                    "--request", str(request)], str(tmp))
    assert result.returncode == 0, result.stderr
    assert "valid" in result.stdout


@requires_pq
def test_the_monitor_refuses_a_mismatched_request(workspace):
    tmp, request, policy, request_json = workspace
    vault = str(tmp / "vault")
    _run(["anchor", "init", "--dir", vault, "--name", "R"], str(tmp))
    _run(["anchor", "issue", "--dir", vault, "--id", "server", "--name", "api",
          "--out", "server.json"], str(tmp))
    _run(["intent", "propose", "--actor", "a", "--subject", "s",
          "--action", "http:DELETE", "--resource", "/patients/42/discharge",
          "--params", '{"path":"/patients/42/discharge"}',
          "--request", str(request), "--out", "intent.json"], str(tmp))
    _run(["intent", "sign", "--dir", vault, "--id", "server",
          "--intent", "intent.json", "--out", "intent.signed.json"], str(tmp))
    result = _run(["monitor", "check", "--policy", str(policy),
                    "--intent", "intent.signed.json",
                    "--request", str(request_json)], str(tmp))
    assert result.returncode == 3
    assert "DENY" in result.stdout


@requires_pq
def test_the_audit_commands_work(workspace):
    tmp, request, policy, request_json = workspace
    vault = str(tmp / "vault")
    _run(["anchor", "init", "--dir", vault, "--name", "R"], str(tmp))
    # the seal uses a separate identity with an SLH-DSA key
    result = _run(["anchor", "issue", "--dir", vault, "--id", "seal",
                    "--name", "seal", "--out", "seal.json",
                    "--suite", "SLH-DSA-SHA2-128s"], str(tmp))
    assert result.returncode == 0, result.stderr

    result = _run(["audit", "append", "--log", "log.json",
                    "--event", "session.open"], str(tmp))
    assert result.returncode == 0, result.stderr

    result = _run(["audit", "verify", "--log", "log.json"], str(tmp))
    assert result.returncode == 0, result.stderr
    assert "chain verifies" in result.stdout

    result = _run(["audit", "seal", "--log", "log.json", "--dir", vault,
                    "--id", "seal", "--out", "seal.json"], str(tmp))
    assert result.returncode == 0, result.stderr

    result = _run(["audit", "check", "--log", "log.json", "--seal",
                    "seal.json", "--dir", vault, "--id", "seal"], str(tmp))
    assert result.returncode == 0, result.stderr
    assert "seal verifies" in result.stdout


def test_algorithms_lists_the_registry():
    result = _run(["algorithms"], os.getcwd())
    assert result.returncode == 0, result.stderr
    assert "ML-DSA-65" in result.stdout
    assert "FIPS 204" in result.stdout
