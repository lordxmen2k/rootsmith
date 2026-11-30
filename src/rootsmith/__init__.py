"""RootSmith: self-hosted, quantum-safe security for people and small teams.

The premise of this project is that the security of your own data
should not depend on a certificate authority, a browser vendor, a
cloud provider, or a consortium of networks validating each other's
blocks. You can be your own trust anchor, and the cryptography that
protects you can be quantum-resistant today.

The package is layered so that the separation between *proposing* and
*authorising* an action is enforced in the code and not merely in the
documentation:

``rootsmith.pqc``
    the post-quantum primitives, with no silent fallback to classical
``rootsmith.canon``
    deterministic canonical serialisation, so two processes agree on
    what was signed
``rootsmith.cert``
    the certificate format for a single-owner trust domain
``rootsmith.intent``
    the signed statement of what an agent is about to do
``rootsmith.monitor``
    deterministic authorisation, outside the model
``rootsmith.keystore``
    key custody; the only module that reads private keys
``rootsmith.channel``
    a mutually authenticated post-quantum channel
``rootsmith.sealed``
    data at rest, with rewrapping that does not re-encrypt
``rootsmith.audit``
    a hash-chained log with a quantum-resistant seal
``rootsmith.agent``
    the model-facing side; it cannot sign
"""

__version__ = "0.1.0"

__all__ = ["__version__"]
