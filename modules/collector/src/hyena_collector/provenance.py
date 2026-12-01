"""Cryptographically verify registry provenance without executing package code."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from urllib.parse import unquote

from cryptography.x509.oid import ObjectIdentifier
from pyasn1.codec.der.decoder import decode
from pyasn1.type.char import UTF8String
from pypi_attestations import Attestation, Distribution, GitHubPublisher
from sigstore.models import Bundle
from sigstore.verify import Verifier, policy

from hyena_collector.criticality import normalize_repository
from hyena_collector.trust import PYPI_PUBLISH_PREDICATE

GITHUB_ISSUER = "https://token.actions.githubusercontent.com"


def evidence_digest(value: dict) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def _cert_text(cert, oid: str) -> str:
    raw = cert.extensions.get_extension_for_oid(ObjectIdentifier(oid)).value.public_bytes()
    value, rest = decode(raw, asn1Spec=UTF8String())
    if rest:
        raise ValueError("trailing DER data")
    return str(value)


def _github_identity(bundle: Bundle) -> tuple[str, str, str, str]:
    cert = bundle.signing_certificate
    repository_url = _cert_text(cert, "1.3.6.1.4.1.57264.1.12")
    repository = normalize_repository(repository_url)
    build_uri = _cert_text(cert, "1.3.6.1.4.1.57264.1.18")
    prefix = repository_url.rstrip("/") + "/.github/workflows/"
    if not build_uri.startswith(prefix):
        raise ValueError("workflow repository mismatch")
    workflow, separator, ref = build_uri[len(prefix) :].partition("@")
    if not separator or not ref or not re.fullmatch(r"[A-Za-z0-9_.-]+\.ya?ml", workflow):
        raise ValueError("unsupported workflow identity")
    return repository, workflow, repository_url, build_uri


def _verified(repository: str, workflow: str, proof: dict) -> dict:
    return {
        "verification_status": "verified",
        "publisher_auth": "oidc",
        "publisher_provider": "GitHub",
        "publisher_verification": "cryptographic",
        "repository": repository,
        "workflow": workflow,
        "registry_binding_verified": True,
        "repository_match": True,
        "file_bytes_verified": False,
        "evidence_digest": evidence_digest(proof),
        "verification_scope": "signed_subject_vs_registry_digest",
        "trust_root_mode": "sigstore_production_offline",
    }


def verify_pypi(proof: dict, filename: str, digest: str, publisher: dict) -> dict:
    if publisher.get("kind") != "GitHub":
        raise ValueError("unsupported publisher provider")
    attestation = Attestation.model_validate(proof)
    bundle = attestation.to_bundle()
    repository, workflow, _, _ = _github_identity(bundle)
    if (
        repository != normalize_repository(publisher["repository"])
        or workflow != publisher["workflow"]
    ):
        raise ValueError("publisher certificate mismatch")
    identity = GitHubPublisher.model_validate(publisher)
    predicate, value = attestation.verify(
        identity,
        Distribution(name=filename, digest=digest),
        offline=True,
    )
    if predicate != PYPI_PUBLISH_PREDICATE or value is not None:
        raise ValueError("not a PyPI publish attestation")
    return _verified(repository, workflow, proof)


def verify_npm(proof: dict, name: str, version: str, integrity: str) -> dict:
    bundle = Bundle.from_json(json.dumps(proof))
    repository, workflow, repository_url, build_uri = _github_identity(bundle)
    identity_policy = policy.AllOf(
        [
            policy.OIDCIssuerV2(GITHUB_ISSUER),
            policy.OIDCSourceRepositoryURI(repository_url),
            policy.OIDCBuildConfigURI(build_uri),
        ]
    )
    kind, raw = Verifier.production(offline=True).verify_dsse(bundle, identity_policy)
    if kind != "application/vnd.in-toto+json":
        raise ValueError("unexpected DSSE payload type")
    statement = json.loads(raw)
    if statement.get("_type") not in {
        "https://in-toto.io/Statement/v1",
        "https://in-toto.io/Statement/v0.1",
    } or statement.get("predicateType") not in {
        "https://slsa.dev/provenance/v1",
        "https://slsa.dev/provenance/v0.2",
    }:
        raise ValueError("not npm SLSA provenance")
    subjects = statement["subject"]
    if len(subjects) != 1 or unquote(subjects[0]["name"]) != f"pkg:npm/{name}@{version}":
        raise ValueError("npm package/version mismatch")
    hashes = set()
    for token in integrity.split():
        if token.startswith("sha512-"):
            digest = base64.b64decode(token[7:], validate=True)
            if len(digest) != 64:
                raise ValueError("invalid SHA-512 SRI")
            hashes.add(digest.hex())
    if not hashes or subjects[0]["digest"].get("sha512", "").casefold() not in hashes:
        raise ValueError("npm registry digest mismatch")
    return _verified(repository, workflow, proof)
