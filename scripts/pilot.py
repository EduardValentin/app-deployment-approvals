"""Verify and serve the synthetic page for the disposable deployment pilot."""
import base64
from contextlib import contextmanager
from enum import IntEnum
import functools
import hashlib
import http.server
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import threading
import urllib.request

PRODUCER_SHA = "74d3091f0cb556938ec1e0fb6719242577aa1247"
PRODUCER = "https://github.com/EduardValentin/terraform-infra"
SIGNER = f"{PRODUCER}/.github/workflows/disposable-pilot-producer.yml@refs/heads/main"
ENVIRONMENT = "deployment-approval-pilot"
OWNER_ID = 14061064


class FulcioClaim(IntEnum):
    SIGNER_WORKFLOW_SHA = 10
    RUNNER = 11
    SOURCE_REPOSITORY = 12
    SOURCE_SHA = 13
    SOURCE_REF = 14
    SOURCE_REPOSITORY_ID = 15
    SOURCE_OWNER_ID = 17
    CALLER_WORKFLOW = 18
    CALLER_WORKFLOW_SHA = 19
    TRIGGER = 20
    RUN = 21
    VISIBILITY = 22


def unique_fields(pairs):
    values = dict(pairs)
    if len(values) != len(pairs):
        raise ValueError("Duplicate JSON field")
    return values


def parse_release(raw):
    record = json.loads(raw, object_pairs_hook=unique_fields)
    if set(record) != {"app", "target", "source_sha", "run_id", "artifact", "sha256"}:
        raise ValueError("Unexpected release fields")
    if record["app"] != "disposable-pilot" or record["target"] != ENVIRONMENT:
        raise ValueError("Wrong application or environment")
    if not re.fullmatch(r"[a-f0-9]{40}", PRODUCER_SHA):
        raise ValueError("Missing owner-reviewed producer revision")
    if record["source_sha"] != PRODUCER_SHA:
        raise ValueError("Release does not match the owner-reviewed producer revision")
    if not re.fullmatch(r"[1-9][0-9]{0,19}", record["run_id"]):
        raise ValueError("Invalid producer run")
    page = record["artifact"]
    expected = f"<!doctype html>\n<title>Disposable approval pilot</title>\n<p>Build {PRODUCER_SHA}</p>\n"
    if page != expected:
        raise ValueError("Unexpected content in disposable page")
    if hashlib.sha256(page.encode("ascii")).hexdigest() != record["sha256"]:
        raise ValueError("Artifact digest mismatch")
    return record


def check_certificate(bundle, record):
    from cryptography import x509

    if bundle["mediaType"] != "application/vnd.dev.sigstore.bundle.v0.3+json":
        raise ValueError("Unexpected Sigstore format")
    material = bundle["verificationMaterial"]
    if "x509CertificateChain" in material or "publicKey" in material:
        raise ValueError("Ambiguous signer")
    certificate = x509.load_der_x509_certificate(base64.b64decode(material["certificate"]["rawBytes"], validate=True))
    claims = {
        FulcioClaim.SIGNER_WORKFLOW_SHA: PRODUCER_SHA,
        FulcioClaim.RUNNER: "github-hosted",
        FulcioClaim.SOURCE_REPOSITORY: PRODUCER,
        FulcioClaim.SOURCE_SHA: PRODUCER_SHA,
        FulcioClaim.SOURCE_REF: "refs/heads/main",
        FulcioClaim.SOURCE_REPOSITORY_ID: "1159296845",
        FulcioClaim.SOURCE_OWNER_ID: str(OWNER_ID),
        FulcioClaim.CALLER_WORKFLOW: SIGNER,
        FulcioClaim.CALLER_WORKFLOW_SHA: PRODUCER_SHA,
        FulcioClaim.TRIGGER: "workflow_dispatch",
        FulcioClaim.RUN: f"{PRODUCER}/actions/runs/{record['run_id']}/attempts/1",
        FulcioClaim.VISIBILITY: "private",
    }
    for claim, expected in claims.items():
        oid = x509.ObjectIdentifier(f"1.3.6.1.4.1.57264.1.{claim.value}")
        encoded = expected.encode("ascii")
        # These bounded Fulcio claims use DER short-form UTF8String encoding.
        if len(encoded) >= 128:
            raise ValueError("Unexpected claim length")
        actual = certificate.extensions.get_extension_for_oid(oid).value.value
        if actual != bytes([12, len(encoded)]) + encoded:
            raise ValueError(f"Unexpected Fulcio claim {claim.name}")


def verify(inputs):
    record = parse_release(inputs["release"])
    bundle = json.loads(inputs["bundle"], object_pairs_hook=unique_fields)
    with tempfile.TemporaryDirectory() as directory:
        release_path = Path(directory, "release.json")
        bundle_path = Path(directory, "bundle.json")
        release_path.write_bytes(inputs["release"].encode("utf-8"))
        bundle_path.write_bytes(inputs["bundle"].encode("utf-8"))
        subprocess.run([
            "cosign", "verify-blob", "--bundle", str(bundle_path),
            "--certificate-identity", SIGNER,
            "--certificate-oidc-issuer", "https://token.actions.githubusercontent.com",
            str(release_path),
        ], check=True)
    check_certificate(bundle, record)
    return record


def publish_verified_digest(record):
    with Path(os.environ["GITHUB_OUTPUT"]).open("a") as output:
        print(f"digest={record['sha256']}", file=output)
    with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a") as summary:
        print("### Disposable deployment awaiting review\n", file=summary)
        print(f"Artifact SHA-256 `{record['sha256']}`  ", file=summary)
        print(f"Source revision `{record['source_sha']}`  ", file=summary)
        print(f"Producer run `{record['run_id']}`  ", file=summary)
        print(f"Target `{ENVIRONMENT}` on a disposable hosted runner.", file=summary)


def check_review(environment, history):
    if environment["name"] != ENVIRONMENT:
        raise ValueError("Unexpected deployment environment")
    rules = [rule for rule in environment["protection_rules"] if rule["type"] == "required_reviewers"]
    if len(rules) != 1:
        raise ValueError("Environment reviewer rule required")
    if not any(entry["type"] == "User" and entry["reviewer"]["id"] == OWNER_ID for entry in rules[0]["reviewers"]):
        raise ValueError("Owner is missing from required reviewers")
    approved = any(
        item["state"] == "approved" and item["user"]["type"] == "User" and item["user"]["id"] == OWNER_ID
        and any(env["id"] == environment["id"] and env["name"] == ENVIRONMENT for env in item["environments"])
        for item in history
    )
    if not approved:
        raise ValueError("No owner approval for this run and environment")


@contextmanager
def serve_page(directory):
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=directory)
    with http.server.HTTPServer(("127.0.0.1", 0), handler) as server:
        worker = threading.Thread(target=server.serve_forever)
        worker.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}/index.html"
        finally:
            server.shutdown()
            worker.join()


def verify_served_page(url, approved):
    with urllib.request.urlopen(url, timeout=5) as response:
        if response.status != 200 or hashlib.sha256(response.read()).hexdigest() != approved:
            raise ValueError("Served page did not match the reviewed release")


def deploy(record, approved):
    if record["sha256"] != approved:
        raise ValueError("Digest differs from the reviewed job")
    with tempfile.TemporaryDirectory() as directory:
        Path(directory, "index.html").write_bytes(record["artifact"].encode("ascii"))
        with serve_page(directory) as url:
            verify_served_page(url, approved)
    print(f"Served and verified sha256:{approved}. Disposable target stopped.")


def main(command):
    if command == "review":
        directory = Path(os.environ["RUNNER_TEMP"])
        check_review(json.loads((directory / "environment.json").read_bytes()),
                     json.loads((directory / "reviews.json").read_bytes()))
        return
    inputs = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes())["inputs"]
    if command == "verify":
        publish_verified_digest(verify(inputs))
    elif command == "deploy":
        deploy(parse_release(inputs["release"]), os.environ["APPROVED_DIGEST"])
    else:
        raise ValueError("Invalid pilot command")


if __name__ == "__main__":
    main(sys.argv[1])
