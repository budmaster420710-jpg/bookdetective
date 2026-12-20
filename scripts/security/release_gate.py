#!/usr/bin/env python3
"""Fail-closed verification for an owner-controlled release runner."""
import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

META_LIMIT = 256 * 1024
REPORT_LIMIT = 4 * 1024 * 1024
ARTIFACT_LIMIT = 2 * 1024 * 1024 * 1024
SHA = re.compile(r"[0-9a-f]{64}\Z")
COMMIT = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
IDENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
PINNED = {"source", "dependency", "secret", "artifact", "behavior"}

class Denied(Exception):
    pass

def require(ok, why):
    if not ok:
        raise Denied(why)

def strict_fields(data, fields, label):
    require(type(data) is dict and set(data) == set(fields), "invalid " + label + " fields")

def parse(raw, label):
    def pairs(items):
        out = {}
        for key, value in items:
            require(key not in out, "duplicate " + label + " key")
            out[key] = value
        return out
    def reject_constant(_):
        raise Denied("invalid numeric constant")
    try:
        return json.loads(raw, object_pairs_hook=pairs, parse_constant=reject_constant)
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise Denied("invalid " + label + " JSON") from exc

def safe_open(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        require(stat.S_ISREG(os.fstat(fd).st_mode), "release inputs must be regular files")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise

def limited(path, cap):
    with safe_open(path) as stream:
        data = stream.read(cap + 1)
    require(len(data) <= cap, "release input exceeded its bound")
    return data

def digest(data):
    return hashlib.sha256(data).hexdigest()

def since(text):
    require(type(text) is str and re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", text), "timestamp must be UTC RFC3339 seconds")
    try:
        return dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise Denied("invalid timestamp") from exc

def fresh(ts, now, max_age, label):
    age = (now - ts).total_seconds()
    require(0 <= age <= max_age, label + " is future-dated or stale")

def verify_signature(pubkey, signed_bytes, signature, tmp):
    # Ed25519 signatures are 64 bytes. OpenSSL owns all crypto operations.
    require(len(signature) == 64, "invalid reviewer signature length")
    for name, content in (("trusted.pem", pubkey), ("message", signed_bytes), ("signature", signature)):
        (tmp / name).write_bytes(content)
    openssl = next((candidate for candidate in ("/opt/homebrew/opt/openssl@3/bin/openssl", "/usr/local/opt/openssl@3/bin/openssl", "/usr/bin/openssl", "/usr/local/bin/openssl") if os.path.isfile(candidate) and os.access(candidate, os.X_OK)), None)
    require(openssl is not None, "trusted OpenSSL binary unavailable")
    cwd = str(tmp)
    result = subprocess.run([openssl, "pkey", "-pubin", "-in", "trusted.pem", "-text", "-noout"],
                            cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True, timeout=5,
                            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "OPENSSL_CONF": "/dev/null"})
    require(result.returncode == 0 and result.stdout.splitlines()[:1] == [b"ED25519 Public-Key:"], "review key is not accepted Ed25519")
    result = subprocess.run([openssl, "pkeyutl", "-verify", "-pubin", "-inkey", "trusted.pem",
                             "-rawin", "-in", "message", "-sigfile", "signature"],
                            cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True, timeout=5,
                            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "OPENSSL_CONF": "/dev/null"})
    require(result.returncode == 0, "independent review signature failed")

def copy_artifact(path, out):
    total, hasher = 0, hashlib.sha256()
    with safe_open(path) as src, out.open("xb") as dst:
        for block in iter(lambda: src.read(1024 * 1024), b""):
            total += len(block)
            require(total <= ARTIFACT_LIMIT, "artifact exceeds size cap")
            hasher.update(block)
            dst.write(block)
    require(total > 0, "empty artifact")
    out.chmod(0o400)
    return hasher.hexdigest()

def governed_release(*, policy_path, expected_policy_sha256, expected_commit, artifact,
                     evidence_path, reports_root, review_path, signature_path, reviewer_public_key,
                     consume=None, now=None):
    """Trusted runner may supply consume(verified_copy, receipt); CLI never deploys."""
    now = now or dt.datetime.now(dt.timezone.utc)
    require(type(expected_commit) is str and bool(COMMIT.fullmatch(expected_commit)), "invalid trusted revision")
    require(type(expected_policy_sha256) is str and bool(SHA.fullmatch(expected_policy_sha256)), "invalid trusted policy digest")
    policy_raw = limited(policy_path, META_LIMIT)
    require(digest(policy_raw) == expected_policy_sha256, "owner policy pin mismatch")
    policy = parse(policy_raw, "policy")
    strict_fields(policy, ["schema", "project", "profile", "check_ids", "evidence_ttl_seconds", "review_ttl_seconds", "reviewer_key_sha256"], "policy")
    require(policy["schema"] == "jsec-001-policy-v1", "unknown policy schema")
    for key in ("project", "profile"):
        require(type(policy[key]) is str and IDENT.fullmatch(policy[key]), "invalid policy identity")
    require(type(policy["check_ids"]) is list and all(type(x) is str and IDENT.fullmatch(x) for x in policy["check_ids"]), "invalid checks policy")
    required = set(policy["check_ids"])
    require(PINNED <= required and len(required) == len(policy["check_ids"]) and len(required) <= 64, "incomplete or duplicate policy check IDs")
    for key in ("evidence_ttl_seconds", "review_ttl_seconds"):
        require(type(policy[key]) is int and 60 <= policy[key] <= 86400, "invalid policy freshness window")
    require(type(policy["reviewer_key_sha256"]) is str and SHA.fullmatch(policy["reviewer_key_sha256"]), "invalid reviewer pin")

    ev_raw = limited(evidence_path, META_LIMIT)
    ev = parse(ev_raw, "evidence")
    strict_fields(ev, ["schema", "project", "profile", "commit", "artifact_sha256", "policy_sha256", "completed_at", "checks"], "evidence")
    require(ev["schema"] == "jsec-001-evidence-v1", "unknown evidence schema")
    require((ev["project"], ev["profile"], ev["commit"], ev["policy_sha256"]) ==
            (policy["project"], policy["profile"], expected_commit, expected_policy_sha256), "evidence scope, commit, or policy mismatch")
    require(type(ev["artifact_sha256"]) is str and SHA.fullmatch(ev["artifact_sha256"]), "invalid artifact digest")
    ev_time = since(ev["completed_at"])
    fresh(ev_time, now, policy["evidence_ttl_seconds"], "evidence")
    require(type(ev["checks"]) is list and len(ev["checks"]) == len(required), "required checks missing or extra")
    seen = set()
    for check in ev["checks"]:
        strict_fields(check, ["id", "result", "report_sha256"], "check")
        name = check["id"]
        require(type(name) is str and name in required and name not in seen, "unknown or duplicate required check")
        require(check["result"] == "PASS", "required check did not pass: " + name)
        seen.add(name)
        report = limited(Path(reports_root) / (name + ".json"), REPORT_LIMIT)
        require(type(check["report_sha256"]) is str and digest(report) == check["report_sha256"], "check report digest mismatch: " + name)
        record = parse(report, "check report")
        strict_fields(record, ["schema", "id", "commit", "artifact_sha256", "result", "completed_at", "tool", "detail"], "check report")
        require((record["schema"], record["id"], record["commit"], record["artifact_sha256"], record["result"]) ==
                ("jsec-001-check-v1", name, expected_commit, ev["artifact_sha256"], "PASS"), "check report scope or verdict mismatch: " + name)
        require(type(record["tool"]) is str and bool(record["tool"].strip()) and type(record["detail"]) is str and bool(record["detail"].strip()), "check report lacks tool or detail: " + name)
        check_time = since(record["completed_at"])
        fresh(check_time, now, policy["evidence_ttl_seconds"], "check report")
        require(check_time <= ev_time, "check completed after summary")
    require(seen == required, "incomplete evidence coverage")

    review_raw = limited(review_path, META_LIMIT)
    review = parse(review_raw, "review")
    strict_fields(review, ["schema", "project", "profile", "commit", "artifact_sha256", "policy_sha256", "evidence_sha256", "decision", "reviewed_at"], "review")
    require((review["schema"], review["project"], review["profile"], review["commit"], review["artifact_sha256"],
             review["policy_sha256"], review["evidence_sha256"], review["decision"]) ==
            ("jsec-001-review-v1", ev["project"], ev["profile"], expected_commit, ev["artifact_sha256"],
             expected_policy_sha256, digest(ev_raw), "APPROVE"), "review missing, denied or not bound to this evidence")
    review_time = since(review["reviewed_at"])
    fresh(review_time, now, policy["review_ttl_seconds"], "review")
    require(review_time >= ev_time, "review predates evidence")
    pubkey = limited(reviewer_public_key, 4096)
    require(digest(pubkey) == policy["reviewer_key_sha256"], "review key pin mismatch")
    signature = limited(signature_path, 64)
    with tempfile.TemporaryDirectory(prefix="jsec-gate-") as path:
        tmp = Path(path)
        verify_signature(pubkey, review_raw, signature, tmp)
        actual = copy_artifact(artifact, tmp / "verified-artifact")
        require(actual == ev["artifact_sha256"], "artifact bytes do not match evidence")
        receipt = {"decision": "PASS", "project": ev["project"], "profile": ev["profile"], "commit": expected_commit,
                   "artifact_sha256": actual, "policy_sha256": expected_policy_sha256, "evidence_sha256": digest(ev_raw),
                   "review_sha256": digest(review_raw)}
        if consume is not None:
            consume(tmp / "verified-artifact", receipt)
        return receipt

def main():
    p = argparse.ArgumentParser(description=__doc__)
    for flag in ("policy-path", "expected-policy-sha256", "expected-commit", "artifact", "evidence-path",
                 "reports-root", "review-path", "signature-path", "reviewer-public-key"):
        p.add_argument("--" + flag, required=True)
    try:
        print(json.dumps(governed_release(**vars(p.parse_args())), sort_keys=True))
        return 0
    except (Denied, OSError, subprocess.SubprocessError) as exc:
        # Cap and neutralize unexpected tool messages in logs.
        print(json.dumps({"decision": "BLOCK", "reason": str(exc)[:240]}, sort_keys=True))
        return 1

if __name__ == "__main__":
    raise SystemExit(main())
