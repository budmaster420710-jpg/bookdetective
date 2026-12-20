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
TARGET_FIELDS = {"provider", "account", "service", "environment"}
PROVENANCE_PINS = {"runner_id", "runner_sha256", "tool_sha256", "rules_sha256"}
PINNED = {"source", "dependency", "secret", "artifact", "behavior"}

class Denied(Exception):
    pass

def require(ok, why):
    if not ok:
        raise Denied(why)

def strict_fields(data, fields, label):
    require(type(data) is dict and set(data) == set(fields), "invalid " + label + " fields")

def target_tuple(value):
    strict_fields(value, TARGET_FIELDS, "deployment target")
    require(all(type(v) is str and IDENT.fullmatch(v) for v in value.values()),
            "invalid deployment target identifier")
    # Detach from caller-owned mutable dictionaries before further checks.
    return {k: value[k] for k in sorted(TARGET_FIELDS)}

def valid_digest(value):
    return type(value) is str and bool(SHA.fullmatch(value))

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

def governed_release(*, policy_path, expected_policy_sha256, expected_commit, expected_target,
                     deployment_config_path, artifact, evidence_path, reports_root, review_path,
                     signature_path, reviewer_public_key, consume=None, clock=None):
    """Trusted runner may consume(verified_artifact, verified_config, receipt); CLI never deploys."""
    clock = clock or (lambda: dt.datetime.now(dt.timezone.utc))
    now = clock()
    target = target_tuple(expected_target)
    config_raw = limited(deployment_config_path, META_LIMIT)
    require(bool(config_raw), "deployment configuration is empty")
    config_sha = digest(config_raw)
    require(type(expected_commit) is str and bool(COMMIT.fullmatch(expected_commit)), "invalid trusted revision")
    require(type(expected_policy_sha256) is str and bool(SHA.fullmatch(expected_policy_sha256)), "invalid trusted policy digest")
    policy_raw = limited(policy_path, META_LIMIT)
    require(digest(policy_raw) == expected_policy_sha256, "owner policy pin mismatch")
    policy = parse(policy_raw, "policy")
    strict_fields(policy, ["schema", "project", "profile", "target", "deployment_config_sha256", "check_ids", "check_profiles", "evidence_ttl_seconds", "review_ttl_seconds", "reviewer_key_sha256"], "policy")
    require(policy["schema"] == "jsec-001-policy-v2", "unknown policy schema")
    require(target_tuple(policy["target"]) == target, "owner-pinned deployment target mismatch")
    require(valid_digest(policy["deployment_config_sha256"]) and policy["deployment_config_sha256"] == config_sha,
            "owner-pinned deployment configuration mismatch")
    for key in ("project", "profile"):
        require(type(policy[key]) is str and IDENT.fullmatch(policy[key]), "invalid policy identity")
    require(type(policy["check_ids"]) is list and all(type(x) is str and IDENT.fullmatch(x) for x in policy["check_ids"]), "invalid checks policy")
    required = set(policy["check_ids"])
    require(PINNED <= required and len(required) == len(policy["check_ids"]) and len(required) <= 64, "incomplete or duplicate policy check IDs")
    strict_fields(policy["check_profiles"], required, "check profile map")
    for check_id, profile in policy["check_profiles"].items():
        strict_fields(profile, PROVENANCE_PINS, "check profile")
        require(type(profile["runner_id"]) is str and IDENT.fullmatch(profile["runner_id"]) and
                all(valid_digest(profile[k]) for k in ("runner_sha256", "tool_sha256", "rules_sha256")),
                "invalid provenance pins: " + check_id)
    for key in ("evidence_ttl_seconds", "review_ttl_seconds"):
        require(type(policy[key]) is int and 60 <= policy[key] <= 86400, "invalid policy freshness window")
    require(type(policy["reviewer_key_sha256"]) is str and SHA.fullmatch(policy["reviewer_key_sha256"]), "invalid reviewer pin")

    ev_raw = limited(evidence_path, META_LIMIT)
    ev = parse(ev_raw, "evidence")
    strict_fields(ev, ["schema", "project", "profile", "target", "deployment_config_sha256", "commit", "artifact_sha256", "policy_sha256", "completed_at", "checks"], "evidence")
    require(ev["schema"] == "jsec-001-evidence-v2", "unknown evidence schema")
    require((ev["project"], ev["profile"], ev["commit"], ev["policy_sha256"]) ==
            (policy["project"], policy["profile"], expected_commit, expected_policy_sha256), "evidence scope, commit, or policy mismatch")
    require(target_tuple(ev["target"]) == target and ev["deployment_config_sha256"] == config_sha,
            "evidence target or deployment configuration mismatch")
    require(valid_digest(ev["artifact_sha256"]), "invalid artifact digest")
    ev_time = since(ev["completed_at"])
    fresh(ev_time, now, policy["evidence_ttl_seconds"], "evidence")
    require(type(ev["checks"]) is list and len(ev["checks"]) == len(required), "required checks missing or extra")
    seen = set()
    check_times = []
    verified_runs = {}
    for check in ev["checks"]:
        strict_fields(check, ["id", "result", "report_sha256"], "check")
        name = check["id"]
        require(type(name) is str and name in required and name not in seen, "unknown or duplicate required check")
        require(check["result"] == "PASS", "required check did not pass: " + name)
        seen.add(name)
        report = limited(Path(reports_root) / (name + ".json"), REPORT_LIMIT)
        require(type(check["report_sha256"]) is str and digest(report) == check["report_sha256"], "check report digest mismatch: " + name)
        record = parse(report, "check report")
        strict_fields(record, ["schema", "id", "commit", "artifact_sha256", "target", "deployment_config_sha256", "result", "completed_at", "provenance", "tool", "detail"], "check report")
        require((record["schema"], record["id"], record["commit"], record["artifact_sha256"], record["result"]) ==
                ("jsec-001-check-v2", name, expected_commit, ev["artifact_sha256"], "PASS"), "check report scope or verdict mismatch: " + name)
        require(target_tuple(record["target"]) == target and record["deployment_config_sha256"] == config_sha,
                "check report target or deployment configuration mismatch: " + name)
        provenance = record["provenance"]
        strict_fields(provenance, PROVENANCE_PINS | {"run_id"}, "check provenance")
        require(type(provenance["run_id"]) is str and IDENT.fullmatch(provenance["run_id"]),
                "missing or invalid reviewed run ID: " + name)
        require({key: provenance[key] for key in PROVENANCE_PINS} == policy["check_profiles"][name],
                "check provenance does not match owner pins: " + name)
        verified_runs[name] = provenance["run_id"]
        require(type(record["tool"]) is str and bool(record["tool"].strip()) and type(record["detail"]) is str and bool(record["detail"].strip()), "check report lacks tool or detail: " + name)
        check_time = since(record["completed_at"])
        fresh(check_time, now, policy["evidence_ttl_seconds"], "check report")
        require(check_time <= ev_time, "check completed after summary")
        check_times.append(check_time)
    require(seen == required, "incomplete evidence coverage")

    review_raw = limited(review_path, META_LIMIT)
    review = parse(review_raw, "review")
    strict_fields(review, ["schema", "project", "profile", "target", "deployment_config_sha256", "commit", "artifact_sha256", "policy_sha256", "evidence_sha256", "decision", "reviewed_at"], "review")
    require((review["schema"], review["project"], review["profile"], review["commit"], review["artifact_sha256"],
             review["policy_sha256"], review["evidence_sha256"], review["decision"]) ==
            ("jsec-001-review-v2", ev["project"], ev["profile"], expected_commit, ev["artifact_sha256"],
             expected_policy_sha256, digest(ev_raw), "APPROVE"), "review missing, denied or not bound to this evidence")
    require(target_tuple(review["target"]) == target and review["deployment_config_sha256"] == config_sha,
            "review target or deployment configuration mismatch")
    review_time = since(review["reviewed_at"])
    fresh(review_time, now, policy["review_ttl_seconds"], "review")
    require(review_time >= ev_time, "review predates evidence")
    pubkey = limited(reviewer_public_key, 4096)
    require(digest(pubkey) == policy["reviewer_key_sha256"], "review key pin mismatch")
    signature = limited(signature_path, 64)
    with tempfile.TemporaryDirectory(prefix="jsec-gate-") as path:
        tmp = Path(path)
        verify_signature(pubkey, review_raw, signature, tmp)
        verified_artifact = tmp / "verified-artifact"
        verified_config = tmp / "verified-deployment-config"
        actual = copy_artifact(artifact, verified_artifact)
        require(actual == ev["artifact_sha256"], "artifact bytes do not match evidence")
        with verified_config.open("xb") as out:
            out.write(config_raw)
        verified_config.chmod(0o400)
        receipt = {"decision": "PASS", "project": ev["project"], "profile": ev["profile"], "commit": expected_commit,
                   "target": target, "deployment_config_sha256": config_sha, "reviewed_run_ids": verified_runs,
                   "artifact_sha256": actual, "policy_sha256": expected_policy_sha256, "evidence_sha256": digest(ev_raw),
                   "review_sha256": digest(review_raw)}
        # Artifact copy, tool verification, or scheduling might have consumed the
        # remaining validity window. Check every contributing receipt again.
        ready_at = clock()
        require(ready_at >= now, "trusted clock moved backward during verification")
        fresh(ev_time, ready_at, policy["evidence_ttl_seconds"], "pre-dispatch evidence")
        fresh(review_time, ready_at, policy["review_ttl_seconds"], "pre-dispatch review")
        for check_time in check_times:
            fresh(check_time, ready_at, policy["evidence_ttl_seconds"], "pre-dispatch check report")
        if consume is not None:
            consume(verified_artifact, verified_config, receipt)
        return receipt

def main():
    p = argparse.ArgumentParser(description=__doc__)
    for flag in ("policy-path", "expected-policy-sha256", "expected-commit", "artifact", "evidence-path",
                 "reports-root", "review-path", "signature-path", "reviewer-public-key",
                 "expected-target-json", "deployment-config-path"):
        p.add_argument("--" + flag, required=True)
    try:
        args = vars(p.parse_args())
        args["expected_target"] = parse(limited(args.pop("expected_target_json"), META_LIMIT), "trusted target")
        print(json.dumps(governed_release(**args), sort_keys=True))
        return 0
    except (Denied, OSError, subprocess.SubprocessError) as exc:
        # Cap and neutralize unexpected tool messages in logs.
        print(json.dumps({"decision": "BLOCK", "reason": str(exc)[:240]}, sort_keys=True))
        return 1

if __name__ == "__main__":
    raise SystemExit(main())
