import datetime as dt
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from release_gate import Denied, digest, governed_release

FRESH = "2026-12-20T14:00:00Z"
OLDER = "2026-12-20T12:00:00Z"
FUTURE = "2026-12-20T14:10:00Z"
NOW = dt.datetime.fromisoformat("2026-12-20T14:05:00+00:00")
REV = "a"*40
CHECKS = ["source", "dependency", "secret", "artifact", "behavior", "payment"]
FIXTURE = b"synthetic release artifact; no risky code"
class GateTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        p=self.p=Path(self.temp.name)
        self.run_os("genpkey","-algorithm","ED25519","-out",str(p/"dummy.key"))
        self.run_os("pkey","-in",str(p/"dummy.key"),"-pubout","-out",str(p/"dummy.pub"))
        (p/"reports").mkdir()
        self.policy={"schema":"jsec-001-policy-v1","project":"fixture-app","profile":"payment","check_ids":CHECKS,
            "evidence_ttl_seconds":1800,"review_ttl_seconds":1800,"reviewer_key_sha256":digest((p/"dummy.pub").read_bytes())}
        self.policy_sha=self.put("policy.json",self.policy)
        self.art_sha=digest(FIXTURE)
        self.evidence={"schema":"jsec-001-evidence-v1","project":"fixture-app","profile":"payment","commit":REV,
            "artifact_sha256":self.art_sha,"policy_sha256":self.policy_sha,"completed_at":FRESH,"checks":[]}
        for check in CHECKS:
            r={"schema":"jsec-001-check-v1","id":check,"commit":REV,"artifact_sha256":self.art_sha,"result":"PASS",
                "completed_at":FRESH,"tool":"offline fixture","detail":"synthetic check summary"}
            self.evidence["checks"].append({"id":check,"result":"PASS","report_sha256":self.put(f"reports/{check}.json",r)})
        self.review={"schema":"jsec-001-review-v1","project":"fixture-app","profile":"payment","commit":REV,
            "artifact_sha256":self.art_sha,"policy_sha256":self.policy_sha,"reviewed_at":FRESH,"decision":"APPROVE"}
        (p/"artifact").write_bytes(FIXTURE)
        self.callback_calls=[]
        self.save_signed()
    def run_os(self,*args):
        subprocess.run(["/usr/bin/openssl",*args],stdin=subprocess.DEVNULL,capture_output=True,check=True)
    def put(self,name,d):
        raw=json.dumps(d,sort_keys=True).encode();(self.p/name).write_bytes(raw);return digest(raw)
    def save_signed(self):
        self.review["evidence_sha256"]=self.put("evidence.json",self.evidence)
        self.sign_review()
    def sign_review(self):
        self.put("review.json",self.review)
        p=self.p
        self.run_os("pkeyutl","-sign","-rawin","-inkey",str(p/"dummy.key"),"-in",str(p/"review.json"),"-out",str(p/"review.sig"))
    def gate(self, **overrides):
        p=self.p
        def fake_deploy(verified, receipt):
            self.callback_calls.append((verified.read_bytes(),receipt["commit"]))
        args=dict(policy_path=p/"policy.json",expected_policy_sha256=self.policy_sha,expected_commit=REV,
                  artifact=p/"artifact",evidence_path=p/"evidence.json",reports_root=p/"reports",review_path=p/"review.json",
                  signature_path=p/"review.sig",reviewer_public_key=p/"dummy.pub",consume=fake_deploy,now=NOW)
        args.update(overrides)
        return governed_release(**args)
    def blocked(self,**kwargs):
        with self.assertRaises((Denied,OSError)):
            self.gate(**kwargs)
        self.assertEqual(self.callback_calls,[])

    def test_01_exact_verified_copy_only(self):
        self.assertEqual(self.gate()["decision"],"PASS")
        self.assertEqual(self.callback_calls,[(FIXTURE,REV)])
    def test_02_known_failure(self):
        self.evidence["checks"][0]["result"]="FAIL";self.save_signed();self.blocked()
    def test_03_skipped(self):
        self.evidence["checks"][0]["result"]="SKIPPED";self.save_signed();self.blocked()
    def test_04_missing_check(self):
        self.evidence["checks"].pop();self.save_signed();self.blocked()
    def test_05_duplicate_check(self):
        self.evidence["checks"][0]=self.evidence["checks"][1].copy();self.save_signed();self.blocked()
    def test_06_neutral(self):
        self.evidence["checks"][0]["result"]="NEUTRAL";self.save_signed();self.blocked()
    def test_07_stale_evidence(self):
        self.evidence["completed_at"]=OLDER;self.save_signed();self.blocked()
    def test_08_future_evidence(self):
        self.evidence["completed_at"]=FUTURE;self.save_signed();self.blocked()
    def test_09_wrong_commit(self):
        self.blocked(expected_commit="b"*40)
    def test_10_changed_artifact(self):
        (self.p/"artifact").write_bytes(b"changed harmless artifact");self.blocked()
    def test_11_missing_report(self):
        self.blocked(reports_root=self.p/"reports-absent")
    def test_12_changed_report(self):
        (self.p/"reports"/"source.json").write_text("{}");self.blocked()
    def test_13_report_status_mismatch_even_if_exact_hash(self):
        p=self.p/"reports"/"source.json";r=json.loads(p.read_text());r["result"]="FAIL"
        self.evidence["checks"][0]["report_sha256"]=self.put("reports/source.json",r)
        self.save_signed();self.blocked()
    def test_14_review_missing(self):
        self.blocked(review_path=self.p/"approval-absent")
    def test_15_review_declined_signed(self):
        self.review["decision"]="DECLINE";self.sign_review();self.blocked()
    def test_16_review_wrong_scope_signed(self):
        self.review["profile"]="wrong";self.sign_review();self.blocked()
    def test_17_wrong_signature(self):
        p=self.p/"review.sig";sig=bytearray(p.read_bytes());sig[0]^=1;p.write_bytes(sig);self.blocked()
    def test_18_policy_pin_changed(self):
        self.policy["evidence_ttl_seconds"]=900;self.put("policy.json",self.policy);self.blocked()
    def test_19_review_stale(self):
        self.review["reviewed_at"]=OLDER;self.sign_review();self.blocked()
    def test_20_duplicate_json_key(self):
        p=self.p/"evidence.json";old=p.read_bytes();p.write_bytes(b'{"schema":"shadow",'+old[1:]);self.blocked()
    def test_21_wrong_reviewer_key(self):
        p=self.p;self.run_os("genpkey","-algorithm","ED25519","-out",str(p/"other.key"))
        self.run_os("pkey","-in",str(p/"other.key"),"-pubout","-out",str(p/"other.pub"))
        self.blocked(reviewer_public_key=p/"other.pub")
    def test_22_symlink_artifact(self):
        os.symlink("artifact",self.p/"artifact-link")
        self.blocked(artifact=self.p/"artifact-link")
    def test_23_review_not_bound_to_new_manifest(self):
        self.evidence["checks"].reverse();self.put("evidence.json",self.evidence);self.blocked()
    def test_24_not_tested(self):
        self.evidence["checks"][0]["result"]="NOT TESTED";self.save_signed();self.blocked()

if __name__ == "__main__":
    unittest.main(verbosity=2)
