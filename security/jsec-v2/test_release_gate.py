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
CONFIG = b'{"inference":false,"preview_urls":false,"test_fixture":true}'
TARGET = dict(provider="fixture-host", account="fixture-account", service="fixture-service", environment="fixture-staging")
ALT_TARGET = {**TARGET, "environment": "other-test-environment"}
PINS = dict(runner_id="fixture-protected-runner", runner_sha256="a"*64, tool_sha256="b"*64, rules_sha256="c"*64)
class GateTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        p=self.p=Path(self.temp.name)
        self.run_os("genpkey","-algorithm","ED25519","-out",str(p/"dummy.key"))
        self.run_os("pkey","-in",str(p/"dummy.key"),"-pubout","-out",str(p/"dummy.pub"))
        (p/"reports").mkdir()
        self.policy={"schema":"jsec-001-policy-v2","project":"fixture-app","profile":"payment","target":TARGET.copy(),"deployment_config_sha256":digest(CONFIG),"check_ids":CHECKS,
            "check_profiles":{name:PINS.copy() for name in CHECKS},
            "evidence_ttl_seconds":1800,"review_ttl_seconds":1800,"reviewer_key_sha256":digest((p/"dummy.pub").read_bytes())}
        self.policy_sha=self.put("policy.json",self.policy)
        self.art_sha=digest(FIXTURE)
        self.evidence={"schema":"jsec-001-evidence-v2","project":"fixture-app","profile":"payment","target":TARGET.copy(),"deployment_config_sha256":digest(CONFIG),"commit":REV,
            "artifact_sha256":self.art_sha,"policy_sha256":self.policy_sha,"completed_at":FRESH,"checks":[]}
        for check in CHECKS:
            r={"schema":"jsec-001-check-v2","id":check,"commit":REV,"artifact_sha256":self.art_sha,"result":"PASS","target":TARGET.copy(),"deployment_config_sha256":digest(CONFIG),
                "provenance":{**PINS,"run_id":"fixture-run-"+check},
                "completed_at":FRESH,"tool":"offline fixture","detail":"synthetic check summary"}
            self.evidence["checks"].append({"id":check,"result":"PASS","report_sha256":self.put(f"reports/{check}.json",r)})
        self.review={"schema":"jsec-001-review-v2","project":"fixture-app","profile":"payment","target":TARGET.copy(),"deployment_config_sha256":digest(CONFIG),"commit":REV,
            "artifact_sha256":self.art_sha,"policy_sha256":self.policy_sha,"reviewed_at":FRESH,"decision":"APPROVE"}
        (p/"artifact").write_bytes(FIXTURE)
        (p/"deploy-config").write_bytes(CONFIG)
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
        def fake_deploy(verified, config, receipt):
            self.callback_calls.append((verified.read_bytes(),config.read_bytes(),receipt["commit"],receipt["target"]))
        args=dict(policy_path=p/"policy.json",expected_policy_sha256=self.policy_sha,expected_commit=REV,
                  expected_target=TARGET.copy(),deployment_config_path=p/"deploy-config",artifact=p/"artifact",evidence_path=p/"evidence.json",reports_root=p/"reports",review_path=p/"review.json",
                  signature_path=p/"review.sig",reviewer_public_key=p/"dummy.pub",consume=fake_deploy,clock=lambda:NOW)
        args.update(overrides)
        return governed_release(**args)
    def blocked(self,**kwargs):
        with self.assertRaises((Denied,OSError)):
            self.gate(**kwargs)
        self.assertEqual(self.callback_calls,[])

    def test_01_exact_verified_copy_only(self):
        result=self.gate()
        self.assertEqual(result["decision"],"PASS")
        self.assertEqual(result["target"],TARGET)
        self.assertEqual(result["deployment_config_sha256"],digest(CONFIG))
        self.assertEqual(result["reviewed_run_ids"]["behavior"],"fixture-run-behavior")
        self.assertEqual(self.callback_calls,[(FIXTURE,CONFIG,REV,TARGET)])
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

    def change_source_report(self, transform):
        p=self.p/"reports"/"source.json"
        r=json.loads(p.read_text())
        transform(r)
        self.evidence["checks"][0]["report_sha256"]=self.put("reports/source.json",r)
        self.save_signed()
    def test_25_unapproved_trusted_target(self):
        self.blocked(expected_target=ALT_TARGET)
    def test_26_wrong_deployment_config_bytes(self):
        (self.p/"deploy-config").write_bytes(b'{"fixture":true,"flag":"other"}')
        self.blocked()
    def test_27_wrong_evidence_target_signed(self):
        self.evidence["target"]=ALT_TARGET;self.save_signed();self.blocked()
    def test_28_wrong_review_target_signed(self):
        self.review["target"]=ALT_TARGET;self.sign_review();self.blocked()
    def test_29_wrong_check_target_signed(self):
        self.change_source_report(lambda r:r.update(target=ALT_TARGET));self.blocked()
    def test_30_wrong_evidence_config_signed(self):
        self.evidence["deployment_config_sha256"]="d"*64;self.save_signed();self.blocked()
    def test_31_wrong_check_config_signed(self):
        self.change_source_report(lambda r:r.update(deployment_config_sha256="d"*64));self.blocked()
    def test_32_wrong_review_config_signed(self):
        self.review["deployment_config_sha256"]="d"*64;self.sign_review();self.blocked()
    def test_33_wrong_runner_digest_signed(self):
        self.change_source_report(lambda r:r["provenance"].update(runner_sha256="d"*64));self.blocked()
    def test_34_wrong_tool_or_rule_digest_signed(self):
        for field in ("tool_sha256", "rules_sha256"):
            with self.subTest(field=field):
                self.change_source_report(lambda r:r["provenance"].update({**PINS,field:"d"*64}));self.blocked()
    def test_35_missing_reviewed_run_id(self):
        self.change_source_report(lambda r:r["provenance"].pop("run_id"));self.blocked()
    def test_36_delayed_dispatch_expires_evidence(self):
        clock=iter([NOW,NOW+dt.timedelta(minutes=30)])
        self.blocked(clock=lambda:next(clock))
    def test_37_delayed_dispatch_expires_an_older_check_only(self):
        self.change_source_report(lambda r:r.update(completed_at="2026-12-20T13:40:00Z"))
        clock=iter([NOW,NOW+dt.timedelta(minutes=6)])
        self.blocked(clock=lambda:next(clock))
    def test_38_wall_clock_moves_back_during_gate(self):
        clock=iter([NOW,NOW-dt.timedelta(seconds=2)])
        self.blocked(clock=lambda:next(clock))
    def test_39_callback_gets_the_pinned_copy_not_mutable_input(self):
        def fake_deploy(verified, config, receipt):
            (self.p/"deploy-config").write_bytes(b"benign changed input")
            self.assertEqual(config.read_bytes(),CONFIG)
            self.assertEqual(digest(config.read_bytes()),receipt["deployment_config_sha256"])
            self.callback_calls.append((verified.read_bytes(),config.read_bytes()))
        self.gate(consume=fake_deploy)
        self.assertEqual(self.callback_calls,[(FIXTURE,CONFIG)])
    def test_40_delayed_dispatch_expires_review_only(self):
        self.policy["review_ttl_seconds"]=310
        self.policy_sha=self.put("policy.json", self.policy)
        self.evidence["policy_sha256"]=self.policy_sha
        self.review["policy_sha256"]=self.policy_sha
        self.save_signed()
        clock=iter([NOW,NOW+dt.timedelta(seconds=11)])
        self.blocked(clock=lambda:next(clock))

if __name__ == "__main__":
    unittest.main(verbosity=2)
