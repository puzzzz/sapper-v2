"""Contract tests for the persistent pentest research ledger."""
from __future__ import annotations

import contextlib
import http.server
import io
import json
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import research  # noqa: E402
import research_http  # noqa: E402
import sapper  # noqa: E402


class ResearchStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.store = sapper.Store(self.root / ".sapper")
        self.store.init("pentest", "continuous research")
        now = datetime.now(timezone.utc)
        self.policy_path = self.root / "policy.json"
        self.policy_path.write_text(json.dumps({
            "id": "lab-1", "mode": "pentest", "authorization_ref": "lab-owner",
            "targets": [{"id": "web-1", "scheme": "http", "host": "app.example.test",
                         "ports": [80]}],
            "allowed_actions": ["passive", "test_account_read"],
            "window": {"start": (now - timedelta(hours=1)).isoformat(),
                       "end": (now + timedelta(hours=1)).isoformat()},
        }), encoding="utf-8")
        self.rs = research.ResearchStore(self.store)
        self.rs.init_policy(self.policy_path)
        self.rs.set_threat({"principals": [
            {"id": "guest", "capability": "none", "scope": "public"},
            {"id": "owner", "capability": "read own order", "scope": "tenant-a"}],
            "data_flows": [{"id": "order-read", "asset_id": "web-1", "from": "guest",
                            "to": "order-store", "data": "synthetic order marker",
                            "boundary_id": "guest-to-user"}],
            "boundaries": [{"id": "guest-to-user", "asset_id": "web-1",
            "from": "guest", "to": "user data", "operation": "read-order",
            "invariant": "guest cannot read private orders"}]})
        self.spec = {
            "asset_id": "web-1", "target_version": "1.0", "principal": "unauthenticated",
            "boundary_id": "guest-to-user", "entry_class": "preauth",
            "operation": "read-order", "input_class": "foreign-order-id",
            "test_variant": "foreign-order-vs-owned", "hypothesis_class": "broken-authorization",
            "preconditions": [], "trigger_location": "remote", "trigger_credentials": [],
        }

    def tearDown(self):
        self.tmp.cleanup()

    def test_policy_and_case_deduplication(self):
        case, created = self.rs.propose_case(self.spec, "worker-a")
        self.assertTrue(created)
        same = dict(self.spec, preconditions=[])
        again, created = self.rs.propose_case(same, "worker-b")
        self.assertFalse(created)
        self.assertEqual(case["id"], again["id"])
        self.assertEqual(len(self.rs.list_cases()), 1)
        attempt = self.rs.claim_case(case["id"], "worker-a")
        renewed = self.rs.renew_attempt(attempt["id"], "worker-a", 1200)
        self.assertGreater(renewed["expires_at"], 0)
        with self.assertRaisesRegex(research.ResearchError, "already claimed"):
            self.rs.claim_case(case["id"], "worker-b")
        finished = self.rs.finish_attempt(attempt["id"], "worker-a", {
            "execution_status": "completed", "security_result": "negative",
            "observed": "access denied", "evidence_refs": [],
        })
        self.assertEqual(finished["security_result"], "negative")
        self.assertEqual(len(self.rs.attempt_history(case["id"])), 1)
        with self.assertRaisesRegex(research.ResearchError, "completed case already has a result"):
            self.rs.claim_case(case["id"], "worker-a")
        self.assertEqual(self.rs.status()["case_results"], {"negative": 1})

    def test_priority_changes_without_repeating_a_case(self):
        first, _ = self.rs.propose_case(self.spec, "worker-a")
        other_spec = dict(self.spec, test_variant="second-synthetic-input")
        second, _ = self.rs.propose_case(other_spec, "worker-a")
        triage = {"asset_value": 5, "boundary_impact": 5, "reachability": 4,
                  "confidence": 3, "test_cost": 1, "reason": "synthetic high value"}
        updated = self.rs.prioritize_case(second["id"], triage)
        self.assertEqual(updated["priority_score"], 26)
        self.assertEqual(self.rs.list_cases()[0]["id"], second["id"])
        duplicate, created = self.rs.propose_case(dict(other_spec, triage=triage), "worker-b")
        self.assertFalse(created)
        self.assertEqual(duplicate["id"], second["id"])
        self.assertEqual(self.rs.status()["priority_queue"][0]["case_id"], second["id"])

    def test_expired_lease_is_interrupted_not_replayed(self):
        case, _ = self.rs.propose_case(self.spec, "worker-a")
        attempt = self.rs.claim_case(case["id"], "worker-a")
        path = self.rs._case_path(case["id"])
        state = json.loads(path.read_text())
        state["lease"]["expires_at"] = 0
        path.write_text(json.dumps(state))
        self.assertEqual(self.rs.reconcile(), [attempt["id"]])
        self.assertEqual(self.rs.attempt_history(case["id"])[0]["execution_status"], "interrupted")
        with self.assertRaisesRegex(research.ResearchError, "needs --reason"):
            self.rs.claim_case(case["id"], "worker-b")

    def test_orphaned_attempt_is_recovered_without_replay(self):
        case, _ = self.rs.propose_case(self.spec, "worker-a")
        attempt = self.rs.claim_case(case["id"], "worker-a")
        path = self.rs._case_path(case["id"])
        state = json.loads(path.read_text())
        state["lease"] = None
        state["last_attempt"] = None
        path.write_text(json.dumps(state))
        self.assertEqual(self.rs.reconcile(), [attempt["id"]])
        self.assertEqual(self.rs.get_case(case["id"])["last_result"], "interrupted")
        with self.assertRaisesRegex(research.ResearchError, "needs --reason"):
            self.rs.claim_case(case["id"], "worker-b")

    def test_committed_result_survives_crash_before_case_update(self):
        case, _ = self.rs.propose_case(self.spec, "worker-a")
        attempt = self.rs.claim_case(case["id"], "worker-a")
        path = self.rs.attempts / (attempt["id"] + ".json")
        state = json.loads(path.read_text())
        state.update({"execution_status": "completed", "security_result": "negative"})
        path.write_text(json.dumps(state))
        case_path = self.rs._case_path(case["id"])
        case_state = json.loads(case_path.read_text())
        case_state["lease"]["expires_at"] = 0
        case_path.write_text(json.dumps(case_state))
        self.assertEqual(self.rs.reconcile(), [])
        self.assertEqual(self.rs.get_case(case["id"])["last_result"], "negative")
        with self.assertRaisesRegex(research.ResearchError, "completed case"):
            self.rs.claim_case(case["id"], "worker-b")

    def test_candidate_requires_independent_end_to_end_review(self):
        case, _ = self.rs.propose_case(self.spec, "worker-a")
        evidence = self.root / "redacted.txt"
        evidence.write_text("status=200; synthetic canary=lab-a", encoding="utf-8")
        digest = self.rs.save_artifact(evidence, redacted=True)["sha256"]
        source = self.rs.claim_case(case["id"], "worker-a")
        self.rs.finish_attempt(source["id"], "worker-a", {
            "execution_status": "completed", "security_result": "suspected_vulnerability",
            "observed": "synthetic canary returned", "evidence_refs": [digest],
        })
        candidate = self.rs.add_candidate({
            "source_case_id": case["id"], "source_attempt_id": source["id"],
            "entry_class": "preauth",
            "boundary_id": "guest-to-user", "required_capability": "none",
            "gained_capability": "read another user's order", "hypothesis": "auth bypass",
            "observed": "synthetic canary returned", "evidence_refs": [digest],
        }, "worker-a")
        verification_digest = self.rs.save_artifact_bytes(
            b"independent synthetic canary replay", True)["sha256"]
        verification = self.rs.claim_case(case["id"], "worker-b", "independent_validation")
        self.rs.finish_attempt(verification["id"], "worker-b", {
            "execution_status": "completed", "security_result": "suspected_vulnerability",
            "observed": "independent replay returned canary", "evidence_refs": [verification_digest],
        })
        review = {"decision": "confirmed", "reason": "independent replay",
                  "boundary_crossed": True, "expected_denial": True, "observed_allow": True,
                  "evidence_level": "L2", "evidence_refs": [verification_digest],
                  "verification_attempt_id": verification["id"],
                  "verified_environment": "target", "last_hop_verified": True,
                  "impact_type": "unauthorized_read"}
        with self.assertRaisesRegex(research.ResearchError, "reviewer must differ"):
            self.rs.review_candidate(candidate["id"], review, "worker-a")
        with self.assertRaisesRegex(research.ResearchError, "L3/L4"):
            self.rs.review_candidate(candidate["id"], review, "worker-b")
        review["evidence_level"] = "L3"
        accepted = self.rs.review_candidate(candidate["id"], review, "worker-b")
        self.assertEqual(accepted["state"], "confirmed")
        self.assertEqual(self.rs.status()["findings"], 1)
        self.assertIn("证据等级：L3", self.rs.report())

    def test_policy_change_pauses_research(self):
        policy = json.loads(self.policy_path.read_text())
        policy["authorization_ref"] = "changed"
        self.policy_path.write_text(json.dumps(policy), encoding="utf-8")
        with self.assertRaisesRegex(research.ResearchError, "policy changed"):
            self.rs.status()
        refreshed = self.rs.refresh_policy()
        self.assertEqual(refreshed["id"], "lab-1")
        self.assertEqual(self.rs.status()["policy_sha256"], refreshed["sha256"])
        self.assertEqual(len(self.rs.list_events("policy_refreshed")), 1)

    def test_preauth_never_accepts_trigger_credentials(self):
        spec = dict(self.spec, trigger_credentials=["ssh-admin"])
        with self.assertRaisesRegex(research.ResearchError, "including SSH"):
            self.rs.propose_case(spec, "worker-a")

    def test_concurrent_claim_has_one_winner(self):
        case, _ = self.rs.propose_case(self.spec, "creator")
        def claim(worker):
            try:
                return self.rs.claim_case(case["id"], worker)["id"]
            except research.ResearchError:
                return None
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(claim, [f"w{i}" for i in range(8)]))
        self.assertEqual(sum(item is not None for item in results), 1)
        self.assertEqual(len(self.rs.attempt_history(case["id"])), 1)

    def test_local_proof_cannot_claim_online_l3(self):
        policy = json.loads(self.policy_path.read_text())
        policy["targets"].append({"id": "binary", "type": "binary", "sha256": "a" * 64})
        policy["allowed_actions"].append("local_analysis")
        self.policy_path.write_text(json.dumps(policy))
        self.rs.policy_ref.unlink()
        self.rs.init_policy(self.policy_path)
        self.rs.set_threat({"principals": [
            {"id": "low", "capability": "low container", "scope": "local"},
            {"id": "high", "capability": "high container", "scope": "local"}],
            "data_flows": [{"id": "local-input", "asset_id": "binary", "from": "low",
                            "to": "privileged-parser", "data": "synthetic bytes",
                            "boundary_id": "container-boundary"}],
            "boundaries": [{"id": "container-boundary", "asset_id": "binary",
            "from": "low container", "to": "high container", "operation": "escape",
            "invariant": "low container cannot act as high container"}]})
        spec = dict(self.spec, asset_id="binary", principal="local-user",
                    entry_class="local_only", boundary_id="container-boundary",
                    trigger_location="local")
        case, _ = self.rs.propose_case(spec, "a")
        expired = json.loads(self.policy_path.read_text())
        now = datetime.now(timezone.utc)
        expired["window"] = {"start": (now - timedelta(days=2)).isoformat(),
                             "end": (now - timedelta(days=1)).isoformat()}
        self.policy_path.write_text(json.dumps(expired))
        self.rs.refresh_policy()
        self.assertEqual(self.rs.status()["policy_state"], "policy_paused")
        digest = self.rs.save_artifact_bytes(b"synthetic local proof", True)["sha256"]
        first = self.rs.claim_case(case["id"], "a")
        self.rs.finish_attempt(first["id"], "a", {"execution_status": "completed",
            "security_result": "suspected_vulnerability", "evidence_refs": [digest]})
        candidate = self.rs.add_candidate({"source_case_id": case["id"],
            "source_attempt_id": first["id"], "entry_class": "local_only",
            "boundary_id": "container-boundary", "required_capability": "low container",
            "gained_capability": "high container", "hypothesis": "synthetic",
            "observed": "local only", "evidence_refs": [digest]}, "a")
        second_digest = self.rs.save_artifact_bytes(b"independent local proof", True)["sha256"]
        second = self.rs.claim_case(case["id"], "b", "independent_validation")
        self.rs.finish_attempt(second["id"], "b", {"execution_status": "completed",
            "security_result": "suspected_vulnerability", "evidence_refs": [second_digest]})
        review = {"decision": "confirmed", "reason": "local replay",
                  "boundary_crossed": True, "expected_denial": True,
                  "observed_allow": True, "local_proof": True,
                  "evidence_level": "L3", "evidence_refs": [second_digest],
                  "verified_environment": "local", "impact_type": "privilege_escalation",
                  "verification_attempt_id": second["id"]}
        with self.assertRaisesRegex(research.ResearchError, "cannot claim online L3/L4"):
            self.rs.review_candidate(candidate["id"], review, "b")
        review["evidence_level"] = None
        self.rs.review_candidate(candidate["id"], review, "b")

    def test_cli_status(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            rc = sapper.main(["--store", str(self.store.root), "research", "status"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(output.getvalue())["engagement"], "lab-1")


class ScopedHTTPTests(unittest.TestCase):
    def test_one_scoped_request_is_recorded_and_off_scope_is_blocked(self):
        hits = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                hits.append(self.path)
                if self.path == "/redir":
                    self.send_response(302)
                    self.send_header("Location", "http://offscope.example.test/private?token=synthetic")
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"synthetic lab response")

            def do_POST(self):
                hits.append("POST " + self.path)
                self.send_response(204)
                self.end_headers()

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                store = sapper.Store(root / ".sapper")
                store.init("pentest", "continuous")
                now = datetime.now(timezone.utc)
                port = server.server_port
                policy_path = root / "policy.json"
                policy_path.write_text(json.dumps({
                    "id": "local-lab", "mode": "pentest", "authorization_ref": "local-test",
                    "targets": [{"id": "web", "scheme": "http", "host": "127.0.0.1",
                                 "ports": [port]}],
                    "allowed_actions": ["test_account_read", "test_account_write"],
                    "action_grants": [{"id": "write-1", "asset_id": "web",
                        "action_class": "test_account_write", "max_requests": 1,
                        "expires_at": (now + timedelta(minutes=5)).isoformat()}],
                    "window": {"start": (now - timedelta(minutes=5)).isoformat(),
                               "end": (now + timedelta(minutes=5)).isoformat()},
                }), encoding="utf-8")
                rs = research.ResearchStore(store)
                rs.init_policy(policy_path)
                case, _ = rs.propose_case({
                    "asset_id": "web", "target_version": "local", "principal": "unauthenticated",
                    "boundary_id": "lab-boundary", "entry_class": "preauth",
                    "operation": "read", "input_class": "synthetic", "hypothesis_class": "lab",
                    "preconditions": [], "test_variant": "local-path-x",
                    "trigger_location": "remote", "trigger_credentials": [],
                }, "test")
                with self.assertRaisesRegex(research.ResearchError, "outside the case target"):
                    research_http.probe(rs, {"case_id": case["id"],
                        "url": f"http://localhost:{port}/x", "action_class": "test_account_read"}, "test")
                with self.assertRaisesRegex(research.ResearchError, "preauth HTTP case"):
                    research_http.probe(rs, {"case_id": case["id"],
                        "url": f"http://127.0.0.1:{port}/x", "action_class": "test_account_read",
                        "headers": {"Authorization": "synthetic"}}, "test")
                self.assertEqual(hits, [])
                result = research_http.probe(rs, {"case_id": case["id"],
                    "url": f"http://127.0.0.1:{port}/x", "action_class": "test_account_read"}, "test")
                self.assertEqual(hits, ["/x"])
                self.assertEqual(result["observation"]["status"], 200)
                self.assertEqual(result["attempt"]["security_result"], "inconclusive")
                rs.check_refs([result["evidence_ref"]])
                self.assertEqual(len(rs.attempt_history(case["id"])), 1)
                redirect_spec = dict(case["spec"], test_variant="redirect-check")
                redirect_case, _ = rs.propose_case(redirect_spec, "test")
                redirected = research_http.probe(rs, {"case_id": redirect_case["id"],
                    "url": f"http://127.0.0.1:{port}/redir",
                    "action_class": "test_account_read"}, "test")
                self.assertEqual(redirected["observation"]["status"], 302)
                self.assertEqual(redirected["observation"]["redirect_host"],
                                 "offscope.example.test")
                self.assertEqual(hits, ["/x", "/redir"])
                write_case, _ = rs.propose_case({
                    "asset_id": "web", "target_version": "local", "principal": "test-user",
                    "boundary_id": "lab-boundary", "entry_class": "postauth",
                    "operation": "write", "input_class": "synthetic", "hypothesis_class": "lab",
                    "preconditions": [], "test_variant": "local-post-x",
                    "trigger_location": "remote", "trigger_credentials": ["test-user"],
                }, "test")
                with self.assertRaisesRegex(research.ResearchError, "action_grant_id"):
                    research_http.probe(rs, {"case_id": write_case["id"],
                        "url": f"http://127.0.0.1:{port}/x", "method": "POST",
                        "action_class": "test_account_write", "credential_ref": "test-user"}, "test")
                self.assertEqual(hits, ["/x", "/redir"])
                self.assertEqual(rs.attempt_history(write_case["id"])[0]["execution_status"],
                                 "blocked_by_policy")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
