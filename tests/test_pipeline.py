"""
Tests — Pipeline + API integration
Verifies end-to-end execution, YARA result propagation, JSON structure,
and API endpoint correctness.
"""

from __future__ import annotations

import io
import json
import os
import sys
import tempfile

import pytest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO_ROOT)


# ── Pipeline tests ────────────────────────────────────────────────────────────

class TestPipelineExecution:
    @pytest.fixture
    def ps_path(self, tmp_path):
        p = tmp_path / "payload.bat"
        p.write_bytes(b"powershell -ep bypass -w hidden -enc dGVzdA==\n8.8.8.8\nevil@attacker.ru")
        return str(p)

    @pytest.fixture
    def clean_path(self, tmp_path):
        p = tmp_path / "readme.txt"
        p.write_bytes(b"This is a harmless readme file with no IOCs.")
        return str(p)

    def test_pipeline_returns_dict(self, ps_path):
        from pipeline import MalwareAnalysisPipeline
        result = MalwareAnalysisPipeline(ps_path).run()
        assert isinstance(result, dict)

    def test_pipeline_top_level_keys(self, ps_path):
        from pipeline import MalwareAnalysisPipeline
        result = MalwareAnalysisPipeline(ps_path).run()
        for key in ("file_info", "static_analysis", "pe_analysis", "threat_intel"):
            assert key in result, f"Missing top-level key: {key}"

    def test_yara_matches_in_result(self, ps_path):
        from pipeline import MalwareAnalysisPipeline
        result = MalwareAnalysisPipeline(ps_path).run()
        sa = result["static_analysis"]
        assert "yara_matches" in sa
        assert isinstance(sa["yara_matches"], list)
        # GEN_PowerShell should fire on our test file
        rules = [m["rule_name"] for m in sa["yara_matches"]]
        assert "GEN_PowerShell" in rules, (
            f"GEN_PowerShell not in yara_matches. Got: {rules}"
        )

    def test_yara_scan_meta_in_result(self, ps_path):
        from pipeline import MalwareAnalysisPipeline
        result = MalwareAnalysisPipeline(ps_path).run()
        sa = result["static_analysis"]
        assert "yara_scan_meta" in sa
        assert sa["yara_scan_meta"]["match_count"] >= 1

    def test_hashes_in_result(self, ps_path):
        from pipeline import MalwareAnalysisPipeline
        result = MalwareAnalysisPipeline(ps_path).run()
        hashes = result["file_info"]["hashes"]
        assert len(hashes.get("md5",    "")) == 32
        assert len(hashes.get("sha1",   "")) == 40
        assert len(hashes.get("sha256", "")) == 64

    def test_threat_intel_has_score(self, ps_path):
        from pipeline import MalwareAnalysisPipeline
        result = MalwareAnalysisPipeline(ps_path).run()
        ti = result["threat_intel"]
        assert "score" in ti
        assert isinstance(ti["score"], (int, float))

    def test_ip_extracted(self, ps_path):
        from pipeline import MalwareAnalysisPipeline
        result = MalwareAnalysisPipeline(ps_path).run()
        sa = result["static_analysis"]
        assert "8.8.8.8" in sa.get("ips", [])

    def test_extended_ioc_fields_present(self, ps_path):
        from pipeline import MalwareAnalysisPipeline
        result = MalwareAnalysisPipeline(ps_path).run()
        sa = result["static_analysis"]
        for field in ("ipv6", "emails", "registry_keys", "embedded_hashes",
                      "bitcoin_addresses", "ethereum_addresses",
                      "powershell_commands", "suspicious_endpoints", "user_agents"):
            assert field in sa, f"Missing extended IOC field: {field}"

    def test_clean_file_low_score(self, clean_path):
        from pipeline import MalwareAnalysisPipeline
        result = MalwareAnalysisPipeline(clean_path).run()
        score = result.get("threat_intel", {}).get("score", 999)
        assert score < 50, f"Clean file scored unexpectedly high: {score}"

    def test_missing_file_raises(self):
        from pipeline import MalwareAnalysisPipeline
        with pytest.raises(FileNotFoundError):
            MalwareAnalysisPipeline("/tmp/__nonexistent_raven_file__.exe")

    def test_result_is_json_serialisable(self, ps_path):
        from pipeline import MalwareAnalysisPipeline
        result = MalwareAnalysisPipeline(ps_path).run()
        serialised = json.dumps(result)
        assert len(serialised) > 100


# ── API tests ─────────────────────────────────────────────────────────────────

class TestAPI:
    @pytest.fixture(scope="class")
    def client(self):
        import logging
        logging.disable(logging.CRITICAL)
        from api_server import app
        app.config["TESTING"] = True
        with app.test_client() as c:
            yield c
        logging.disable(logging.NOTSET)

    def test_health(self, client):
        r = client.get("/health")
        assert r.status_code == 200
        data = r.get_json()
        assert data["status"] == "ok"
        assert "ts" in data

    def test_status_has_yara_stats(self, client):
        r = client.get("/status")
        assert r.status_code == 200
        data = r.get_json()
        assert "yara" in data
        assert data["yara"]["loaded_rules"] > 0

    def test_yara_rules_endpoint(self, client):
        r = client.get("/yara-rules")
        assert r.status_code == 200
        data = r.get_json()
        assert data["loaded_rules"] > 0

    def test_analyze_no_file(self, client):
        r = client.post("/analyze")
        assert r.status_code == 400

    def test_analyze_empty_filename(self, client):
        r = client.post(
            "/analyze",
            data={"file": (io.BytesIO(b"test"), "")},
            content_type="multipart/form-data",
        )
        assert r.status_code == 400

    def test_analyze_returns_yara_matches(self, client):
        content = b"powershell -ep bypass -w hidden -enc dGVzdA=="
        r = client.post(
            "/analyze",
            data={"file": (io.BytesIO(content), "test.bat")},
            content_type="multipart/form-data",
        )
        assert r.status_code == 200
        data = r.get_json()
        assert data["status"] == "success"
        sa = data["result"]["static_analysis"]
        assert "yara_matches" in sa
        rules = [m["rule_name"] for m in sa["yara_matches"]]
        assert "GEN_PowerShell" in rules

    def test_analyze_response_structure(self, client):
        content = b"hello world"
        r = client.post(
            "/analyze",
            data={"file": (io.BytesIO(content), "hello.txt")},
            content_type="multipart/form-data",
        )
        assert r.status_code == 200
        data = r.get_json()
        assert "session_id"    in data
        assert "analysis_time" in data
        assert "result"        in data
        for key in ("file_info", "static_analysis", "pe_analysis", "threat_intel"):
            assert key in data["result"], f"Missing result key: {key}"

    def test_404_returns_json(self, client):
        r = client.get("/nonexistent-endpoint")
        assert r.status_code == 404
        data = r.get_json()
        assert data["status"] == "error"

    def test_quarantine_no_session(self, client):
<<<<<<< HEAD
        """A fresh client with no prior uploads should get 404."""
        from api_server import _sessions, _last_session_id
        import api_server
        saved_sessions    = dict(api_server._sessions)
        saved_last        = api_server._last_session_id
        api_server._sessions = {}
        api_server._last_session_id = None

        r = client.post(
            "/quarantine",
            json={},
            content_type="application/json",
        )
        assert r.status_code == 404

        api_server._sessions        = saved_sessions
        api_server._last_session_id = saved_last
=======
        """
        A request with no known session_id (and no prior /analyze call in
        this test run providing a 'last session') should get 404.

        Production hardening phase 1: sessions are now stored in a
        persistent SQLite-backed SessionStore (session_store.py) rather
        than the old in-memory dict, so this test no longer reaches into
        private module globals — it exercises the public behavior instead:
        passing a session_id that has never been created must 404.
        """
        r = client.post(
            "/quarantine",
            json={"session_id": "nonexistent-session-id-deadbeef"},
            content_type="application/json",
        )
        assert r.status_code == 404
        data = r.get_json()
        assert data["status"] == "error"
>>>>>>> d4fe711 (Production hardening phase 1: fix PoetRat/AZORULT YARA rules, add production WSGI deployment, SQLite session persistence, eliminate large-file memory bugs, add VirusTotal circuit breaker)
