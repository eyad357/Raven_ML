"""
Tests — IOC Extractor v10.0
Verifies all extraction categories, false-positive fixes, and edge cases.
"""

from __future__ import annotations

import os
import sys
import hashlib

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO_ROOT)

import pytest
from ioc_extractor import IOCExtractor


def extract(strings):
    return IOCExtractor(strings).extract()


# ── URL extraction ────────────────────────────────────────────────────────────

class TestURLs:
    def test_http_url(self):
        r = extract(["http://evil.com/gate.php"])
        assert "http://evil.com/gate.php" in r["urls"]

    def test_https_url(self):
        r = extract(["https://c2.example.net/check"])
        assert "https://c2.example.net/check" in r["urls"]

    def test_defanged_hxxp(self):
        r = extract(["hxxp://malware.xyz/payload"])
        assert any("malware.xyz" in u for u in r["urls"])

    def test_gate_php_not_a_domain(self):
        """Regression: path component 'gate.php' must not appear as standalone domain."""
        r = extract(["http://malware-c2.xyz/gate.php"])
        assert "gate.php" not in r["domains"]

    def test_no_duplicate_url_as_domain(self):
        """Hostname extracted from URL must not also appear as standalone domain."""
        r = extract(["http://evil.com/path"])
        assert "evil.com" not in r["domains"]


# ── IPv4 extraction ───────────────────────────────────────────────────────────

class TestIPv4:
    def test_public_ip_found(self):
        r = extract(["8.8.8.8"])
        assert "8.8.8.8" in r["ips"]

    def test_private_192_excluded(self):
        r = extract(["192.168.1.100"])
        assert "192.168.1.100" not in r["ips"]

    def test_private_10_excluded(self):
        r = extract(["10.0.0.1"])
        assert "10.0.0.1" not in r["ips"]

    def test_loopback_excluded(self):
        r = extract(["127.0.0.1"])
        assert "127.0.0.1" not in r["ips"]


# ── IPv6 extraction ───────────────────────────────────────────────────────────

class TestIPv6:
    def test_full_ipv6(self):
        r = extract(["2001:0db8:85a3:0000:0000:8a2e:0370:7334"])
        assert len(r["ipv6"]) > 0

    def test_compressed_ipv6(self):
        r = extract(["2001:db8::1"])
        assert len(r["ipv6"]) > 0

    def test_loopback_ipv6_excluded(self):
        r = extract(["::1"])
        assert "::1" not in r["ipv6"]


# ── Domain extraction ─────────────────────────────────────────────────────────

class TestDomains:
    def test_simple_domain(self):
        r = extract(["Connect to evil.ru for updates"])
        assert "evil.ru" in r["domains"]

    def test_file_extension_not_domain(self):
        for ext in ["config.exe", "library.dll", "script.ps1", "page.php"]:
            r = extract([ext])
            assert ext not in r["domains"], f"{ext} should not be a domain"

    def test_defanged_domain_normalized(self):
        r = extract(["evil[.]com"])
        assert "evil.com" in r["domains"]


# ── Email extraction ──────────────────────────────────────────────────────────

class TestEmails:
    def test_basic_email(self):
        r = extract(["Send to attacker@evil.com"])
        assert "attacker@evil.com" in r["emails"]


# ── Registry key extraction ───────────────────────────────────────────────────

class TestRegistryKeys:
    def test_hklm_path(self):
        r = extract([r"HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Run"])
        assert len(r["registry_keys"]) > 0

    def test_hkcu_path(self):
        r = extract([r"HKCU\Software\Malware\Persistence"])
        assert len(r["registry_keys"]) > 0


# ── Windows path extraction ───────────────────────────────────────────────────

class TestWinPaths:
    def test_system32_path(self):
        r = extract([r"C:\Windows\System32\evil.exe"])
        assert len(r["win_paths"]) > 0

    def test_appdata_path(self):
        r = extract([r"C:\Users\victim\AppData\Roaming\payload.exe"])
        assert len(r["win_paths"]) > 0


# ── Hash extraction ───────────────────────────────────────────────────────────

class TestHashes:
    def test_md5_extracted(self):
        md5 = hashlib.md5(b"test").hexdigest()
        r = extract([md5])
        assert md5 in r["hashes"]["md5"]

    def test_sha1_extracted(self):
        sha1 = hashlib.sha1(b"test").hexdigest()
        r = extract([sha1])
        assert sha1 in r["hashes"]["sha1"]

    def test_sha256_extracted(self):
        sha256 = hashlib.sha256(b"test").hexdigest()
        r = extract([sha256])
        assert sha256 in r["hashes"]["sha256"]

    def test_sha256_not_also_md5(self):
        """A SHA-256 should not also appear in the MD5 list."""
        sha256 = hashlib.sha256(b"test").hexdigest()
        r = extract([sha256])
        assert sha256 not in r["hashes"]["md5"]


# ── PowerShell command extraction ─────────────────────────────────────────────

class TestPowerShell:
    def test_bypass_detected(self):
        r = extract(["powershell -ep bypass -w hidden -enc dGVzdA=="])
        assert len(r["powershell_commands"]) > 0

    def test_clean_string_not_detected(self):
        r = extract(["This string mentions powershell in passing"])
        # A bare mention without bypass/encoding flags should not match
        assert len(r["powershell_commands"]) == 0


# ── Return structure ──────────────────────────────────────────────────────────

class TestReturnStructure:
    def test_all_keys_present(self):
        r = extract([])
        expected = [
            "ips", "ipv6", "domains", "urls", "emails",
            "registry_keys", "win_paths", "unix_paths",
            "hashes", "bitcoin_addresses", "ethereum_addresses",
            "powershell_commands", "suspicious_endpoints",
            "user_agents", "domains_detailed",
        ]
        for key in expected:
            assert key in r, f"Missing key: {key}"

    def test_hashes_subkeys(self):
        r = extract([])
        assert "md5"    in r["hashes"]
        assert "sha1"   in r["hashes"]
        assert "sha256" in r["hashes"]
