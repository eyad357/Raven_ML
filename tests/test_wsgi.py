"""
Tests — wsgi.py production entry point (production hardening phase 1)
Verifies the module imports cleanly, exposes the same `app` object as
api_server.py with no contract changes, and that the main() function is
wired correctly to RavenConfig and waitress.serve.
"""

from __future__ import annotations

import os
import sys
from unittest.mock import patch

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO_ROOT)


class TestWsgiModule:
    def test_imports_without_error(self):
        import wsgi   # noqa: F401

    def test_app_is_same_object_as_api_server(self):
        """
        wsgi.py must serve the EXACT SAME Flask app object as api_server.py
        — not a reimplementation — so the API contract is guaranteed
        identical regardless of which server fronts it.
        """
        import wsgi
        import api_server
        assert wsgi.app is api_server.app

    def test_main_calls_waitress_serve_with_app(self):
        import wsgi
        with patch("wsgi.serve") as mock_serve:
            wsgi.main()
            assert mock_serve.called
            args, kwargs = mock_serve.call_args
            assert args[0] is wsgi.app

    def test_main_uses_config_values(self, monkeypatch):
        monkeypatch.setenv("RAVEN_PORT", "9999")
        import importlib
        import wsgi
        importlib.reload(wsgi)
        with patch("wsgi.serve") as mock_serve:
            wsgi.main()
            _, kwargs = mock_serve.call_args
            assert kwargs["port"] == 9999
        monkeypatch.delenv("RAVEN_PORT", raising=False)
        importlib.reload(wsgi)
