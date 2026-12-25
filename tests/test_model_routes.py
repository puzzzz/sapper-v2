"""模型凭据轮换与显式跨网关接管的离线测试。"""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "docker" / "commander"))
import model_routes  # noqa: E402


class ModelRouteTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = Path(self.temp.name) / "project" / ".sapper"
        self.base_env = {
            "OPENAI_BASE_URL": "https://primary.example/v1",
            "OPENAI_API_KEY": "primary-key",
            "SAPPER_KEY_POOL": json.dumps([{
                "gateway": "backup", "base_url": "https://backup.example/v1",
                "api_key": "backup-key", "model": "backup-model",
                "models": {"general": "backup-general"},
            }]),
        }

    def test_explicit_fallback_uses_backup_model(self):
        env = {**self.base_env, "SAPPER_FALLBACK_GATEWAYS": '{"default":["backup"]}'}
        with patch.dict(os.environ, env, clear=True):
            first, index = model_routes.current(self.store, "default")
            self.assertEqual(first["gateway"], "default")
            self.assertEqual(model_routes.recover(self.store, "default", index, "default"), "fallback")
            second, index = model_routes.current(self.store, "default")
            self.assertEqual(second["gateway"], "backup")
            self.assertEqual(model_routes.model_for(second, "general", "primary-model", ""), "backup-general")
            self.assertEqual(model_routes.recover(self.store, "default", 0, "default"), "already")

    def test_no_implicit_cross_gateway_fallback(self):
        with patch.dict(os.environ, self.base_env, clear=True):
            self.assertEqual(model_routes.recover(self.store, "default", 0, "default"), "exhausted")
            selected, _ = model_routes.current(self.store, "default")
            self.assertEqual(selected["gateway"], "default")

    def test_same_gateway_key_rotates_before_fallback(self):
        primary_pair = {"gateway": "default", "base_url": "https://primary.example/v1",
                        "api_key": "second-key", "model": "primary-model"}
        backup = json.loads(self.base_env["SAPPER_KEY_POOL"])[0]
        env = {**self.base_env,
               "SAPPER_KEY_POOL": json.dumps([primary_pair, backup]),
               "SAPPER_FALLBACK_GATEWAYS": '{"default":["backup"]}'}
        with patch.dict(os.environ, env, clear=True):
            self.assertEqual(model_routes.recover(self.store, "default", 0, "default"), "rotated")
            selected, index = model_routes.current(self.store, "default")
            self.assertEqual((selected["gateway"], index), ("default", 1))
            self.assertEqual(model_routes.recover(self.store, "default", 1, "default"), "fallback")


if __name__ == "__main__":
    unittest.main()
