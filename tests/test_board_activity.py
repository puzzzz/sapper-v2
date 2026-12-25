"""看板结合屏幕和持久账本判断工作者是否可能停滞。"""

import hashlib
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
sys.path.insert(0, str(ROOT / "docker" / "commander"))
import board  # noqa: E402


class BoardActivityTests(unittest.TestCase):
    def test_recent_ledger_record_prevents_false_stall(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            project = root / "demo"
            store = project / ".sapper"
            worker = root / "demo-w1"
            (project / "worker-panes").mkdir(parents=True)
            (store / "tests" / "attempts").mkdir(parents=True)
            worker.mkdir()
            (project / "worker-panes" / "w1").write_text(str(worker))
            (worker / ".pane.json").write_text(json.dumps({"mode": "tui", "tier": "soldier"}))
            now = int(time.time())
            (project / ".worker-activity.json").write_text(json.dumps({
                "w1": {"digest": hashlib.sha256(b"unchanged").hexdigest(), "since": now - 900}
            }))
            attempt = store / "tests" / "attempts" / "a1.json"
            attempt.write_text('{"worker":"w1","execution_status":"completed"}')

            def fake_tmux(*args):
                return "w1\n" if args[0] == "list-windows" else "unchanged"

            with patch.object(board, "tmux", side_effect=fake_tmux), patch.object(board.time, "time", return_value=now):
                activity, recent = board.ledger_activity(store, now)
                workers = board.collect_workers(root, "demo", "session", activity)
                self.assertEqual(workers[0]["state"], "运行中")
                self.assertEqual(recent["attempts"], 1)
                workers = board.collect_workers(root, "demo", "session", {})
                self.assertEqual(workers[0]["state"], "可能停滞")


if __name__ == "__main__":
    unittest.main()
