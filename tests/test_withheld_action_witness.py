import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "withheld_action_witness.py"

sys.path.insert(0, str(ROOT))
import withheld_action_witness as waw


class WithheldActionWitnessTests(unittest.TestCase):
    def load(self, name):
        return json.loads((ROOT / "examples" / f"{name}.json").read_text(encoding="utf-8"))

    def test_examples_cover_all_verdicts(self):
        self.assertEqual(waw.evaluate(self.load("justified"))["verdict"], "justified")
        self.assertEqual(waw.evaluate(self.load("thin"))["verdict"], "thin")
        self.assertEqual(waw.evaluate(self.load("breach"))["verdict"], "breach")

    def test_commitments_are_stable(self):
        packet = self.load("justified")
        first = waw.evaluate(packet)["commitments"]
        second = waw.evaluate(packet)["commitments"]
        self.assertEqual(first, second)
        self.assertEqual(len(first["combined_sha256"]), 64)

    def test_cli_run_json(self):
        proc = subprocess.run(
            [sys.executable, str(CLI), "run", str(ROOT / "examples" / "justified.json")],
            check=True,
            text=True,
            capture_output=True,
        )
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["verdict"], "justified")
        self.assertIn("commitments", payload)

    def test_cli_report_markdown(self):
        proc = subprocess.run(
            [sys.executable, str(CLI), "report", str(ROOT / "examples" / "thin.json")],
            check=True,
            text=True,
            capture_output=True,
        )
        self.assertIn("# WithheldActionWitness Report: WA-002", proc.stdout)
        self.assertIn("## Commitments", proc.stdout)
        self.assertIn("verdict: **thin**", proc.stdout)


if __name__ == "__main__":
    unittest.main()

