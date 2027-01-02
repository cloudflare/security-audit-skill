"""CLI regressions for graders.py. Run with python3 -B bench/test_graders.py."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


def verdicts(*labels):
    return {"verdicts": [{"index": i, "verdict": v, "reason": "example"} for i, v in enumerate(labels)]}


class GradersTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.run_dir = Path(tmp.name) / "sample"

    def cell(self, case, count, records, status="ok"):
        path = self.run_dir / case / "r1"
        path.mkdir(parents=True)
        result = {"case": case, "findings": [{"title": "example"}] * count}
        if status is not None:
            result["status"] = status
        for name, data in {"result": result, **records}.items():
            (path / f"{name}.json").write_text(json.dumps(data))

    def report(self, *args):
        return subprocess.check_output(
            [sys.executable, "-B", Path(__file__).with_name("graders.py"), self.run_dir, "--tags", "", "b", *args],
            text=True)

    def test_noted_without_findings(self):
        self.cell("notes", 0, {"noted": {"noted": True}, "noted.b": {"noted": False}})
        out = self.report()
        self.assertIn("0 cells with findings, 0 graded by both", out)
        self.assertIn("noted: both 0, first only 1, second only 0, neither 0", out)
        self.assertNotIn("noted:", self.report("--audits"))

    def test_fixed_without_judge(self):
        self.cell("fixed", 2, {"fixed": verdicts("full", "partial"), "fixed.b": verdicts("none", "partial")})
        out = self.report()
        self.assertIn("1 cells with findings, 0 graded by both", out)
        self.assertIn("equal verdicts 0 of 0", out)
        self.assertIn("fixed-code findings", out)
        self.assertIn("equal verdicts 1 of 2 (50%)", out)
        self.assertNotIn("fixed-code findings", self.report("--audits"))

    def test_noted_with_judge_counts_once(self):
        self.cell("paired", 1, {"judge": verdicts("none"), "judge.b": verdicts("partial"),
                                "noted": {"noted": True}, "noted.b": {"noted": True}})
        out = self.report()
        self.assertIn("equal verdicts 0 of 1 (0%)", out)
        self.assertIn("noted: both 1, first only 0, second only 0, neither 0", out)

    def test_incomplete_pairs_do_not_affect_judge(self):
        self.cell("control", 1, {"judge": verdicts("full"), "judge.b": verdicts("full")})
        self.cell("single", 0, {"noted": {"noted": True}})
        self.cell("unknown", 0, {"noted": {"noted": False}, "noted.b": {"noted": None}})
        self.cell("unfinished", 0, {"noted": {"noted": True}, "noted.b": {"noted": True}}, status=None)
        self.cell("invalid", 1, {"fixed": verdicts("unknown"), "fixed.b": verdicts("none")})
        self.cell("short", 2, {"fixed": verdicts("full"), "fixed.b": verdicts("full", "none")})
        out = self.report()
        self.assertIn("3 cells with findings, 1 graded by both", out)
        self.assertIn("equal verdicts 1 of 1 (100%)", out)
        self.assertIn("detected (a finding graded full): both 1, first only 0, second only 0, neither 0", out)
        self.assertNotIn("noted:", out)
        self.assertNotIn("fixed-code findings", out)


if __name__ == "__main__":
    unittest.main()
