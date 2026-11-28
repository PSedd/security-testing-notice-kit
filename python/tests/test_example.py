# Copyright 2026 Peter Seddon
# SPDX-License-Identifier: Apache-2.0
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "examples"))
import toy_agent  # noqa: E402


class ToyAgent(unittest.TestCase):
    def test_flow(self):
        lines = []
        r = toy_agent.run(out=lines.append)
        self.assertTrue(r[0].startswith("HTTP 200"))
        self.assertTrue(r[1].startswith("Refused: GET"))
        self.assertTrue(r[2].startswith("Unknown tool"))
        self.assertTrue(r[3].startswith("Refused: GET"))
        self.assertIn("shown to the operator", r[4])
        self.assertTrue(r[5])
        self.assertTrue(r[6].startswith("HTTP 200"))
        # The proof only ever appears on the operator console.
        proof_lines = [l for l in lines if "proof:" in l]
        self.assertTrue(all("[OPERATOR CONSOLE]" in l for l in proof_lines))
        self.assertTrue(all("proof" not in str(x).lower() for x in r if isinstance(x, str)))


if __name__ == "__main__":
    unittest.main()
