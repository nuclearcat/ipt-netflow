#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise CI kernel selection without requesting or downloading kernels."""
import io
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

github = Path(__file__).resolve().parents[1] / ".github"
sys.path.insert(0, str(github))
from kernel_matrix import build_matrix


class KernelMatrixTest(unittest.TestCase):
    def setUp(self):
        self.pinned = json.loads((github / "kernel-matrix.json").read_text())
        self.stable = self.pinned["latest"]
        self.rc_url = "https://git.kernel.org/torvalds/t/linux-8.0-rc1.tar.gz"
        self.releases = [
            dict(moniker="mainline", version="8.0-rc1", source=self.rc_url),
            dict(moniker="stable", version=self.stable, source="https://cdn.kernel.org/stable"),
            dict(moniker="longterm", version="6.1.999", source="https://cdn.kernel.org/lts"),
            dict(moniker="longterm", version="5.10.1", source="https://cdn.kernel.org/eol", iseol=True),
            dict(moniker="linux-next", version="next-20261215", source=None),
        ]

    def select(self, mode):
        data = {"latest_stable": {"version": self.stable}, "releases": self.releases}
        with patch("kernel_matrix.urlopen", return_value=io.StringIO(json.dumps(data))):
            return build_matrix(mode)

    def test_active_releases(self):
        self.releases.append(self.releases[1])
        jobs = self.select("latest-releases")
        self.assertEqual([j["version"] for j in jobs], ["8.0-rc1", self.stable, "6.1.999"])
        self.assertEqual(jobs[0]["url"], self.rc_url)

    def test_missing_latest_stable_fails_even_with_pins(self):
        self.releases[1]["source"] = None
        with self.assertRaisesRegex(ValueError, "latest stable"):
            self.select("all")

    def test_final_mainline_can_also_be_latest_stable(self):
        self.releases[0].update(version="8.0", source="https://cdn.kernel.org/linux-8.0.tar.xz")
        self.stable = "8.0"
        self.assertEqual(self.select("latest-releases")[0]["version"], "8.0")

    def test_feed_retries_are_bounded(self):
        data = {"latest_stable": {"version": self.stable}, "releases": self.releases}
        responses = [TimeoutError(), io.StringIO(""), io.StringIO(json.dumps(data))]
        with patch("kernel_matrix.time.sleep"), patch("kernel_matrix.urlopen", side_effect=responses):
            self.assertEqual(len(build_matrix("latest-releases")), 3)
        with patch("kernel_matrix.time.sleep"), patch("kernel_matrix.urlopen", side_effect=TimeoutError) as fetch:
            with self.assertRaises(TimeoutError):
                build_matrix("latest-releases")
            self.assertEqual(fetch.call_count, 3)

    def test_unexpected_source(self):
        self.releases[0]["source"] = "https://example.com/linux.tar.gz"
        with self.assertRaisesRegex(ValueError, "kernel source"):
            self.select("latest-releases")

    def test_all_deduplicates_live_and_pinned(self):
        jobs = self.select("all")
        versions = [j["version"] for j in jobs if j["source"] == "release"]
        self.assertCountEqual(versions, {self.stable, *self.pinned["lts"], "6.1.999", "8.0-rc1"})
        self.assertEqual(sum(j["source"] == "git" for j in jobs), 2)

    def test_offline_modes(self):
        with patch("kernel_matrix.urlopen", side_effect=AssertionError("unexpected request")):
            jobs = build_matrix("worktree-matrix")
            self.assertEqual([j["version"] for j in jobs], [self.stable, *self.pinned["lts"]])
            self.assertEqual(len(build_matrix("mainline-next")), 2)
            self.assertEqual(build_matrix("ubuntu-distro"), [])
            with self.assertRaises(ValueError):
                build_matrix("unknown")


if __name__ == "__main__":
    unittest.main()
