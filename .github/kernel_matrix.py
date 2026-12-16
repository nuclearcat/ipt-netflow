#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Select upstream kernel builds for GitHub Actions."""
import json
from pathlib import Path
import re
import sys
import time
from urllib.parse import urlsplit
from urllib.request import urlopen


def release_feed():
    for attempt in range(3):
        try:
            with urlopen("https://www.kernel.org/releases.json", timeout=30) as response:
                return json.load(response)
        except (OSError, json.JSONDecodeError):
            if attempt == 2:
                raise
            time.sleep(2 ** attempt)


def build_matrix(kernel_set):
    matrix = []
    seen = set()

    def add_release(version, name, url):
        if version in seen:
            return
        if not re.fullmatch(r"[0-9]+\.[0-9]+(?:\.[0-9]+)?(?:-rc[0-9]+)?", version):
            raise ValueError(f"Unexpected Linux version {version!r}")
        source = urlsplit(url)
        if source.scheme != "https" or source.netloc not in ("cdn.kernel.org", "git.kernel.org"):
            raise ValueError(f"Unexpected kernel source {url!r}")
        matrix.append({"name": f"{name} {version}", "version": version,
                       "source": "release", "url": url})
        seen.add(version)

    if kernel_set in ("latest-releases", "all"):
        feed = release_feed()
        for release in feed["releases"]:
            name = release["moniker"]
            if name not in ("stable", "longterm", "mainline") or release.get("iseol"):
                continue
            if release.get("version") and release.get("source"):
                add_release(release["version"], name, release["source"])
        latest = feed["latest_stable"]["version"]
        if latest not in seen:
            raise ValueError(f"No active source for latest stable Linux {latest}")

    if kernel_set in ("worktree-matrix", "all"):
        pinned = json.loads(Path(__file__).with_name("kernel-matrix.json").read_text())
        for version in [pinned["latest"], *pinned["lts"]]:
            major = version.split(".")[0]
            add_release(version, "Linux",
                        f"https://cdn.kernel.org/pub/linux/kernel/v{major}.x/linux-{version}.tar.xz")

    if kernel_set in ("mainline-next", "all"):
        for name, repo in (("mainline", "torvalds/linux"), ("linux-next", "next/linux-next")):
            matrix.append({"name": f"{name} master", "source": "git",
                           "url": f"https://git.kernel.org/pub/scm/linux/kernel/git/{repo}.git"})

    # Packaged Ubuntu headers have a separate job and matrix.
    if not matrix and kernel_set != "ubuntu-distro":
        raise ValueError(f"No kernels selected for {kernel_set!r}")
    return matrix


if __name__ == "__main__":
    print(json.dumps(build_matrix(sys.argv[1]), separators=(",", ":")))
