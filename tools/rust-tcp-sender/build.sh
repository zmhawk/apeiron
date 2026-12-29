#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd -P)
out="${1:?usage: bash build.sh /absolute/path/to/smoltcp-cost}"
[[ "$out" == /* ]]
export RUSTC
RUSTC=$(rustup which rustc)
cargo=$(rustup which cargo)
export PATH="$(dirname "$cargo"):$PATH"
cd "$here"

python3 - "$cargo" "$out" <<'PYTHON'
import fcntl
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

cargo, output = sys.argv[1:]
target = "x86_64-unknown-linux-musl"
metadata = json.loads(
    subprocess.check_output(
        [cargo, "metadata", "--locked", "--no-deps", "--format-version", "1"]
    )
)
# Keep the cross-build cache on the configured Cargo volume.
cache = Path(metadata["target_directory"]) / "qtcp-sender"
cache.mkdir(parents=True, exist_ok=True)
env = os.environ.copy()
env["CARGO_TARGET_DIR"] = str(cache)
# The standalone sender previously used Cargo's release default (no debug info).
env.setdefault("CARGO_PROFILE_RELEASE_DEBUG", "0")
# Avoid the redundant post-link debug stripping pass for these builds.
env.setdefault("CARGO_PROFILE_RELEASE_STRIP", "none")
flags = ["-C", "target-cpu=x86-64-v3"]
if env["CARGO_PROFILE_RELEASE_DEBUG"] == "0":
    # Strip precompiled Rust standard-library debug sections at link time.
    flags.extend(["-C", "link-arg=-Wl,--strip-debug"])
env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(flags)

# Keep the build and copy together when worktrees share the same cache.
with (cache / ".sender-build.lock").open("a") as lock:
    fcntl.flock(lock, fcntl.LOCK_EX)
    subprocess.run(
        [cargo, "zigbuild", "--locked", "--release", "--target", target],
        env=env,
        check=True,
    )
    shutil.copy(cache / target / "release" / "smoltcp-cost", output)
PYTHON
