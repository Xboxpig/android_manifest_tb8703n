#!/usr/bin/env python3
"""Validate the Android bases, then apply the TB8703N platform patches."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

MANIFEST = Path(__file__).resolve().parent.parent


def git(repo, *args):
    return subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True)


def require(result):
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or "Git operation failed")
    return result.stdout.strip()


def plan(top):
    pending = []
    index = json.loads((MANIFEST / "patches/index.json").read_text())
    for path, pin in index.items():
        project = top / path
        patch = MANIFEST / pin["patch"]
        if hashlib.sha256(patch.read_bytes()).hexdigest() != pin["sha256"]:
            raise RuntimeError(f"{path}: patch checksum mismatch")
        if require(git(project, "rev-parse", "--show-toplevel")) != str(project):
            raise RuntimeError(f"{path}: expected a separate Git checkout")
        head = require(git(project, "rev-parse", "HEAD"))
        if head != pin["base"]:
            raise RuntimeError(f"{path}: expected {pin['base']}, found {head}")
        args = ["apply", "--whitespace=nowarn"]
        if git(project, *args, "--check", "--reverse", patch).returncode == 0:
            print(f"Already applied  {path}")
            continue
        result = git(project, *args, "--check", patch)
        if result.returncode:
            raise RuntimeError(f"{path}: {result.stderr.strip()}")
        pending.append((project, patch))
        print(f"Ready            {path}")
    return pending


def input_links(top):
    kernel = top / "TB8703/linux-msm8953-mainline"
    inputs = top / "TB8703/private/inputs/m0-initramfs"
    links = []
    for sha_file in ("m246/boot.sha256", "m248/artifacts.sha256"):
        checks = kernel / "m0-initramfs" / sha_file
        subdir = Path("m248/artifacts") if sha_file.startswith("m248") else Path(".")
        for line in checks.read_text().splitlines():
            digest, name = line.split()
            if subdir == Path(".") and name != "tb8703n-m246-camera64c-boot.img":
                continue
            if Path(name).name != name:
                raise RuntimeError(f"Invalid artifact name: {name}")
            src = inputs / subdir / name
            dst = kernel / "m0-initramfs" / subdir / name
            if hashlib.sha256(src.read_bytes()).hexdigest() != digest:
                raise RuntimeError(f"{name}: private input checksum mismatch")
            if dst.is_symlink() and dst.resolve() == src.resolve():
                continue
            if dst.is_symlink() or dst.exists():
                raise RuntimeError(f"Refusing to overwrite {dst}")
            if git(kernel, "check-ignore", "-q", dst.relative_to(kernel)).returncode:
                raise RuntimeError(f"{dst} must be ignored by Git")
            links.append((src, dst))
    return links


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--top", type=Path, default=Path.cwd(), help="Android checkout root")
    parser.add_argument("--check", action="store_true", help="Validate without changing files")
    parser.add_argument("--developer", action="store_true", help="Link verified private boot inputs")
    args = parser.parse_args()
    top = args.top.resolve()
    patches = plan(top)
    links = input_links(top) if args.developer else []
    if not args.check:
        for project, patch in patches:
            require(git(project, "apply", "--whitespace=nowarn", patch))
        for src, dst in links:
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.symlink_to(os.path.relpath(src, dst.parent))
    action = "Pending" if args.check else "Applied"
    print(f"{action}: {len(patches)} patches and {len(links)} private input links")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError) as error:
        sys.exit(str(error))
