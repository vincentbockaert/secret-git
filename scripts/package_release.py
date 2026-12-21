#!/usr/bin/env python3
"""Release packaging helper for secret-git (zero external dependencies, Python 3 stdlib only).

Subcommands:
  build-deb        Build a Debian/Ubuntu .deb package using built-in `dpkg-deb`.
  render-homebrew  Generate `secret-git.rb` Homebrew Formula from `SHA256SUMS.txt`.
"""

from __future__ import annotations

import argparse
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_SLUG = "vincentbockaert/secret-git"


def cmd_build_deb(args: argparse.Namespace) -> int:
    version = args.version.lstrip("v")
    arch = args.arch
    binary = Path(args.binary).resolve()
    license_file = Path(args.license).resolve()
    third_party = Path(args.third_party).resolve()
    output = Path(args.output).resolve()

    if not binary.is_file():
        raise FileNotFoundError(f"Binary not found: {binary}")

    with tempfile.TemporaryDirectory(prefix="sgit-deb-") as tmp:
        pkg_root = Path(tmp) / f"secret-git_{version}_{arch}"
        debian_dir = pkg_root / "DEBIAN"
        bin_dir = pkg_root / "usr" / "bin"
        doc_dir = pkg_root / "usr" / "share" / "doc" / "secret-git"

        debian_dir.mkdir(parents=True)
        bin_dir.mkdir(parents=True)
        doc_dir.mkdir(parents=True)

        dest_bin = bin_dir / "secret-git"
        shutil.copy2(binary, dest_bin)
        os.chmod(dest_bin, 0o755)

        copyright_text = (
            license_file.read_text(encoding="utf-8").strip()
            + "\n\n"
            + third_party.read_text(encoding="utf-8").strip()
            + "\n"
        )
        (doc_dir / "copyright").write_text(copyright_text, encoding="utf-8")

        installed_kb = max(1, (dest_bin.stat().st_size + len(copyright_text.encode())) // 1024)
        control = (
            f"Package: secret-git\n"
            f"Version: {version}\n"
            f"Section: vcs\n"
            f"Priority: optional\n"
            f"Architecture: {arch}\n"
            f"Installed-Size: {installed_kb}\n"
            f"Depends: git\n"
            f"Maintainer: secret-git contributors <https://github.com/{REPO_SLUG}>\n"
            f"Homepage: https://github.com/{REPO_SLUG}\n"
            f"Description: Post-quantum E2EE (X25519MLKEM768 + ChaCha20-Poly1305) Git encryption CLI\n"
            f" Transparently end-to-end encrypts Git repository blobs via Git filter-process\n"
            f" while keeping the local working tree plaintext for compilers and IDEs.\n"
        )
        (debian_dir / "control").write_text(control, encoding="utf-8")

        output.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            ["dpkg-deb", "--build", "--root-owner-group", str(pkg_root), str(output)],
            check=True,
        )
        print(f"[package] built {output}")
    return 0


def parse_sha256sums(path: Path) -> dict[str, str]:
    sums: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) >= 2:
            digest = parts[0]
            filename = parts[-1].lstrip("*")
            sums[filename] = digest
    return sums


def cmd_render_homebrew(args: argparse.Namespace) -> int:
    tag = args.tag
    version = tag.lstrip("v")
    sums = parse_sha256sums(Path(args.checksums))

    mac_tar = "secret-git-universal-apple-darwin.tar.gz"
    linux_x64 = "secret-git-x86_64-unknown-linux-musl.tar.gz"
    linux_arm64 = "secret-git-aarch64-unknown-linux-musl.tar.gz"

    for required in (mac_tar, linux_x64, linux_arm64):
        if required not in sums:
            raise RuntimeError(f"Missing {required} in {args.checksums}")

    base_url = f"https://github.com/{REPO_SLUG}/releases/download/{tag}"
    formula = f'''class SecretGit < Formula
  desc "Post-quantum E2EE (X25519MLKEM768 + ChaCha20-Poly1305) transparent Git encryption"
  homepage "https://github.com/{REPO_SLUG}"
  version "{version}"
  license "MIT"

  on_macos do
    url "{base_url}/{mac_tar}"
    sha256 "{sums[mac_tar]}"
  end

  on_linux do
    if Hardware::CPU.arm?
      url "{base_url}/{linux_arm64}"
      sha256 "{sums[linux_arm64]}"
    else
      url "{base_url}/{linux_x64}"
      sha256 "{sums[linux_x64]}"
    end
  end

  def install
    bin.install "secret-git"
    doc.install "LICENSE", "THIRD_PARTY_LICENSES.txt", "README.md"
  end

  test do
    assert_match version.to_s, shell_output("#{{bin}}/secret-git --version")
  end
end
'''
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(formula, encoding="utf-8")
    print(f"[package] wrote Homebrew formula {out}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="secret-git release packaging helper")
    sub = parser.add_subparsers(dest="command", required=True)

    deb = sub.add_parser("build-deb", help="Build a .deb package")
    deb.add_argument("--version", required=True)
    deb.add_argument("--arch", required=True, choices=("amd64", "arm64"))
    deb.add_argument("--binary", required=True)
    deb.add_argument("--license", required=True)
    deb.add_argument("--third-party", required=True)
    deb.add_argument("--output", required=True)
    deb.set_defaults(func=cmd_build_deb)

    brew = sub.add_parser("render-homebrew", help="Render secret-git.rb Homebrew formula")
    brew.add_argument("--tag", required=True)
    brew.add_argument("--checksums", required=True)
    brew.add_argument("--output", required=True)
    brew.set_defaults(func=cmd_render_homebrew)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
