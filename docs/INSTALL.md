# Installation Guide

No Rust or Node.js toolchain is required for end users — pre-compiled static binaries, `.deb` packages, Homebrew formulas, and ready-to-load browser extensions are published on [GitHub Releases](https://github.com/vincentbockaert/secret-git/releases) with SHA-256 checksums and SLSA build provenance attestations.

---

## 1. Quick Install (Pre-Compiled Binaries — No Compiler Needed)

### Linux & macOS (Checksum-Verified Installer)

Automatically detects your OS & CPU (`x86_64` / `arm64`), downloads the static `musl` Linux binary or macOS Universal binary, verifies its SHA-256 against `SHA256SUMS.txt`, and installs to `~/.local/bin/secret-git`:

```bash
curl -fsSL https://raw.githubusercontent.com/vincentbockaert/secret-git/main/scripts/install.sh | bash
```

### Windows (PowerShell — Checksum-Verified Installer)

```powershell
irm https://raw.githubusercontent.com/vincentbockaert/secret-git/main/scripts/install.ps1 | iex
```

### Debian / Ubuntu (`.deb` Package)

Download `secret-git_<version>_amd64.deb` (or `_arm64.deb`) from [GitHub Releases](https://github.com/vincentbockaert/secret-git/releases) and install:

```bash
sudo apt install ./secret-git_*_amd64.deb
```

### Homebrew (macOS & Linux)

Download `secret-git.rb` from the latest [GitHub Release](https://github.com/vincentbockaert/secret-git/releases):

```bash
brew install --formula ./secret-git.rb
```

### Verify Artifact Integrity & SLSA Provenance

Every release artifact is covered by `SHA256SUMS.txt` and GitHub SLSA Build Provenance attestations:

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
gh attestation verify secret-git-*.tar.gz --repo vincentbockaert/secret-git
```

---

## 2. Browser Extension (Pre-Built — No Node/WASM Build Needed)

Download the pre-built MV3 extension (includes the compiled `secret-git-wasm` crypto module and `THIRD_PARTY_LICENSES.txt`) from [GitHub Releases](https://github.com/vincentbockaert/secret-git/releases):

- **Chrome / Brave / Edge**:
  1. Download and unzip `secret-git-extension-chrome-mv3.zip`.
  2. Open `chrome://extensions`, enable **Developer mode**, click **Load unpacked**, and select the unzipped folder.
- **Firefox**:
  1. Download `secret-git-extension-firefox-mv3.xpi`.
  2. Open `about:debugging#/runtime/this-firefox` → **Load Temporary Add-on...** → select the `.xpi` file.
     *(Note: Standard Release Firefox requires Mozilla AMO signing for permanent install via `about:addons`. For permanent local install without AMO signing, use Firefox Developer Edition / Nightly / ESR with `xpinstall.signatures.required = false` in `about:config`.)*

### Unlock in the Browser
1. Click the **secret-git** toolbar icon.
2. Import your passphrase-protected `identity.json` file (created by `secret-git keygen`).
3. Enter your passphrase and click **Unlock** (held only in `chrome.storage.session` / memory, wiped on lock or browser close).
4. Reload any GitHub file or Pull Request (`/pull/<id>/files`) tab to view decrypted code and diffs locally.

---

## 3. Generate Your Post-Quantum Identity

Run once per developer machine:

```bash
secret-git keygen
```

This creates:
- **Private identity** (`identity.json`, mode `0600`): 32-byte `X25519MLKEM768` (X-Wing) seed encrypted with Argon2id (64 MiB) + ChaCha20-Poly1305.
- **Public key** (`identity.pub`): 1,216-byte `X25519MLKEM768` public key safe to share with teammates or commit to `.secret-git/pubkeys/`.

> **Tip**: Override the identity path with `SECRET_GIT_IDENTITY=/path/to/identity.json` or `--identity`.

---

## 4. Optional CI Guardrail (Block Accidental Plaintext PRs)

`secret-git init` and `secret-git unlock` automatically install a local `pre-push` hook. For defense-in-depth on GitHub Actions, add `.github/workflows/secret-git-verify.yml`:

```yaml
name: Verify E2EE Blobs
on: [push, pull_request]
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - name: Verify all encrypted paths start with SGIT header
        run: secret-git verify
```

---

## 5. Building from Source (Contributors)

**Prerequisites**: Git >= 2.11, Rust >= 1.88 (`rustup`), and (for the extension) Node.js >= 20 + `wasm-bindgen-cli`.

```bash
git clone https://github.com/vincentbockaert/secret-git.git
cd secret-git
cargo install --path crates/secret-git-cli --locked
```

To build the browser extension from source:

```bash
rustup target add wasm32-unknown-unknown
WB_VER="$(cargo metadata --format-version 1 --locked | python3 -c "import json,sys; print(next(p['version'] for p in json.load(sys.stdin)['packages'] if p['name']=='wasm-bindgen'))")"
cargo install --locked wasm-bindgen-cli --version "$WB_VER"

cd browser-extension
npm ci --ignore-scripts
npm run build:wasm
npm run build
```
