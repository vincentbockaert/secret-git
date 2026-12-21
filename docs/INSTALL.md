# Installation Guide

`secret-git` is a pure-Rust workspace (no OpenSSL, `libgit2`, or `liboqs` C dependencies), producing a single native binary for Linux, macOS, and Windows plus a shared WebAssembly (WASM) module for Chrome and Firefox.

---

## Prerequisites

| Component | Requirement |
| :--- | :--- |
| **Git** | Git >= 2.11 (supports long-running `filter-process` protocol) |
| **Rust** (to build CLI/WASM) | Rust >= 1.88 (`rustup` recommended) |
| **Node.js & `wasm-bindgen-cli`** *(optional, browser extension only)* | Node.js >= 20, `wasm-bindgen-cli` (matching `Cargo.lock`), `rustup target add wasm32-unknown-unknown` |

---

## 1. Install the `secret-git` CLI

### Option A: Install directly into Cargo's bin directory (Linux / macOS / Windows)

```bash
git clone https://github.com/vincentbockaert/secret-git.git
cd secret-git
cargo install --path crates/secret-git-cli
```

Verify installation:
```bash
secret-git --version
```

### Option B: Build a standalone release binary

```bash
cargo build --release -p secret-git-cli
```

Move the single static binary onto your `PATH`:

- **Linux / macOS**:
  ```bash
  sudo install -m 0755 target/release/secret-git /usr/local/bin/secret-git
  ```
- **Windows (PowerShell)**:
  ```powershell
  New-Item -ItemType Directory -Force "$env:LOCALAPPDATA\secret-git" | Out-Null
  Copy-Item target\release\secret-git.exe "$env:LOCALAPPDATA\secret-git\secret-git.exe"
  # Add $env:LOCALAPPDATA\secret-git to your user PATH
  ```

### Cross-Compilation Targets

Because `secret-git` uses 100% pure-Rust crypto (`libcrux-ml-kem`, `x25519-dalek`, `chacha20poly1305`, `blake3`, `argon2`, `sha3`), cross-compiling requires no C crypto libraries:

```bash
# Static Linux musl binary
rustup target add x86_64-unknown-linux-musl
cargo build --release -p secret-git-cli --target x86_64-unknown-linux-musl

# Apple Silicon macOS
rustup target add aarch64-apple-darwin
cargo build --release -p secret-git-cli --target aarch64-apple-darwin

# Windows x86_64
rustup target add x86_64-pc-windows-msvc
cargo build --release -p secret-git-cli --target x86_64-pc-windows-msvc
```

---

## 2. Generate Your Post-Quantum Identity

Run once per developer machine:

```bash
secret-git keygen
```

This creates:
- **Private identity** (`identity.json`, mode `0600`): 32-byte `X25519MLKEM768` (X-Wing) seed encrypted with Argon2id (64 MiB) + ChaCha20-Poly1305.
  - Default location:
    - Linux: `~/.config/secret-git/identity.json`
    - macOS: `~/Library/Application Support/org.secret-git.secret-git/identity.json`
    - Windows: `%APPDATA%\secret-git\secret-git\config\identity.json`
- **Public key** (`identity.pub`): 1,216-byte `X25519MLKEM768` public key safe to share with teammates or commit to `.secret-git/pubkeys/`.

> **Tip**: Override the identity path with `SECRET_GIT_IDENTITY=/path/to/identity.json` or `--identity`.

---

## 3. Install the Browser Extension (Optional — On-the-Fly GitHub PR & File Decryption)

The extension runs the exact same Rust crypto core compiled to WebAssembly inside your browser's MV3 service worker. No data or keys are ever sent to any third-party server.

### Build the Extension & WASM Core

```bash
# 1. Ensure wasm32 target and wasm-bindgen-cli (matching Cargo.lock) are installed
rustup target add wasm32-unknown-unknown
WB_VER="$(cargo metadata --format-version 1 --locked | python3 -c "import json,sys; print(next(p['version'] for p in json.load(sys.stdin)['packages'] if p['name']=='wasm-bindgen'))")"
cargo install --locked wasm-bindgen-cli --version "$WB_VER"

# 2. Build the WASM crypto module and MV3 bundle
cd browser-extension
npm ci --ignore-scripts
npm run build:wasm
npm run build
```

This outputs the loadable extension to `browser-extension/dist/`.

### Load in Chrome / Brave / Edge
1. Open `chrome://extensions`.
2. Enable **Developer mode** (top right).
3. Click **Load unpacked** and select `browser-extension/dist/`.

### Load in Firefox
1. Open `about:debugging#/runtime/this-firefox`.
2. Click **Load Temporary Add-on...** and select `browser-extension/dist/manifest.json`.

### Unlock in the Browser
1. Click the **secret-git** toolbar icon.
2. Import your passphrase-protected `identity.json` file.
3. Enter your passphrase and click **Unlock**.
   - The decrypted seed is kept **only in `chrome.storage.session` / service-worker memory** and wiped immediately on **Lock** or browser close.
4. Reload any GitHub file or Pull Request (`/pull/<id>/files`) tab to view decrypted code and diffs locally.

---

## 4. Optional CI Guardrail (Block Accidental Plaintext PRs)

`secret-git init` and `secret-git unlock` automatically install a local `pre-push` hook. For defense-in-depth on GitHub Actions (in case a contributor pushes from a machine without `secret-git` installed), add `.github/workflows/secret-git-verify.yml`:

```yaml
name: Verify E2EE Blobs
on: [push, pull_request]
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Verify all encrypted paths start with SGIT header
        run: |
          # Fails if any file matched by `filter=secret-git` lacks the SGIT\x00\x01 header
          secret-git verify
```
