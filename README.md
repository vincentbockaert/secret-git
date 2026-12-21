# `secret-git`

Post-quantum end-to-end encryption (E2EE) for Git repositories — preventing Git providers (GitHub, GitLab, Bitbucket, etc.), LLM scrapers, and remote storage breaches from reading your source code, while keeping your local working tree 100% plaintext for compilers, IDEs, and build tools.

> **Docs:** [Installation Guide](docs/INSTALL.md) · [Security & Cryptography](docs/SECURITY.md) · [End-to-End Showcase](docs/SHOWCASE.md)

## Cryptographic Wrapper Guarantee

`secret-git` **does not implement custom cryptographic primitives**. It acts strictly as a thin, auditable wrapper composing vetted, production-deployed pure-Rust cryptographic libraries (128-bit post-quantum security margin against "Harvest Now, Decrypt Later" attacks):

| Role | Algorithm | Trusted Crate | Backing / Production Users |
| :--- | :--- | :--- | :--- |
| **Post-Quantum KEM** | NIST FIPS 203 **ML-KEM-768** (PQ half of `X25519MLKEM768`) | [`libcrux-ml-kem`](https://crates.io/crates/libcrux-ml-kem) | Cryspen — formally verified (F*/hax); shipped in **Mozilla Firefox (NSS)** |
| **Classical ECDH** | **X25519** (Classical half of `X25519MLKEM768`) | [`x25519-dalek`](https://crates.io/crates/x25519-dalek) | dalek-cryptography — audited; **Signal (`libsignal`)**, **Tor (`arti`)**, **Cloudflare**, **1Password** |
| **Symmetric AEAD** | **ChaCha20-Poly1305** (256-bit STREAM, 64 KiB chunks) | [`chacha20poly1305`](https://crates.io/crates/chacha20poly1305) | RustCrypto — **NCC Group audited**; **1Password**, **Proton**, **Cloudflare**, `rage` |
| **KDF & Content Salt** | **BLAKE3** (256-bit keyed hash & `derive_key`) | [`blake3`](https://crates.io/crates/blake3) | Official BLAKE3 team — **Bazel**, **ClickHouse**, **Iroh** |
| **Hybrid Combiner** | **SHA3-256 / SHAKE256** (IETF CFRG X-Wing combiner) | [`sha3`](https://crates.io/crates/sha3) | RustCrypto — standard FIPS 202 implementation |
| **Passphrase Protection** | **Argon2id** (64 MiB, t=3, p=4) | [`argon2`](https://crates.io/crates/argon2) | RustCrypto — RFC 9106; **Bitwarden**, **Proton** |
| **Memory Zeroing** | Automatic wipe on drop | [`zeroize`](https://crates.io/crates/zeroize) | RustCrypto — **`rustls`**, **Signal**, **dalek**, `rage` |

## Architecture

- **`crates/secret-git-core`**: Pure-Rust `X25519MLKEM768` (X-Wing) envelope encryption + deterministic STREAM ChaCha20-Poly1305 blob encryption. Compiles identically to native binaries (Linux/macOS/Windows) and WebAssembly (`wasm32-unknown-unknown`).
- **`crates/secret-git-cli`**: Native `secret-git` CLI implementing Git's long-running `filter-process` protocol (1 process per Git command for high throughput on all OSes), `diff` `textconv` for plaintext local diffs, multi-user key management (`add-user`, `revoke-user`), and an anti-leak `pre-push` verification hook.
- **`crates/secret-git-wasm`**: `wasm-bindgen` wrapper exposing the exact same `secret-git-core` decryption engine to browsers.
- **`browser-extension/`**: Chrome & Firefox MV3 extension that decrypts GitHub files and Pull Request diffs locally in WebAssembly (zero external servers, session-memory-only unlocked keys, provider-adapter architecture for future GitLab/Bitbucket support).

## Quick Start

### 1. Install Pre-Compiled Binary (No Rust Required)
```bash
# Linux & macOS (SHA-256 verified)
curl -fsSL https://raw.githubusercontent.com/vincentbockaert/secret-git/main/scripts/install.sh | bash

# Windows (PowerShell, SHA-256 verified)
irm https://raw.githubusercontent.com/vincentbockaert/secret-git/main/scripts/install.ps1 | iex
```
Pre-built `.deb` packages, macOS Universal tarballs, static Linux `musl` tarballs, Windows `.zip`s, Homebrew `secret-git.rb`, and ready-to-load Chrome (`.zip`) / Firefox (`.xpi`) extensions are also on [GitHub Releases](https://github.com/vincentbockaert/secret-git/releases). See [docs/INSTALL.md](docs/INSTALL.md) for all options and SLSA verification.

### 2. Generate Your Post-Quantum Identity
```bash
secret-git keygen
# Writes Argon2id-protected identity.json and shareable identity.pub
```

### 3. Initialize an Encrypted Repository
```bash
cd your-repo
secret-git init
git add .secret-git .gitattributes
git commit -m "chore: enable secret-git E2EE"
```
All tracked files (except `.gitattributes`, `.gitignore`, and `.secret-git/**`) are now transparently encrypted on stage and decrypted on checkout. Your local working tree stays 100% plaintext.

### 4. Team Access & Key Rotation
```bash
secret-git add-user teammate.pub
git add .secret-git && git commit -m "chore: authorize teammate" && git push

# Teammate clones & unlocks:
git clone <remote>
cd <repo>
secret-git unlock

# Revoke a user & rotate to a new key epoch:
secret-git revoke-user <fingerprint>
```

### 5. Build the Browser Extension (Chrome / Firefox MV3)
```bash
cd browser-extension
npm install
npm run build:wasm   # requires wasm-bindgen-cli matching Cargo.lock
npm run build        # outputs loadable MV3 extension to browser-extension/dist/
```
Load `browser-extension/dist/` as an unpacked extension in Chrome (`chrome://extensions`) or temporary add-on in Firefox (`about:debugging`), import your `identity.json` in the popup, and unlock.
