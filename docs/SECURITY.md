# Security & Cryptography Architecture

`secret-git` is designed for **transparency and auditability**. It does **not** implement custom cryptographic primitives — it acts strictly as a thin pure-Rust wrapper composing vetted, production-deployed cryptographic libraries with a **128-bit post-quantum security margin** against "Harvest Now, Decrypt Later" (HNDL) attacks.

---

## 1. Cryptographic Primitives (Trusted Third-Party Wrapper)

| Role | Algorithm | Trusted Crate | Backing / Production Users |
| :--- | :--- | :--- | :--- |
| **Post-Quantum KEM** | NIST FIPS 203 **ML-KEM-768** (PQ half of `X25519MLKEM768`) | `libcrux-ml-kem` | Cryspen — formally verified (F\*/hax); shipped in **Mozilla Firefox (NSS)** |
| **Classical ECDH** | **X25519** (Classical half of `X25519MLKEM768`) | `x25519-dalek` | dalek-cryptography — audited; **Signal (`libsignal`)**, **Tor (`arti`)**, **Cloudflare**, **1Password** |
| **Hybrid Combiner** | **SHA3-256 / SHAKE256** (IETF CFRG X-Wing combiner) | `sha3` | RustCrypto — standard FIPS 202 implementation |
| **Symmetric File AEAD** | **ChaCha20-Poly1305** (256-bit key, 64 KiB STREAM chunks) | `chacha20poly1305` | RustCrypto — **NCC Group audited**; **1Password**, **Proton**, **Cloudflare**, `rage` |
| **KDF & Content Salt** | **BLAKE3** (256-bit keyed hash & `derive_key`) | `blake3` | Official BLAKE3 team — **Bazel**, **ClickHouse**, **Iroh** |
| **Passphrase Protection** | **Argon2id** (64 MiB, t=3, p=4) | `argon2` | RustCrypto — RFC 9106; **Bitwarden**, **Proton** |
| **Memory Hygiene** | Automatic zeroing of secrets on drop | `zeroize` | RustCrypto — **`rustls`**, **Signal**, **dalek**, `rage` |

---

## 2. Threat Model: What Is Protected vs. Visible

`secret-git` integrates via Git's `filter-process` protocol so native GitHub/GitLab/Bitbucket Pull Requests, branches, and merges continue to work:

| Protected (Git Provider / LLM Scrapers Cannot Read) | Visible to Git Provider (By Design for Native PRs) |
| :--- | :--- |
| All tracked source code & binary file contents | Repository name, branch names, commit graph |
| File internal structure, line counts, identical lines | File paths & directory tree structure |
| Cross-file similarity (any 1-bit change yields a completely independent ciphertext) | Commit messages, author names, commit timestamps |
| Repository Data Encryption Keys (DEKs) | Approximate file sizes |

---

## 3. Blob Wire Format & Determinism (`SGIT\x00\x01`)

```text
+-------------------+------------+---------+------------+-------------------------------+
| Magic + Version   | Key Epoch  | Flags   | File Salt  | Encrypted Chunks (STREAM)     |
| 6 bytes           | 4 bytes BE | 2 bytes | 16 bytes   | N * (<=64 KiB + 16B Poly1305) |
| "SGIT\x00\x01"    | u32        | u16     | BLAKE3 MAC | ChaCha20-Poly1305             |
+-------------------+------------+---------+------------+-------------------------------+
```

- **Why deterministic encryption?** Git's content-addressable object store requires `clean(smudge(ct)) == ct` so `git status`, merges, and deduplication work without phantom diffs.
- **How it stays secure:** For each file, `file_salt = BLAKE3_keyed(salt_key, full_plaintext)[0..16]` derives a unique per-file `file_key`.
  - Two **byte-identical** files produce the same ciphertext (preserving Git deduplication).
  - Two files differing by **even 1 bit** produce completely unrelated `file_salt`s, `file_key`s, and ciphertexts (zero line-level or prefix leakage).
- **Tamper & truncation resistance:** The 28-byte header (including `key_epoch`) is authenticated as Associated Data (AAD) on chunk 0. Each 64 KiB chunk uses `nonce = chunk_index (u64 LE) || is_final (u8) || 0x000000`, preventing chunk reordering, truncation, or extension.
- **Why file paths are excluded from AAD:** Git reuses the exact same blob OID on `git mv` without re-running `clean`. Excluding the path from AAD ensures `git mv` works seamlessly without corrupting decryption.

---

## 4. Repository Layout (`.secret-git/`) & Epochs Explained

Every `secret-git` repository commits a small plaintext `.secret-git/` metadata directory (excluded from encryption via `.gitattributes`):

```text
.secret-git/
├── config.toml                       # Format version, active_epoch, KEM & cipher identifiers
├── pubkeys/
│   └── 718c60f6f2562610.pub          # Authorized user's 1,216-byte X25519MLKEM768 public key
└── keys/
    ├── epoch-0/
    │   └── 718c60f6f2562610.env      # Epoch 0 DEK wrapped to user 718c60f6f2562610's public key
    └── epoch-1/
        └── 718c60f6f2562610.env      # Epoch 1 DEK (created on key rotation / user revocation)
```

- **What is `<fingerprint>` (e.g. `718c60f6f2562610`)?** The first 16 hex characters of `BLAKE3(public_key)`. This lets `secret-git unlock` and the browser extension locate *your* envelope directly without exposing real names or emails in filenames.
- **What is `.env`?** Short for **key envelope** (not a dotenv secrets file). It contains the `X25519MLKEM768` ciphertext, random 12-byte nonce, and ChaCha20-Poly1305-wrapped 32-byte repo DEK. It is **safe to commit on public repositories** — only the holder of the matching 32-byte private seed can decapsulate it.
- **What is an `epoch`?** A monotonically increasing key generation (`epoch-0`, `epoch-1`, …). Because every encrypted blob records its `key_epoch` in its header, old commits encrypted with `epoch-0` remain decryptable even after the repository rotates to `epoch-1`.

---

## 5. Team & Key Lifecycle Scenarios

### Scenario A: Initializing a Repository (`secret-git init`)
- Generates a random 256-bit `epoch-0` DEK.
- Wraps it to your `X25519MLKEM768` public key in `.secret-git/keys/epoch-0/<your-fp>.env`.
- Saves your public key in `.secret-git/pubkeys/<your-fp>.pub`.
- Writes `.gitattributes`, configures local Git `filter-process` & `textconv`, stores the unlocked keyring locally in `.git/secret-git/keyring.json` (mode `0600`, never committed), and installs the anti-leak `pre-push` hook.

### Scenario B: Onboarding a New Teammate (`secret-git add-user <teammate.pub>`)
- **Full history access by default**: `secret-git add-user` loops over **every epoch** in your unlocked keyring (`epoch-0`, `epoch-1`, …, `epoch-N`) and wraps each epoch's DEK for the new teammate.
- Once `.secret-git/` is committed and pushed, the new teammate runs `secret-git unlock` and can immediately read **both current code and the full Git history** (`git log -p`, `git blame`, checking out historical commits, and viewing older PRs in the browser extension).

### Scenario C: Revoking a Teammate (`secret-git revoke-user <fingerprint>`)
- Removes `<fingerprint>.pub` from `.secret-git/pubkeys/`.
- Increments `active_epoch` (e.g. `0 → 1`), generates a brand-new 256-bit DEK, and wraps it **only** for the remaining authorized public keys in `.secret-git/keys/epoch-1/`.
- **What the revoked user can and cannot read:**
  - **Cannot read any new commits** encrypted under `epoch-1` (or any future epoch).
  - **Can still decrypt historical commits** from `epoch-0` that they already had access to (a fundamental cryptographic property of distributed Git — anyone who previously had read access could already have copied the plaintext). If sensitive credentials/API keys were ever committed, rotate those credentials immediately in addition to revoking repo access.
- **What remaining teammates see:** They automatically hold both `epoch-0` and `epoch-1`, so both old history and new commits continue working transparently.

### Scenario D: Lost Identity or Forgotten Passphrase
- There is **no key escrow and no backdoor**.
- If **one teammate** loses their `identity.json` or forgets its Argon2id passphrase, they generate a fresh identity (`secret-git keygen`) and any remaining authorized teammate runs `secret-git add-user <new.pub>` to restore access.
- If **all** authorized identities are lost, the encrypted repository blobs are **permanently unrecoverable**. Always back up your encrypted `identity.json` (and passphrase) in a password manager or offline vault.

### Scenario E: Preventing Accidental Plaintext Pushes
- `secret-git init` and `secret-git unlock` install `.git/hooks/pre-push`, which runs `secret-git verify` before every push and aborts if any blob on a `filter=secret-git` path lacks the `SGIT\x00\x01` header.
- For defense-in-depth (in case someone clones and pushes from a machine without `secret-git` installed), add the GitHub Actions `secret-git verify` check shown in [INSTALL.md](INSTALL.md).

---

## 6. Browser Extension Security Boundaries

- **Shared WASM Crypto Core:** The MV3 browser extension compiles the exact same `secret-git-core` Rust crate to WebAssembly (`secret-git-wasm`), running locally inside the extension's service worker.
- **Zero External Servers:** The extension only fetches raw blobs and `.secret-git/keys/` envelopes directly from `https://github.com/*` and `https://raw.githubusercontent.com/*` using your existing browser session.
- **Session-Memory-Only Unlocked Keys:** Your imported `identity.json` stays Argon2id-encrypted in `chrome.storage.local`. When you enter your passphrase, the unlocked 32-byte seed is kept **only in `chrome.storage.session` / service-worker memory** and is wiped immediately when you click **Lock** or close the browser.
- **XSS Protection:** Decrypted source code and PR diffs are HTML-escaped before DOM insertion so malicious code in a PR cannot execute scripts in the GitHub page context.
