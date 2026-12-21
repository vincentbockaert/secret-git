# `secret-git` Showcase

A real end-to-end walkthrough demonstrating how `secret-git` protects proprietary source code from Git providers, LLM scrapers, and storage leaks while keeping local development, compilers, and GitHub PR reviews seamless.

---

## 1. Generate Post-Quantum Identities (`X25519MLKEM768`)

Alice and Bob each generate a hybrid post-quantum identity (32-byte X-Wing seed expanded via SHAKE256 into formally verified `libcrux-ml-kem` ML-KEM-768 + `x25519-dalek` keys):

```text
$ secret-git keygen -o alice.json -p alice.pub
Generated X25519MLKEM768 (X-Wing) identity:
  Fingerprint : 2ef1f5bd578eb9d9
  Private key : alice.json
  Public key  : alice.pub

$ secret-git keygen -o bob.json -p bob.pub
Generated X25519MLKEM768 (X-Wing) identity:
  Fingerprint : b72f98bd243d7645
  Private key : bob.json
  Public key  : bob.pub
```

---

## 2. Initialize E2EE & Push Proprietary Code

Alice initializes `secret-git` in her repository, writes normal Rust code, and pushes to the remote:

```text
$ secret-git init -i alice.json
Initialized secret-git (X25519MLKEM768 + ChaCha20-Poly1305-STREAM)
  Active epoch    : 0
  Authorized user : 2ef1f5bd578eb9d9
  Commit `.secret-git/` and `.gitattributes` to enable E2EE for this repository.

$ git add . && git commit -m "feat: add proprietary engine" && git push -u origin main
```

---

## 3. What the Untrusted Git Provider Sees vs. What Your Local Compiler Sees

### What GitHub / GitLab / Bitbucket (and any LLM scraper) sees:

```text
$ git -C remote.git show main:src/main.rs | od -Ax -tx1z -N 48
000000 53 47 49 54 00 01 00 00 00 00 00 00 a9 95 b9 73  >SGIT...........s<
000010 d4 8e 02 47 b3 9c 0a c0 7f a8 c5 a5 84 58 f5 73  >...G.........X.s<
000020 03 6f f7 f9 a6 65 0c 03 94 0b 98 7f 4f a0 15 ae  >.o...e......O...<
```

- Starts with the 28-byte authenticated `SGIT\x00\x01` header (`magic` + `version` + `epoch` + `flags` + deterministic `file_salt`).
- Followed by 64 KiB STREAM ChaCha20-Poly1305 chunks.
- **Zero plaintext**, zero line counts, zero prefix/line similarities across modified files.

### What Alice's local working tree, compilers (`rustc`, `go`, `gcc`, `tsc`), and IDEs see:

```rust
fn main() {
    let api_key = "DEMO_PROPRIETARY_API_TOKEN";
    println!("Running proprietary engine");
}
```

- 100% ordinary plaintext files on disk — **no FUSE mount, zero compiler friction, native build speed**.
- Local `git diff`, `git show`, and `git log -p` also render in plaintext automatically via `secret-git textconv`.

---

## 4. Onboarding a Teammate (Multi-User PQ Envelope)

Alice wraps the repository DEK to Bob's `X25519MLKEM768` public key and pushes:

```text
$ secret-git add-user bob.pub
Added user b72f98bd243d7645 (wrapped epochs: [0]).
Commit and push `.secret-git/` to grant access.

$ git add .secret-git && git commit -m "chore: authorize bob" && git push
```

When Bob clones the repository, Git initially checks out raw ciphertext. One command unlocks the working tree:

```text
$ git clone <remote> bob && cd bob
$ od -Ax -tx1z -N 16 src/main.rs
000000 53 47 49 54 00 01 00 00 00 00 00 00 a9 95 b9 73  >SGIT...........s<

$ secret-git unlock -i bob.json
Unlocked repository for identity b72f98bd243d7645 (epochs: [0]).

$ cat src/main.rs
fn main() {
    let api_key = "DEMO_PROPRIETARY_API_TOKEN";
    println!("Running proprietary engine");
}
```

---

## 5. Key Rotation, Status & Anti-Leak Verification

```text
$ secret-git status
secret-git status:
  State        : UNLOCKED
  KEM          : x25519-mlkem768
  Cipher       : chacha20-poly1305-stream
  Active epoch : 0

$ secret-git verify
# Exits 0 if all tracked blobs matching filter=secret-git are encrypted.
# Automatically runs in .git/hooks/pre-push to block accidental plaintext pushes.

$ secret-git revoke-user b72f98bd243d7645
Revoked b72f98bd243d7645 and rotated repository to epoch 1 (1 remaining users).
```

---

## 6. On-the-Fly GitHub PR Review (MV3 Browser Extension)

| Without Extension (What GitHub & Unauthorized Users See) | With `secret-git` MV3 Extension Unlocked (Local WASM) |
| :--- | :--- |
| GitHub PR file card shows: **`Binary file not shown.`** | Extension fetches encrypted base & head blobs using your authenticated browser session, decrypts both locally inside **WebAssembly (`secret-git-wasm`)**, and replaces the card with a live unified diff table (`+additions` / `-deletions`, line numbers, dark/light theme). |
| GitHub single-file view shows raw binary / "View raw" only. | Extension decrypts the blob in WASM and renders the plaintext code with line numbers and a one-click **Copy plaintext** button. |

```text
+-------------------------------------------------------------------------+
| secret-git E2EE decrypted locally (X25519MLKEM768 + ChaCha20-Poly1305)  |
|                                                                +1  -1   |
+------+------+-----------------------------------------------------------+
|    1 |    1 |  fn main() {                                              |
|    2 |      | -    let api_key = "DEMO_PROPRIETARY_API_TOKEN";             |
|      |    2 | +    let api_key = std::env::var("API_KEY").unwrap();     |
|    3 |    3 |      println!("Running proprietary engine");              |
|    4 |    4 |  }                                                        |
+------+------+-----------------------------------------------------------+
```
