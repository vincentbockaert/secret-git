# Real-GitHub Acceptance Tests

End-to-end acceptance suite that tests `secret-git` against a real public GitHub fixture repository (`vincentbockaert/secret-git-e2e-fixture` by default):

1. **Git CLI + Remote**: clones, asserts `SGIT\x00\x01` ciphertext before unlock, unlocks, edits & adds encrypted files, verifies local plaintext `git diff`, pushes a unique branch, opens a real GitHub PR, verifies unauthenticated `raw.githubusercontent.com` serves only ciphertext, clones fresh on a second workspace to confirm byte-for-byte decryption, and closes/deletes the PR branch on teardown.
2. **Playwright Chromium + MV3 Extension**: loads `browser-extension/dist/`, verifies locked GitHub page hides plaintext, unlocks via `popup.html`, verifies live GitHub `/blob/` and `/pull/<id>/files` decryption, locks again, and records a **full `.webm` video**, **5 milestone screenshots**, and an **interactive HTML report**.

## One-Time Fixture Bootstrap

```bash
cargo build --release -p secret-git-cli
npm --prefix acceptance-tests run setup:fixture
```

## Run Locally & View Video / HTML Report

```bash
# 1. Build MV3 extension (with WASM)
cd browser-extension && npm ci && npm run build:wasm && npm run build && cd ..

# 2. Install acceptance test deps & Chromium
cd acceptance-tests && npm ci && npx playwright install chromium && cd ..

# 3. Run acceptance suite (add HEADED=1 to watch live)
ACCEPTANCE_REPO=vincentbockaert/secret-git-e2e-fixture \
SECRET_GIT_IDENTITY=~/.config/secret-git/acceptance-identity.json \
SECRET_GIT_PASSPHRASE=acceptance-test-pass \
npm --prefix acceptance-tests run test:acceptance

# 4. Open interactive HTML report with embedded video & screenshots
npm --prefix acceptance-tests run report
```

## GitHub Actions (`workflow_dispatch`)

Configure these three repository secrets (scoped strictly to the test fixture repo — never your personal key):
- `ACCEPTANCE_GH_TOKEN`: Fine-grained PAT with `Contents: Read & Write` and `Pull requests: Read & Write` on the fixture repo only.
- `ACCEPTANCE_IDENTITY_JSON`: Contents of the test-only `acceptance-identity.json`.
- `ACCEPTANCE_PASSPHRASE`: Passphrase for the test-only identity.

Trigger **Actions → Acceptance → Run workflow**; download the `acceptance-report-and-videos` artifact (retained 14 days) to view the HTML report and `.webm` recording.
