use secret_git_core::is_encrypted;
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_secret-git")
}

fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Test User")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Test User")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .output()
        .expect("git command failed to spawn");
    assert!(
        out.status.success(),
        "git {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn run_sgit(dir: &Path, args: &[&str], env_vars: &[(&str, &str)]) -> std::process::Output {
    let mut cmd = Command::new(bin());
    cmd.current_dir(dir).args(args);
    for (k, v) in env_vars {
        cmd.env(k, v);
    }
    cmd.output().expect("secret-git failed to spawn")
}

#[test]
fn e2e_alice_and_bob_encrypted_git_workflow() {
    let tmp = TempDir::new().unwrap();
    let bare = tmp.path().join("remote.git");
    let alice_dir = tmp.path().join("alice");
    let bob_dir = tmp.path().join("bob");
    let alice_key = tmp.path().join("alice.json");
    let alice_pub = tmp.path().join("alice.pub");
    let bob_key = tmp.path().join("bob.json");
    let bob_pub = tmp.path().join("bob.pub");

    fs::create_dir_all(&bare).unwrap();
    fs::create_dir_all(&alice_dir).unwrap();

    run_git(&bare, &["init", "--bare", "-b", "main"]);
    run_git(&alice_dir, &["init", "-b", "main"]);
    run_git(
        &alice_dir,
        &["remote", "add", "origin", bare.to_str().unwrap()],
    );

    // 1. Keygen for Alice & Bob
    let out = run_sgit(
        &alice_dir,
        &[
            "keygen",
            "--output",
            alice_key.to_str().unwrap(),
            "--pub-output",
            alice_pub.to_str().unwrap(),
        ],
        &[("SECRET_GIT_PASSPHRASE", "alice-pass")],
    );
    assert!(out.status.success(), "alice keygen failed: {:?}", out);

    let out = run_sgit(
        &alice_dir,
        &[
            "keygen",
            "--output",
            bob_key.to_str().unwrap(),
            "--pub-output",
            bob_pub.to_str().unwrap(),
        ],
        &[("SECRET_GIT_PASSPHRASE", "bob-pass")],
    );
    assert!(out.status.success(), "bob keygen failed: {:?}", out);

    // 2. Alice initializes secret-git
    let out = run_sgit(
        &alice_dir,
        &["init", "--identity", alice_key.to_str().unwrap()],
        &[("SECRET_GIT_PASSPHRASE", "alice-pass")],
    );
    assert!(
        out.status.success(),
        "alice init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 3. Alice writes plaintext source code, commits, and pushes
    let secret_code = "pub fn launch_codes() -> &'static str { \"TOP_SECRET_QUANTUM_CODE\" }\n";
    fs::create_dir_all(alice_dir.join("src")).unwrap();
    fs::write(alice_dir.join("src/lib.rs"), secret_code).unwrap();

    run_git(&alice_dir, &["add", "."]);
    run_git(&alice_dir, &["commit", "-m", "initial encrypted commit"]);
    run_git(&alice_dir, &["push", "-u", "origin", "main"]);

    // 4. Verify the bare remote ONLY contains ciphertext (zero plaintext!)
    let remote_blob = Command::new("git")
        .current_dir(&bare)
        .args(["show", "main:src/lib.rs"])
        .output()
        .unwrap();
    assert!(remote_blob.status.success());
    assert!(
        is_encrypted(&remote_blob.stdout),
        "remote blob MUST start with SGIT magic header"
    );
    assert!(
        !String::from_utf8_lossy(&remote_blob.stdout).contains("TOP_SECRET_QUANTUM_CODE"),
        "remote blob MUST NOT contain plaintext"
    );

    // 5. Alice authorizes Bob and pushes
    let out = run_sgit(&alice_dir, &["add-user", bob_pub.to_str().unwrap()], &[]);
    assert!(out.status.success());
    run_git(&alice_dir, &["add", ".secret-git"]);
    run_git(&alice_dir, &["commit", "-m", "add bob"]);
    run_git(&alice_dir, &["push", "origin", "main"]);

    // 6. Bob clones the bare remote: before unlock, working tree is encrypted binary
    run_git(
        tmp.path(),
        &["clone", bare.to_str().unwrap(), bob_dir.to_str().unwrap()],
    );
    let bob_raw = fs::read(bob_dir.join("src/lib.rs")).unwrap();
    assert!(
        is_encrypted(&bob_raw),
        "cloned file should be ciphertext before unlock"
    );

    // 7. Bob unlocks and gets exact plaintext
    let out = run_sgit(
        &bob_dir,
        &["unlock", "--identity", bob_key.to_str().unwrap()],
        &[("SECRET_GIT_PASSPHRASE", "bob-pass")],
    );
    assert!(
        out.status.success(),
        "bob unlock failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let bob_after = fs::read(bob_dir.join("src/lib.rs")).unwrap();
    let bob_plain = String::from_utf8(bob_after.clone()).unwrap_or_else(|e| {
        panic!(
            "bob src/lib.rs not utf8 ({e}): len={}, is_encrypted={}, head={:?}",
            bob_after.len(),
            is_encrypted(&bob_after),
            &bob_after[..bob_after.len().min(32)]
        );
    });
    assert_eq!(bob_plain, secret_code);

    // 8. Test `git mv` preserves decryptability seamlessly
    run_git(&bob_dir, &["mv", "src/lib.rs", "src/renamed.rs"]);
    run_git(&bob_dir, &["commit", "-m", "rename file"]);
    run_git(&bob_dir, &["push", "origin", "main"]);
    run_git(&alice_dir, &["pull", "origin", "main"]);
    assert_eq!(
        fs::read_to_string(alice_dir.join("src/renamed.rs")).unwrap(),
        secret_code
    );

    // 9. Test `git diff` locally shows plaintext via textconv
    fs::write(
        alice_dir.join("src/renamed.rs"),
        "pub fn launch_codes() -> &'static str { \"UPDATED_SECRET\" }\n",
    )
    .unwrap();
    let diff = run_git(&alice_dir, &["diff"]);
    assert!(diff.contains("-pub fn launch_codes() -> &'static str { \"TOP_SECRET_QUANTUM_CODE\" }"));
    assert!(diff.contains("+pub fn launch_codes() -> &'static str { \"UPDATED_SECRET\" }"));

    // 10. Test `secret-git verify` passes on encrypted HEAD
    let verify_ok = run_sgit(&alice_dir, &["verify"], &[]);
    assert!(verify_ok.status.success());

    // 11. Test `secret-git revoke-user` rotates epoch to 1
    let bob_pub_str = fs::read_to_string(&bob_pub).unwrap();
    let bob_fp = secret_git_core::PublicIdentity::from_public_string(&bob_pub_str)
        .unwrap()
        .fingerprint();
    let revoke = run_sgit(&alice_dir, &["revoke-user", &bob_fp], &[]);
    assert!(
        revoke.status.success(),
        "revoke failed: {}",
        String::from_utf8_lossy(&revoke.stderr)
    );
    let status = run_sgit(&alice_dir, &["status"], &[]);
    assert!(String::from_utf8_lossy(&status.stdout).contains("Active epoch : 1"));
}

#[test]
fn init_appends_to_existing_gitattributes_and_excludes_github_and_gitmodules() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    let key = tmp.path().join("id.json");
    let pubkey = tmp.path().join("id.pub");
    fs::create_dir_all(&repo).unwrap();
    run_git(&repo, &["init", "-b", "main"]);

    fs::write(repo.join(".gitattributes"), "* text=auto eol=lf\n").unwrap();
    fs::create_dir_all(repo.join(".github/workflows")).unwrap();
    fs::write(repo.join(".github/workflows/ci.yml"), "name: CI\n").unwrap();
    fs::write(repo.join(".gitmodules"), "[submodule \"t\"]\n\tpath = t\n").unwrap();
    fs::write(repo.join("secret.txt"), "top-secret-payload\n").unwrap();

    let kg = run_sgit(
        &repo,
        &[
            "keygen",
            "--output",
            key.to_str().unwrap(),
            "--pub-output",
            pubkey.to_str().unwrap(),
        ],
        &[("SECRET_GIT_PASSPHRASE", "pw")],
    );
    assert!(kg.status.success());

    let init = run_sgit(
        &repo,
        &["init", "--identity", key.to_str().unwrap()],
        &[("SECRET_GIT_PASSPHRASE", "pw")],
    );
    assert!(
        init.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    let gitattr = fs::read_to_string(repo.join(".gitattributes")).unwrap();
    assert!(gitattr.contains("* text=auto eol=lf"));
    assert!(gitattr.contains("* filter=secret-git diff=secret-git"));
    assert!(gitattr.contains(".github/** !filter !diff"));
    assert!(gitattr.contains(".gitmodules !filter !diff"));

    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "initial"]);

    let secret_blob = Command::new("git")
        .current_dir(&repo)
        .args(["show", "HEAD:secret.txt"])
        .output()
        .unwrap();
    assert!(
        is_encrypted(&secret_blob.stdout),
        "secret.txt MUST be encrypted even when .gitattributes pre-existed"
    );

    let ci_blob = Command::new("git")
        .current_dir(&repo)
        .args(["show", "HEAD:.github/workflows/ci.yml"])
        .output()
        .unwrap();
    assert!(
        !is_encrypted(&ci_blob.stdout),
        ".github/workflows/ci.yml MUST remain plaintext"
    );

    let gm_blob = Command::new("git")
        .current_dir(&repo)
        .args(["show", "HEAD:.gitmodules"])
        .output()
        .unwrap();
    assert!(
        !is_encrypted(&gm_blob.stdout),
        ".gitmodules MUST remain plaintext"
    );
}

#[test]
fn unlock_and_lock_refuse_dirty_tracked_worktree_without_force() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    let key = tmp.path().join("id.json");
    let pubkey = tmp.path().join("id.pub");
    fs::create_dir_all(&repo).unwrap();
    run_git(&repo, &["init", "-b", "main"]);

    let kg = run_sgit(
        &repo,
        &[
            "keygen",
            "--output",
            key.to_str().unwrap(),
            "--pub-output",
            pubkey.to_str().unwrap(),
        ],
        &[("SECRET_GIT_PASSPHRASE", "pw")],
    );
    assert!(kg.status.success());

    assert!(run_sgit(
        &repo,
        &["init", "--identity", key.to_str().unwrap()],
        &[("SECRET_GIT_PASSPHRASE", "pw")],
    )
    .status
    .success());

    fs::write(repo.join("notes.txt"), "committed\n").unwrap();
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "initial"]);

    // Make tracked edit dirty
    fs::write(repo.join("notes.txt"), "uncommitted-work\n").unwrap();

    let lock_out = run_sgit(&repo, &["lock"], &[]);
    assert!(
        !lock_out.status.success(),
        "lock must refuse dirty tracked worktree"
    );
    assert_eq!(
        fs::read_to_string(repo.join("notes.txt")).unwrap(),
        "uncommitted-work\n"
    );

    let unlock_out = run_sgit(
        &repo,
        &["unlock", "--identity", key.to_str().unwrap()],
        &[("SECRET_GIT_PASSPHRASE", "pw")],
    );
    assert!(
        !unlock_out.status.success(),
        "unlock must refuse dirty tracked worktree"
    );
    assert_eq!(
        fs::read_to_string(repo.join("notes.txt")).unwrap(),
        "uncommitted-work\n"
    );

    // Explicit --force proceeds
    let lock_force = run_sgit(&repo, &["lock", "--force"], &[]);
    assert!(
        lock_force.status.success(),
        "lock --force failed: {}",
        String::from_utf8_lossy(&lock_force.stderr)
    );
}

#[test]
fn verify_all_refs_catches_unencrypted_blob_in_history_and_other_branch() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    let key = tmp.path().join("id.json");
    let pubkey = tmp.path().join("id.pub");
    fs::create_dir_all(&repo).unwrap();
    run_git(&repo, &["init", "-b", "main"]);

    // Pre-encryption plaintext commit in history
    fs::write(repo.join("legacy.txt"), "plaintext-in-history\n").unwrap();
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "legacy plaintext"]);

    let kg = run_sgit(
        &repo,
        &[
            "keygen",
            "--output",
            key.to_str().unwrap(),
            "--pub-output",
            pubkey.to_str().unwrap(),
        ],
        &[("SECRET_GIT_PASSPHRASE", "pw")],
    );
    assert!(kg.status.success());

    assert!(run_sgit(
        &repo,
        &["init", "--identity", key.to_str().unwrap()],
        &[("SECRET_GIT_PASSPHRASE", "pw")],
    )
    .status
    .success());

    // Re-normalize HEAD so HEAD itself IS fully encrypted
    run_git(&repo, &["add", "--renormalize", "."]);
    run_git(&repo, &["add", ".secret-git", ".gitattributes"]);
    run_git(&repo, &["commit", "-m", "enable encryption on HEAD"]);

    // Default verify checks HEAD and passes
    assert!(run_sgit(&repo, &["verify"], &[]).status.success());

    // --all-refs MUST catch the legacy plaintext commit
    let all_refs = run_sgit(&repo, &["verify", "--all-refs"], &[]);
    assert!(
        !all_refs.status.success(),
        "verify --all-refs must fail when history contains unencrypted blobs"
    );
    assert!(String::from_utf8_lossy(&all_refs.stderr).contains("legacy.txt"));
}

#[test]
fn encrypt_history_with_pubkey_only_rewrites_all_commits_branches_and_tags() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    let key = tmp.path().join("alice.json");
    let pubkey = tmp.path().join("alice.pub");
    fs::create_dir_all(&repo).unwrap();
    run_git(&repo, &["init", "-b", "main"]);

    // Keygen (we will ONLY pass alice.pub to encrypt-history, never alice.json or passphrase!)
    assert!(run_sgit(
        &repo,
        &[
            "keygen",
            "--output",
            key.to_str().unwrap(),
            "--pub-output",
            pubkey.to_str().unwrap(),
        ],
        &[("SECRET_GIT_PASSPHRASE", "alice-pw")],
    )
    .status
    .success());

    // Build plaintext history: 2 commits on main, 1 branch, 1 tag, CI workflow, .gitmodules
    fs::create_dir_all(repo.join(".github/workflows")).unwrap();
    fs::write(repo.join(".github/workflows/ci.yml"), "name: CI\n").unwrap();
    fs::write(repo.join(".gitmodules"), "[submodule \"t\"]\n\tpath = t\n").unwrap();
    fs::write(repo.join("secret.txt"), "v1-secret-payload\n").unwrap();
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "v1 plaintext"]);
    run_git(&repo, &["tag", "v1"]);

    run_git(&repo, &["checkout", "-b", "feature"]);
    fs::write(repo.join("branch.txt"), "branch-secret-payload\n").unwrap();
    run_git(&repo, &["add", "branch.txt"]);
    run_git(&repo, &["commit", "-m", "feature plaintext"]);

    run_git(&repo, &["checkout", "main"]);
    fs::write(repo.join("secret.txt"), "v2-secret-payload\n").unwrap();
    run_git(&repo, &["add", "secret.txt"]);
    run_git(&repo, &["commit", "-m", "v2 plaintext"]);

    // Rewrite full history using ONLY alice.pub (no passphrase env var!)
    let rw = run_sgit(
        &repo,
        &["encrypt-history", "--pubkey", pubkey.to_str().unwrap()],
        &[],
    );
    assert!(
        rw.status.success(),
        "encrypt-history failed: {}",
        String::from_utf8_lossy(&rw.stderr)
    );

    // Every reachable commit across all branches & tags MUST pass verify --all-refs
    let verify = run_sgit(&repo, &["verify", "--all-refs"], &[]);
    assert!(
        verify.status.success(),
        "verify --all-refs failed: {}",
        String::from_utf8_lossy(&verify.stderr)
    );

    // Raw blobs in git object store must contain NO plaintext on encrypted paths
    for spec in ["main:secret.txt", "v1:secret.txt", "feature:branch.txt"] {
        let blob = Command::new("git")
            .current_dir(&repo)
            .args(["show", spec])
            .output()
            .unwrap();
        assert!(blob.status.success(), "git show {spec} failed");
        assert!(is_encrypted(&blob.stdout), "{spec} must be encrypted");
        let s = String::from_utf8_lossy(&blob.stdout);
        assert!(!s.contains("secret-payload"), "{spec} leaked plaintext");
    }

    // CI workflow & .gitmodules must stay plaintext
    for spec in ["main:.github/workflows/ci.yml", "main:.gitmodules", "v1:.github/workflows/ci.yml"] {
        let blob = Command::new("git")
            .current_dir(&repo)
            .args(["show", spec])
            .output()
            .unwrap();
        assert!(blob.status.success());
        assert!(!is_encrypted(&blob.stdout), "{spec} must remain plaintext");
    }

    // Unlocking with alice.json must decrypt HEAD, v1, and feature byte-for-byte
    let unlock = run_sgit(
        &repo,
        &["unlock", "--identity", key.to_str().unwrap()],
        &[("SECRET_GIT_PASSPHRASE", "alice-pw")],
    );
    assert!(
        unlock.status.success(),
        "unlock failed: {}",
        String::from_utf8_lossy(&unlock.stderr)
    );
    assert_eq!(
        fs::read_to_string(repo.join("secret.txt")).unwrap(),
        "v2-secret-payload\n"
    );

    run_git(&repo, &["checkout", "v1"]);
    assert_eq!(
        fs::read_to_string(repo.join("secret.txt")).unwrap(),
        "v1-secret-payload\n"
    );

    run_git(&repo, &["checkout", "feature"]);
    assert_eq!(
        fs::read_to_string(repo.join("branch.txt")).unwrap(),
        "branch-secret-payload\n"
    );
}
