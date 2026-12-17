//! End-to-end tests executing the compiled `dvalind` binary for `import-git` and `mirror-git`.

use std::collections::BTreeSet;
use std::error::Error;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::process::Command;

use dvalin_cas::{LocalCasConfig, LocalNvmeCas};
use dvalin_core::{
    BlobId, CanonicalPath, CasStore, ChangesetId, EntryKind, FileMode, MetadataStore, ObjectId,
    RefName, RepoId, TreeId,
};
use dvalin_store::{SqliteMetadataStore, SqliteStoreConfig};
use serde_json::Value;
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn Error>>;

fn run_git(repo: &Path, args: &[&str]) -> Result<String, Box<dyn Error>> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()?;
    if !out.status.success() {
        return Err(format!(
            "git {:?} failed (status {:?}): {}",
            args,
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

fn init_git_repo(repo: &Path) -> Result<(), Box<dyn Error>> {
    fs::create_dir_all(repo)?;
    run_git(repo, &["init", "-b", "main"])?;
    run_git(repo, &["config", "user.name", "Alice Dev"])?;
    run_git(repo, &["config", "user.email", "alice@example.org"])?;
    Ok(())
}

fn set_exec(path: &Path) -> Result<(), Box<dyn Error>> {
    let mut perms = fs::metadata(path)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(path, perms)?;
    Ok(())
}

fn build_rich_source_repo(repo: &Path) -> Result<(), Box<dyn Error>> {
    init_git_repo(repo)?;

    fs::write(repo.join("README.md"), b"# CLI Bridge Repo\ninitial\n")?;
    fs::create_dir_all(repo.join("bin"))?;
    fs::write(repo.join("bin/run.sh"), b"#!/bin/sh\necho cli-ok\n")?;
    set_exec(&repo.join("bin/run.sh"))?;
    fs::create_dir_all(repo.join("docs with space"))?;
    fs::write(repo.join("docs with space/guide.txt"), b"spaced guide\n")?;
    fs::write(repo.join("drop_me.txt"), b"obsolete\n")?;
    symlink("../README.md", repo.join("bin/readme_link"))?;
    run_git(repo, &["add", "-A"])?;
    run_git(repo, &["commit", "-m", "c1: initial rich tree"])?;

    run_git(repo, &["checkout", "-b", "feat"])?;
    fs::write(repo.join("feat.txt"), b"feature file\n")?;
    run_git(repo, &["add", "feat.txt"])?;
    run_git(repo, &["commit", "-m", "c2: feature branch"])?;

    run_git(repo, &["checkout", "main"])?;
    fs::write(repo.join("README.md"), b"# CLI Bridge Repo\nupdated\n")?;
    fs::remove_file(repo.join("drop_me.txt"))?;
    fs::write(repo.join("bin/data.bin"), b"\x00\x01\xfe\xff")?;
    run_git(repo, &["add", "-A"])?;
    run_git(
        repo,
        &["commit", "-m", "c3: edit readme, delete drop_me, add bin"],
    )?;
    run_git(repo, &["merge", "--no-ff", "feat", "-m", "c4: merge feat"])?;

    Ok(())
}

fn build_submodule_repo(root: &Path) -> Result<(std::path::PathBuf, String), Box<dyn Error>> {
    let sub_repo = root.join("sub");
    init_git_repo(&sub_repo)?;
    fs::write(sub_repo.join("lib.txt"), b"sub library\n")?;
    run_git(&sub_repo, &["add", "lib.txt"])?;
    run_git(&sub_repo, &["commit", "-m", "sub commit"])?;
    let sub_oid = run_git(&sub_repo, &["rev-parse", "HEAD"])?;

    let parent_repo = root.join("parent");
    init_git_repo(&parent_repo)?;
    fs::write(parent_repo.join("README.md"), b"parent readme\n")?;
    let cacheinfo = format!("160000,{sub_oid},vendor/mod_a");
    run_git(
        &parent_repo,
        &["update-index", "--add", "--cacheinfo", &cacheinfo],
    )?;
    run_git(&parent_repo, &["add", "README.md"])?;
    run_git(&parent_repo, &["commit", "-m", "parent with submodule"])?;
    Ok((parent_repo, sub_oid))
}

fn collect_relative_tree(root: &Path) -> Result<Vec<(String, String)>, Box<dyn Error>> {
    fn walk(base: &Path, dir: &Path, out: &mut Vec<(String, String)>) -> TestResult {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            let name = entry.file_name();
            if name == ".git" {
                continue;
            }
            let rel = path
                .strip_prefix(base)?
                .to_str()
                .ok_or("non-UTF-8 path in checkout")?
                .to_owned();
            let meta = fs::symlink_metadata(&path)?;
            if meta.file_type().is_symlink() {
                let target = fs::read_link(&path)?;
                out.push((rel, format!("symlink:{}", target.display())));
            } else if meta.is_dir() {
                walk(base, &path, out)?;
            } else {
                let mode = meta.permissions().mode() & 0o111;
                let bytes = fs::read(&path)?;
                let digest = BlobId::hash_bytes(&bytes).to_hex();
                out.push((rel, format!("file:{mode:#o}:{digest}")));
            }
        }
        Ok(())
    }

    let mut entries = Vec::new();
    walk(root, root, &mut entries)?;
    entries.sort();
    Ok(entries)
}

async fn find_leaf_blob(
    cas: &dyn CasStore,
    root_tree: TreeId,
    target_path: &CanonicalPath,
) -> Result<Option<(FileMode, Vec<u8>)>, Box<dyn Error>> {
    let mut stack = vec![(root_tree, None::<CanonicalPath>)];
    while let Some((tree_id, prefix)) = stack.pop() {
        let tree = cas.get_tree(&tree_id).await?;
        for entry in tree.entries() {
            let path = match &prefix {
                None => CanonicalPath::parse(&entry.name)?,
                Some(parent) => parent.join_segment(&entry.name)?,
            };
            match entry.kind {
                EntryKind::Tree { id } => stack.push((id, Some(path))),
                EntryKind::Blob { id, .. } if &path == target_path => {
                    return Ok(Some((entry.mode, cas.get_blob(&id).await?)));
                }
                EntryKind::Blob { .. } | EntryKind::Symlink { .. } => {}
            }
        }
    }
    Ok(None)
}

fn run_dvalind(args: &[&str]) -> Result<std::process::Output, Box<dyn Error>> {
    let bin = env!("CARGO_BIN_EXE_dvalind");
    Ok(Command::new(bin).args(args).output()?)
}

fn parse_json_stdout(out: &std::process::Output, label: &str) -> Result<Value, Box<dyn Error>> {
    if !out.status.success() {
        return Err(format!(
            "{label} failed (status {:?}): {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    Ok(serde_json::from_slice(&out.stdout)?)
}

async fn assert_imported_sqlite_state(
    data_dir: &Path,
    repo: &RepoId,
    head_hex: &str,
) -> TestResult {
    let cas = LocalNvmeCas::new(LocalCasConfig::new(data_dir.join("cas")))?;
    let store = SqliteMetadataStore::open(SqliteStoreConfig::new(data_dir.join("meta.db"))).await?;
    let head_cs_id = ChangesetId::from_hex(head_hex)?;
    let main_ref = RefName::parse("refs/heads/main")?;
    let ref_rec = store
        .get_ref(repo, &main_ref)
        .await?
        .ok_or("missing refs/heads/main in SQLite")?;
    assert_eq!(ref_rec.target, head_cs_id);

    let head_cs = store
        .get_changeset(repo, &head_cs_id)
        .await?
        .ok_or("missing head changeset")?;
    assert!(
        cas.has_object(&ObjectId::Tree(head_cs.changeset.tree))
            .await?
    );
    assert_eq!(
        store
            .repo_owns_objects(repo, &[ObjectId::Tree(head_cs.changeset.tree)])
            .await?,
        vec![true]
    );

    let audits = store.list_audit_events(Some(repo), None, 50).await?;
    let import_audit = audits
        .iter()
        .find(|ev| ev.action == "admin.git_import")
        .ok_or("missing admin.git_import audit event")?;
    let import_detail: Value = serde_json::from_str(&import_audit.detail_json)?;
    assert_eq!(import_detail["repo"], repo.as_str());
    assert_eq!(import_detail["full_tree"], false);
    assert_eq!(import_detail["commits_imported"], 4);
    assert_eq!(import_detail["head_changeset"], head_hex);
    Ok(())
}

async fn assert_mirror_roundtrip(
    tmp_root: &Path,
    src_repo: &Path,
    data_dir: &Path,
    repo: &RepoId,
    head_hex: &str,
) -> TestResult {
    let data_dir_str = data_dir.to_str().ok_or("non-UTF-8 data_dir")?;
    let mirror_target = tmp_root.join("mirror_target.git");
    let mirror_remote = tmp_root.join("mirror_remote.git");
    let init_remote = Command::new("git")
        .args(["init", "--bare", "-b", "main"])
        .arg(&mirror_remote)
        .output()?;
    assert!(init_remote.status.success());

    let target_str = mirror_target.to_str().ok_or("non-UTF-8 target")?;
    let remote_str = mirror_remote.to_str().ok_or("non-UTF-8 remote")?;
    let mirror_json = parse_json_stdout(
        &run_dvalind(&[
            "mirror-git",
            "--repo",
            repo.as_str(),
            "--target",
            target_str,
            "--remote",
            remote_str,
            "--data-dir",
            data_dir_str,
            "--json",
        ])?,
        "mirror-git",
    )?;
    assert_eq!(mirror_json["commits_exported"], 4);
    assert_eq!(mirror_json["pushed"], true);
    assert!(
        data_dir
            .join(format!("mirrors/{repo}.watermark.json"))
            .is_file()
    );
    assert_eq!(
        mirror_json["watermark"]["last_mirrored_changeset"].as_str(),
        Some(head_hex)
    );

    let idle_json = parse_json_stdout(
        &run_dvalind(&[
            "mirror-git",
            "--repo",
            repo.as_str(),
            "--target",
            target_str,
            "--data-dir",
            data_dir_str,
            "--json",
        ])?,
        "mirror-git idle",
    )?;
    assert_eq!(idle_json["commits_exported"], 0);
    assert_eq!(idle_json["pushed"], false);

    let fresh_clone = tmp_root.join("fresh_clone");
    let clone_out = Command::new("git")
        .args(["clone", "-b", "main"])
        .arg(&mirror_remote)
        .arg(&fresh_clone)
        .output()?;
    assert!(
        clone_out.status.success(),
        "git clone failed: {}",
        String::from_utf8_lossy(&clone_out.stderr)
    );
    assert_eq!(
        collect_relative_tree(&fresh_clone)?,
        collect_relative_tree(src_repo)?
    );

    let reopened =
        SqliteMetadataStore::open(SqliteStoreConfig::new(data_dir.join("meta.db"))).await?;
    let all_audits = reopened.list_audit_events(Some(repo), None, 50).await?;
    let actions: BTreeSet<&str> = all_audits.iter().map(|e| e.action.as_str()).collect();
    assert!(actions.contains("admin.git_import"));
    assert!(actions.contains("admin.git_mirror"));
    Ok(())
}

#[tokio::test]
async fn dvalind_import_git_delta_and_mirror_git_roundtrip_end_to_end() -> TestResult {
    let tmp = TempDir::new()?;
    let src_repo = tmp.path().join("src_git");
    build_rich_source_repo(&src_repo)?;
    let data_dir = tmp.path().join("dvalind_data");
    let data_dir_str = data_dir.to_str().ok_or("non-UTF-8 data_dir")?;
    let src_str = src_repo.to_str().ok_or("non-UTF-8 src_repo")?;

    let import_out = run_dvalind(&[
        "import-git",
        "--repo",
        "cli-roundtrip",
        "--source",
        src_str,
        "--data-dir",
        data_dir_str,
        "--delta",
        "--json",
    ])?;
    let import_json = parse_json_stdout(&import_out, "import-git --delta")?;
    assert_eq!(import_json["repo"], "cli-roundtrip");
    assert_eq!(import_json["full_tree"], false);
    assert_eq!(import_json["commits_imported"], 4);
    assert!(
        import_json["blobs_stored"]
            .as_u64()
            .ok_or("missing blobs_stored")?
            >= 6
    );
    assert!(
        import_json["trees_stored"]
            .as_u64()
            .ok_or("missing trees_stored")?
            >= 4
    );
    let head_hex = import_json["head_changeset"]
        .as_str()
        .ok_or("missing head_changeset")?;
    assert_eq!(
        import_json["imported_refs"]["refs/heads/main"].as_str(),
        Some(head_hex)
    );
    assert!(import_json["imported_refs"]["refs/heads/feat"].is_string());

    let repo = RepoId::parse("cli-roundtrip")?;
    assert_imported_sqlite_state(&data_dir, &repo, head_hex).await?;
    assert_mirror_roundtrip(tmp.path(), &src_repo, &data_dir, &repo, head_hex).await?;

    Ok(())
}

fn assert_refs_and_bounded_flags(tmp_root: &Path, src_str: &str) -> TestResult {
    let comma_dir = tmp_root.join("refs_comma");
    let comma_json = parse_json_stdout(
        &run_dvalind(&[
            "import-git",
            "--repo",
            "refs-comma",
            "--source",
            src_str,
            "--refs",
            "refs/heads/main,refs/heads/feat",
            "--data-dir",
            comma_dir.to_str().ok_or("non-UTF-8 path")?,
            "--json",
        ])?,
        "import-git comma --refs",
    )?;
    assert!(comma_json["imported_refs"]["refs/heads/main"].is_string());
    assert!(comma_json["imported_refs"]["refs/heads/feat"].is_string());

    let repeat_dir = tmp_root.join("refs_repeat");
    let repeat_json = parse_json_stdout(
        &run_dvalind(&[
            "import-git",
            "--repo",
            "refs-comma",
            "--source",
            src_str,
            "--refs",
            "refs/heads/main",
            "--refs",
            "refs/heads/feat",
            "--data-dir",
            repeat_dir.to_str().ok_or("non-UTF-8 path")?,
            "--json",
        ])?,
        "import-git repeatable --refs",
    )?;
    assert_eq!(repeat_json["imported_refs"], comma_json["imported_refs"]);

    let bounded_dir = tmp_root.join("refs_bounded");
    let bounded_json = parse_json_stdout(
        &run_dvalind(&[
            "import-git",
            "--repo",
            "refs-bounded",
            "--source",
            src_str,
            "--refs",
            "refs/heads/main",
            "--max-commits",
            "2",
            "--data-dir",
            bounded_dir.to_str().ok_or("non-UTF-8 path")?,
            "--json",
        ])?,
        "import-git bounded --max-commits",
    )?;
    assert_eq!(bounded_json["commits_imported"], 2);
    assert!(bounded_json["imported_refs"]["refs/heads/main"].is_string());
    assert!(bounded_json["imported_refs"]["refs/heads/feat"].is_null());
    Ok(())
}

#[tokio::test]
async fn dvalind_import_git_full_tree_parity_refs_and_conflict_flags() -> TestResult {
    let tmp = TempDir::new()?;
    let src_repo = tmp.path().join("parity_src");
    build_rich_source_repo(&src_repo)?;
    let src_str = src_repo.to_str().ok_or("non-UTF-8 src_repo")?;

    // Incompatible flags `--delta` + `--full-tree` rejected by CLI parser
    let conflict_out = run_dvalind(&[
        "import-git",
        "--repo",
        "bad-flags",
        "--source",
        src_str,
        "--delta",
        "--full-tree",
    ])?;
    assert!(!conflict_out.status.success());

    // Invalid `--submodules` value rejected
    let invalid_sub = run_dvalind(&[
        "import-git",
        "--repo",
        "bad-sub",
        "--source",
        src_str,
        "--submodules",
        "bogus",
    ])?;
    assert!(!invalid_sub.status.success());

    // Parity between default delta (omitted `--full-tree`) and `--full-tree`
    let d_dir = tmp.path().join("parity_delta");
    let f_dir = tmp.path().join("parity_full");
    let d_json = parse_json_stdout(
        &run_dvalind(&[
            "import-git",
            "--repo",
            "parity",
            "--source",
            src_str,
            "--data-dir",
            d_dir.to_str().ok_or("non-UTF-8 path")?,
            "--json",
        ])?,
        "import-git default delta",
    )?;
    let f_json = parse_json_stdout(
        &run_dvalind(&[
            "import-git",
            "--repo",
            "parity",
            "--source",
            src_str,
            "--data-dir",
            f_dir.to_str().ok_or("non-UTF-8 path")?,
            "--full-tree",
            "--json",
        ])?,
        "import-git --full-tree",
    )?;
    assert_eq!(d_json["full_tree"], false);
    assert_eq!(f_json["full_tree"], true);
    assert_eq!(d_json["head_changeset"], f_json["head_changeset"]);
    assert_eq!(d_json["blobs_stored"], f_json["blobs_stored"]);
    assert_eq!(d_json["commits_imported"], f_json["commits_imported"]);

    assert_refs_and_bounded_flags(tmp.path(), src_str)?;
    Ok(())
}

#[tokio::test]
async fn dvalind_import_git_submodule_policies() -> TestResult {
    let tmp = TempDir::new()?;
    let (sub_repo, sub_oid) = build_submodule_repo(&tmp.path().join("sub_fixture"))?;
    let sub_str = sub_repo.to_str().ok_or("non-UTF-8 sub_repo")?;
    let mod_path = CanonicalPath::parse("vendor/mod_a")?;

    let rej_out = run_dvalind(&[
        "import-git",
        "--repo",
        "sub-rej",
        "--source",
        sub_str,
        "--submodules",
        "reject",
        "--data-dir",
        tmp.path().join("sub_rej").to_str().ok_or("path")?,
    ])?;
    assert!(!rej_out.status.success());
    assert!(String::from_utf8_lossy(&rej_out.stderr).contains("160000"));

    let skip_dir = tmp.path().join("sub_skip");
    let skip_json = parse_json_stdout(
        &run_dvalind(&[
            "import-git",
            "--repo",
            "sub-skip",
            "--source",
            sub_str,
            "--submodules",
            "skip",
            "--data-dir",
            skip_dir.to_str().ok_or("path")?,
            "--json",
        ])?,
        "import-git --submodules skip",
    )?;
    let skip_head = ChangesetId::from_hex(
        skip_json["head_changeset"]
            .as_str()
            .ok_or("missing skip head")?,
    )?;
    let skip_cas = LocalNvmeCas::new(LocalCasConfig::new(skip_dir.join("cas")))?;
    let skip_store =
        SqliteMetadataStore::open(SqliteStoreConfig::new(skip_dir.join("meta.db"))).await?;
    let skip_record = skip_store
        .get_changeset(&RepoId::parse("sub-skip")?, &skip_head)
        .await?
        .ok_or("missing skip changeset")?;
    assert!(
        find_leaf_blob(&skip_cas, skip_record.changeset.tree, &mod_path)
            .await?
            .is_none()
    );

    let mark_dir = tmp.path().join("sub_mark");
    let mark_json = parse_json_stdout(
        &run_dvalind(&[
            "import-git",
            "--repo",
            "sub-mark",
            "--source",
            sub_str,
            "--submodules",
            "record-marker",
            "--data-dir",
            mark_dir.to_str().ok_or("path")?,
            "--json",
        ])?,
        "import-git --submodules record-marker",
    )?;
    let mark_head = ChangesetId::from_hex(
        mark_json["head_changeset"]
            .as_str()
            .ok_or("missing marker head")?,
    )?;
    let mark_cas = LocalNvmeCas::new(LocalCasConfig::new(mark_dir.join("cas")))?;
    let mark_store =
        SqliteMetadataStore::open(SqliteStoreConfig::new(mark_dir.join("meta.db"))).await?;
    let mark_record = mark_store
        .get_changeset(&RepoId::parse("sub-mark")?, &mark_head)
        .await?
        .ok_or("missing marker changeset")?;
    let (mode, bytes) = find_leaf_blob(&mark_cas, mark_record.changeset.tree, &mod_path)
        .await?
        .ok_or("missing submodule marker blob")?;
    assert_eq!(mode, FileMode::Regular);
    assert_eq!(bytes, format!("submodule-commit:{sub_oid}\n").into_bytes());

    Ok(())
}
