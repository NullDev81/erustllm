use std::fs;

use erust_cas::{CasError, CasStore, TreeDiff, diff_manifests};
use tempfile::TempDir;

#[test]
fn init_is_idempotent() {
    let dir = TempDir::new().unwrap();
    let store1 = CasStore::init(dir.path()).unwrap();
    let store2 = CasStore::init(dir.path()).unwrap();

    assert!(store1.erust_dir().is_dir());
    assert!(store1.objects_dir().is_dir());
    assert!(store1.manifests_dir().is_dir());
    assert_eq!(store1.erust_dir(), store2.erust_dir());
}

#[test]
fn put_and_get_blob_round_trip_and_dedup() {
    let dir = TempDir::new().unwrap();
    let store = CasStore::init(dir.path()).unwrap();

    let payload = b"hello transactional world";
    let first = store.put_blob_tracked(payload).unwrap();
    let second = store.put_blob_tracked(payload).unwrap();

    assert!(first.created);
    assert!(!second.created);
    assert_eq!(first.hash, second.hash);
    assert_eq!(store.put_blob(payload).unwrap(), first.hash);

    let loaded = store.get_blob(&first.hash).unwrap();
    assert_eq!(loaded, payload);

    let obj_path = store.object_path(&first.hash).unwrap();
    assert!(obj_path.exists());
    let expected_suffix = std::path::Path::new(".erust")
        .join("objects")
        .join(&first.hash[..2])
        .join(&first.hash);
    assert!(obj_path.ends_with(expected_suffix));
}

#[test]
fn get_blob_detects_silent_corruption() {
    let dir = TempDir::new().unwrap();
    let store = CasStore::init(dir.path()).unwrap();

    let payload = b"integrity protected bytes";
    let hash = store.put_blob(payload).unwrap();
    let obj_path = store.object_path(&hash).unwrap();

    let mut corrupted = fs::read(&obj_path).unwrap();
    corrupted[0] ^= 0xFF;
    fs::write(&obj_path, corrupted).unwrap();

    let err = store.get_blob(&hash).unwrap_err();
    match err {
        CasError::BlobCorrupted { expected, actual } => {
            assert_eq!(expected, hash);
            assert_ne!(actual, hash);
        }
        other => panic!("expected BlobCorrupted, got {other:?}"),
    }
}

#[test]
fn rejects_invalid_hashes() {
    let dir = TempDir::new().unwrap();
    let store = CasStore::init(dir.path()).unwrap();

    assert!(matches!(
        store.get_blob("../secret"),
        Err(CasError::InvalidHash { .. })
    ));
    assert!(matches!(
        store.get_blob(&"A".repeat(64)),
        Err(CasError::InvalidHash { .. })
    ));
}

#[test]
fn deterministic_snapshot_and_zero_new_blobs_on_repeat() {
    let dir = TempDir::new().unwrap();
    let store = CasStore::init(dir.path()).unwrap();

    fs::create_dir_all(dir.path().join("src/nested")).unwrap();
    fs::create_dir_all(dir.path().join(".git/objects")).unwrap();
    fs::write(dir.path().join(".gitignore"), "ignored.txt\nbuild/\n").unwrap();
    fs::write(dir.path().join("README.md"), "# Erust\n").unwrap();
    fs::write(dir.path().join("src/main.rs"), "fn main() {}\n").unwrap();
    fs::write(dir.path().join("src/nested/mod.rs"), "pub fn ok() {}\n").unwrap();
    fs::write(dir.path().join("ignored.txt"), "should not appear").unwrap();
    fs::create_dir_all(dir.path().join("build")).unwrap();
    fs::write(dir.path().join("build/out.bin"), b"ignored").unwrap();
    fs::write(dir.path().join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(dir.path().join(".git/objects/fake"), b"git data").unwrap();

    let snap1 = store.snapshot_dir_with_stats(dir.path()).unwrap();
    assert_eq!(snap1.new_blobs, 4); // .gitignore, README.md, src/main.rs, src/nested/mod.rs
    assert_eq!(snap1.deduplicated_blobs, 0);

    let paths: Vec<&str> = snap1
        .manifest
        .entries
        .iter()
        .map(|e| e.path.as_str())
        .collect();
    assert_eq!(
        paths,
        vec![
            ".gitignore",
            "README.md",
            "src/main.rs",
            "src/nested/mod.rs"
        ]
    );
    assert!(paths.iter().all(|p| !p.contains('\\')));

    let manifest_file = store.manifest_path(&snap1.manifest.tree_hash).unwrap();
    assert!(manifest_file.exists());

    let loaded_manifest = store.get_manifest(&snap1.manifest.tree_hash).unwrap();
    assert_eq!(loaded_manifest, snap1.manifest);

    let snap2 = store.snapshot_dir_with_stats(dir.path()).unwrap();
    assert_eq!(snap2.manifest.tree_hash, snap1.manifest.tree_hash);
    assert_eq!(snap2.manifest.entries, snap1.manifest.entries);
    assert_eq!(snap2.new_blobs, 0);
    assert_eq!(snap2.deduplicated_blobs, 4);
}

#[test]
fn diff_manifests_reports_sorted_changes() {
    let dir = TempDir::new().unwrap();
    let store = CasStore::init(dir.path()).unwrap();

    fs::write(dir.path().join("a.txt"), "alpha").unwrap();
    fs::write(dir.path().join("b.txt"), "beta").unwrap();
    fs::write(dir.path().join("c.txt"), "gamma").unwrap();
    let base = store.snapshot_dir(dir.path()).unwrap();

    fs::remove_file(dir.path().join("a.txt")).unwrap();
    fs::write(dir.path().join("b.txt"), "BETA-MODIFIED").unwrap();
    fs::write(dir.path().join("z.txt"), "zeta").unwrap();
    fs::write(dir.path().join("d.txt"), "delta").unwrap();
    let target = store.snapshot_dir(dir.path()).unwrap();

    let diff = diff_manifests(&base, &target);
    assert_eq!(
        diff,
        TreeDiff {
            added: vec!["d.txt".to_owned(), "z.txt".to_owned()],
            modified: vec!["b.txt".to_owned()],
            deleted: vec!["a.txt".to_owned()],
        }
    );
}

#[test]
fn rejects_symlink_escaping_snapshot_root() {
    let outside = TempDir::new().unwrap();
    let outside_file = outside.path().join("secret.txt");
    fs::write(&outside_file, "top secret").unwrap();

    let workspace = TempDir::new().unwrap();
    let store = CasStore::init(workspace.path()).unwrap();
    let link_path = workspace.path().join("escape_link");

    let created = create_escaping_link(&outside_file, outside.path(), &link_path);
    if !created {
        return;
    }

    let err = store.snapshot_dir(workspace.path()).unwrap_err();
    assert!(
        matches!(err, CasError::SymlinkEscape { .. }),
        "expected SymlinkEscape, got {err:?}"
    );
}

#[cfg(unix)]
fn create_escaping_link(
    outside_file: &std::path::Path,
    _outside_dir: &std::path::Path,
    link: &std::path::Path,
) -> bool {
    std::os::unix::fs::symlink(outside_file, link).expect("unix symlink creation failed");
    true
}

#[cfg(windows)]
fn create_escaping_link(
    outside_file: &std::path::Path,
    outside_dir: &std::path::Path,
    link: &std::path::Path,
) -> bool {
    if std::os::windows::fs::symlink_file(outside_file, link).is_ok() {
        return true;
    }

    // Fallback to a directory junction, which works without Developer Mode or admin rights on Windows.
    let status = std::process::Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            &link.to_string_lossy(),
            &outside_dir.to_string_lossy(),
        ])
        .output();
    matches!(status, Ok(out) if out.status.success())
}
