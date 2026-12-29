use std::fs;
use std::path::Path;

use erust_cas::CasStore;
use erust_ledger::{Ledger, LedgerEvent, NewLedgerEntry};
use erust_stage::{
    FileChangeKind, StageError, TxStatus, active_tx, load_tx_meta, stage_dir, tx_abort, tx_begin,
    tx_commit, tx_diff,
};
use tempfile::TempDir;

fn init_workspace(dir: &Path) -> CasStore {
    let store = CasStore::init(dir).unwrap();
    let ledger = Ledger::open(dir);
    ledger
        .append(NewLedgerEntry {
            tx_id: None,
            event: LedgerEvent::Init,
            pre_tree_hash: None,
            post_tree_hash: None,
            summary: "init test workspace".to_owned(),
        })
        .unwrap();
    store
}

#[test]
fn full_lifecycle_begin_diff_commit_and_ledger_verify() {
    let dir = TempDir::new().unwrap();
    init_workspace(dir.path());

    fs::write(dir.path().join("a.txt"), "line1\nline2\nline3\n").unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(dir.path().join("src/keep.rs"), "pub fn keep() {}\n").unwrap();
    fs::create_dir_all(dir.path().join("old/sub")).unwrap();
    fs::write(dir.path().join("old/sub/remove.txt"), "bye1\nbye2\n").unwrap();
    fs::write(dir.path().join("bin.dat"), [0x01, 0x00, 0x02, 0x03]).unwrap();

    let meta = tx_begin(dir.path(), "refactor files").unwrap();
    assert_eq!(meta.status, TxStatus::Active);
    assert!(meta.post_tree_hash.is_none());

    // Only one open transaction allowed at a time.
    let second = tx_begin(dir.path(), "second tx").unwrap_err();
    assert!(
        matches!(second, StageError::TransactionAlreadyActive { ref tx_id } if tx_id == &meta.tx_id),
        "expected TransactionAlreadyActive, got {second:?}"
    );

    let stage = stage_dir(dir.path(), &meta.tx_id).unwrap();
    fs::write(stage.join("a.txt"), "line1\nLINE2\nline3\nline4\n").unwrap();
    fs::write(
        stage.join("src/new.rs"),
        "pub fn added() {}\npub fn two() {}\n",
    )
    .unwrap();
    fs::remove_file(stage.join("old/sub/remove.txt")).unwrap();
    fs::write(stage.join("bin.dat"), [0x01, 0x00, 0x09, 0x08, 0x07]).unwrap();

    let diff = tx_diff(dir.path(), &meta.tx_id).unwrap();
    assert_eq!(diff.added, vec!["src/new.rs"]);
    assert_eq!(diff.modified, vec!["a.txt", "bin.dat"]);
    assert_eq!(diff.deleted, vec!["old/sub/remove.txt"]);
    // a.txt: +2 -1; src/new.rs: +2 -0; old/sub/remove.txt: +0 -2; bin.dat: binary (0/0)
    assert_eq!(diff.total_lines_added, 4);
    assert_eq!(diff.total_lines_deleted, 3);

    let a_diff = diff.files.iter().find(|f| f.path == "a.txt").unwrap();
    assert_eq!(a_diff.kind, FileChangeKind::Modified);
    assert!(!a_diff.is_binary);
    assert_eq!(a_diff.lines_added, 2);
    assert_eq!(a_diff.lines_deleted, 1);
    let unified = a_diff.unified_diff.as_deref().unwrap();
    assert!(unified.contains("--- a/a.txt"));
    assert!(unified.contains("+++ b/a.txt"));
    assert!(unified.contains("-line2"));
    assert!(unified.contains("+LINE2"));
    assert!(unified.contains("+line4"));

    let bin_diff = diff.files.iter().find(|f| f.path == "bin.dat").unwrap();
    assert!(bin_diff.is_binary);
    assert_eq!(bin_diff.lines_added, 0);
    assert_eq!(bin_diff.lines_deleted, 0);
    assert!(bin_diff.unified_diff.is_none());

    let report = tx_commit(dir.path(), &meta.tx_id, false).unwrap();
    assert_eq!(report.meta.status, TxStatus::Committed);
    assert_eq!(
        report.meta.post_tree_hash.as_deref(),
        Some(diff.stage_tree_hash.as_str())
    );
    assert_eq!(report.added, vec!["src/new.rs"]);
    assert_eq!(report.modified, vec!["a.txt", "bin.dat"]);
    assert_eq!(report.deleted, vec!["old/sub/remove.txt"]);

    // Live workspace matches committed state and empty parent dirs are pruned.
    assert_eq!(
        fs::read_to_string(dir.path().join("a.txt")).unwrap(),
        "line1\nLINE2\nline3\nline4\n"
    );
    assert_eq!(
        fs::read_to_string(dir.path().join("src/new.rs")).unwrap(),
        "pub fn added() {}\npub fn two() {}\n"
    );
    assert_eq!(
        fs::read(dir.path().join("bin.dat")).unwrap(),
        vec![0x01, 0x00, 0x09, 0x08, 0x07]
    );
    assert!(!dir.path().join("old/sub/remove.txt").exists());
    assert!(!dir.path().join("old/sub").exists());
    assert!(!dir.path().join("old").exists());
    assert!(dir.path().join("src/keep.rs").exists());

    // Stage directory removed, meta.json retained.
    assert!(!stage.exists());
    assert_eq!(
        load_tx_meta(dir.path(), &meta.tx_id).unwrap().status,
        TxStatus::Committed
    );
    assert!(active_tx(dir.path()).unwrap().is_none());

    // Ledger chain verifies cleanly.
    let verified = Ledger::open(dir.path()).verify().unwrap();
    assert_eq!(verified.entries_verified, 3); // Init, TxBegin, TxCommit
}

#[test]
fn abort_discards_stage_and_leaves_live_workspace_identical() {
    let dir = TempDir::new().unwrap();
    let store = init_workspace(dir.path());

    fs::write(dir.path().join("important.txt"), "original bytes\n").unwrap();
    fs::write(dir.path().join("keep.txt"), "untouched\n").unwrap();

    let meta = tx_begin(dir.path(), "risky change").unwrap();
    let stage = stage_dir(dir.path(), &meta.tx_id).unwrap();

    fs::write(stage.join("important.txt"), "corrupted!").unwrap();
    fs::remove_file(stage.join("keep.txt")).unwrap();
    fs::write(stage.join("junk.txt"), "temp garbage").unwrap();

    let aborted = tx_abort(dir.path(), &meta.tx_id).unwrap();
    assert_eq!(aborted.status, TxStatus::Aborted);
    assert!(!stage.exists());
    assert!(active_tx(dir.path()).unwrap().is_none());

    let after_manifest = store.snapshot_dir(dir.path()).unwrap();
    assert_eq!(after_manifest.tree_hash, meta.pre_tree_hash);
    assert_eq!(
        fs::read_to_string(dir.path().join("important.txt")).unwrap(),
        "original bytes\n"
    );
    assert_eq!(
        fs::read_to_string(dir.path().join("keep.txt")).unwrap(),
        "untouched\n"
    );
    assert!(!dir.path().join("junk.txt").exists());

    let entries = Ledger::open(dir.path()).read_all().unwrap();
    assert_eq!(entries.last().unwrap().event, LedgerEvent::TxAbort);
    Ledger::open(dir.path()).verify().unwrap();
}

#[test]
fn occ_conflict_protects_live_workspace_and_preserves_stage() {
    let dir = TempDir::new().unwrap();
    init_workspace(dir.path());

    fs::write(dir.path().join("shared.txt"), "v1\n").unwrap();

    let meta = tx_begin(dir.path(), "concurrent edit").unwrap();
    let stage = stage_dir(dir.path(), &meta.tx_id).unwrap();

    // Agent edits stage; user edits live workspace concurrently.
    fs::write(stage.join("shared.txt"), "staged v2\n").unwrap();
    fs::write(dir.path().join("shared.txt"), "live user edit\n").unwrap();
    fs::write(dir.path().join("live_only.txt"), "keep me\n").unwrap();

    let err = tx_commit(dir.path(), &meta.tx_id, false).unwrap_err();
    match err {
        StageError::WorkspaceConflict(conflict) => {
            assert_eq!(conflict.tx_id, meta.tx_id);
            assert!(conflict.changed_files.contains(&"shared.txt".to_owned()));
            assert!(conflict.changed_files.contains(&"live_only.txt".to_owned()));
        }
        other => panic!("expected WorkspaceConflict, got {other:?}"),
    }

    // Live edits and stage contents are both preserved intact.
    assert_eq!(
        fs::read_to_string(dir.path().join("shared.txt")).unwrap(),
        "live user edit\n"
    );
    assert_eq!(
        fs::read_to_string(dir.path().join("live_only.txt")).unwrap(),
        "keep me\n"
    );
    assert!(stage.exists());
    assert_eq!(
        fs::read_to_string(stage.join("shared.txt")).unwrap(),
        "staged v2\n"
    );
    assert_eq!(
        load_tx_meta(dir.path(), &meta.tx_id).unwrap().status,
        TxStatus::Active
    );

    // Force commit applies staged delta and preserves unrelated live file.
    let report = tx_commit(dir.path(), &meta.tx_id, true).unwrap();
    assert_eq!(report.meta.status, TxStatus::Committed);
    assert_eq!(
        fs::read_to_string(dir.path().join("shared.txt")).unwrap(),
        "staged v2\n"
    );
    assert_eq!(
        fs::read_to_string(dir.path().join("live_only.txt")).unwrap(),
        "keep me\n"
    );
}

#[test]
fn path_safety_excludes_git_erust_and_gitignored_artifacts() {
    let dir = TempDir::new().unwrap();
    init_workspace(dir.path());

    fs::write(dir.path().join(".gitignore"), "target/\nnode_modules/\n").unwrap();
    fs::create_dir_all(dir.path().join(".git/objects")).unwrap();
    fs::write(dir.path().join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::create_dir_all(dir.path().join("target/debug")).unwrap();
    fs::write(dir.path().join("target/debug/bin"), b"ignored").unwrap();
    fs::create_dir_all(dir.path().join("node_modules/pkg")).unwrap();
    fs::write(dir.path().join("node_modules/pkg/index.js"), "ignored").unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(dir.path().join("src/main.rs"), "fn main() {}\n").unwrap();

    let meta = tx_begin(dir.path(), "safety check").unwrap();
    let stage = stage_dir(dir.path(), &meta.tx_id).unwrap();

    assert!(stage.join("src/main.rs").is_file());
    assert!(stage.join(".gitignore").is_file());
    assert!(!stage.join(".git").exists());
    assert!(!stage.join(".erust").exists());
    assert!(!stage.join("target").exists());
    assert!(!stage.join("node_modules").exists());

    // Even if an agent manually creates .git/.erust inside stage/, commit must ignore them.
    fs::create_dir_all(stage.join(".git")).unwrap();
    fs::write(stage.join(".git/HEAD"), "EVIL").unwrap();
    fs::create_dir_all(stage.join(".erust")).unwrap();
    fs::write(stage.join(".erust/injected"), "EVIL").unwrap();
    fs::write(
        stage.join("src/main.rs"),
        "fn main() { println!(\"ok\"); }\n",
    )
    .unwrap();

    tx_commit(dir.path(), &meta.tx_id, false).unwrap();

    assert_eq!(
        fs::read_to_string(dir.path().join(".git/HEAD")).unwrap(),
        "ref: refs/heads/main\n"
    );
    assert!(!dir.path().join(".erust/injected").exists());
    assert_eq!(
        fs::read_to_string(dir.path().join("src/main.rs")).unwrap(),
        "fn main() { println!(\"ok\"); }\n"
    );
}
