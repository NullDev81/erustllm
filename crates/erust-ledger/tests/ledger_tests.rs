use std::fs;

use erust_ledger::{GENESIS_PREV_HASH, Ledger, LedgerError, LedgerEvent, NewLedgerEntry};
use tempfile::TempDir;

fn append_sample_entries(ledger: &Ledger) {
    let e1 = ledger
        .append(NewLedgerEntry {
            tx_id: None,
            event: LedgerEvent::Init,
            pre_tree_hash: None,
            post_tree_hash: None,
            summary: "init workspace".to_owned(),
        })
        .unwrap();
    assert_eq!(e1.seq, 1);
    assert_eq!(e1.prev_hash, GENESIS_PREV_HASH);

    let e2 = ledger
        .append(NewLedgerEntry {
            tx_id: Some("tx-1".to_owned()),
            event: LedgerEvent::Snapshot,
            pre_tree_hash: None,
            post_tree_hash: Some("a".repeat(64)),
            summary: "first snapshot".to_owned(),
        })
        .unwrap();
    assert_eq!(e2.seq, 2);
    assert_eq!(e2.prev_hash, e1.entry_hash);

    let e3 = ledger
        .append(NewLedgerEntry {
            tx_id: Some("tx-2".to_owned()),
            event: LedgerEvent::TxCommit,
            pre_tree_hash: Some("a".repeat(64)),
            post_tree_hash: Some("b".repeat(64)),
            summary: "commit change".to_owned(),
        })
        .unwrap();
    assert_eq!(e3.seq, 3);
    assert_eq!(e3.prev_hash, e2.entry_hash);
}

#[test]
fn valid_chain_verifies_successfully() {
    let dir = TempDir::new().unwrap();
    let ledger = Ledger::open(dir.path());
    append_sample_entries(&ledger);

    let report = ledger.verify().unwrap();
    assert_eq!(report.entries_verified, 3);
    assert_eq!(report.head_seq, Some(3));
    assert!(report.head_hash.is_some());
}

#[test]
fn detects_single_byte_modification_in_middle_entry() {
    let dir = TempDir::new().unwrap();
    let ledger = Ledger::open(dir.path());
    append_sample_entries(&ledger);

    let content = fs::read_to_string(ledger.path()).unwrap();
    let mut lines: Vec<String> = content.lines().map(ToOwned::to_owned).collect();
    lines[1] = lines[1].replace("first snapshot", "First snapshot");
    fs::write(ledger.path(), format!("{}\n", lines.join("\n"))).unwrap();

    let err = ledger.verify().unwrap_err();
    match err {
        LedgerError::EntryHashMismatch { line, seq, .. } => {
            assert_eq!(line, 2);
            assert_eq!(seq, 2);
        }
        other => panic!("expected EntryHashMismatch on line 2, got {other:?}"),
    }
}

#[test]
fn detects_deleted_line() {
    let dir = TempDir::new().unwrap();
    let ledger = Ledger::open(dir.path());
    append_sample_entries(&ledger);

    let content = fs::read_to_string(ledger.path()).unwrap();
    let mut lines: Vec<String> = content.lines().map(ToOwned::to_owned).collect();
    lines.remove(1);
    fs::write(ledger.path(), format!("{}\n", lines.join("\n"))).unwrap();

    let err = ledger.verify().unwrap_err();
    match err {
        LedgerError::SequenceMismatch {
            line,
            expected,
            actual,
        } => {
            assert_eq!(line, 2);
            assert_eq!(expected, 2);
            assert_eq!(actual, 3);
        }
        other => panic!("expected SequenceMismatch on line 2, got {other:?}"),
    }
}

#[test]
fn detects_reordered_lines() {
    let dir = TempDir::new().unwrap();
    let ledger = Ledger::open(dir.path());
    append_sample_entries(&ledger);

    let content = fs::read_to_string(ledger.path()).unwrap();
    let mut lines: Vec<String> = content.lines().map(ToOwned::to_owned).collect();
    lines.swap(1, 2);
    fs::write(ledger.path(), format!("{}\n", lines.join("\n"))).unwrap();

    let err = ledger.verify().unwrap_err();
    match err {
        LedgerError::SequenceMismatch {
            line,
            expected,
            actual,
        } => {
            assert_eq!(line, 2);
            assert_eq!(expected, 2);
            assert_eq!(actual, 3);
        }
        other => panic!("expected SequenceMismatch on line 2, got {other:?}"),
    }
}

#[test]
fn detects_invalid_utf8_on_exact_line() {
    let dir = TempDir::new().unwrap();
    let ledger = Ledger::open(dir.path());
    append_sample_entries(&ledger);

    let mut bytes = fs::read(ledger.path()).unwrap();
    let first_nl = bytes.iter().position(|&b| b == b'\n').unwrap();
    let second_nl = bytes[first_nl + 1..]
        .iter()
        .position(|&b| b == b'\n')
        .unwrap()
        + first_nl
        + 1;
    // Flip a byte inside line 2 into an invalid UTF-8 lead byte.
    let target = second_nl - 5;
    bytes[target] = 0xFF;
    fs::write(ledger.path(), bytes).unwrap();

    let err = ledger.verify().unwrap_err();
    match err {
        LedgerError::InvalidUtf8 { line, .. } => assert_eq!(line, 2),
        other => panic!("expected InvalidUtf8 on line 2, got {other:?}"),
    }
}
