use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Instant;

use erust_ledger::{Ledger, LedgerEvent, NewLedgerEntry};
use tempfile::TempDir;

const FILE_COUNT: usize = 1000;
const DIR_COUNT: usize = 20;
const FILE_SIZE_BYTES: usize = 50 * 1024; // 1,000 * 50 KiB = ~50 MiB
const LEDGER_ENTRIES: usize = 2000;

fn erust_cmd(dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_erust"));
    cmd.current_dir(dir);
    cmd
}

fn dir_size_bytes(path: &Path) -> u64 {
    let mut total = 0u64;
    let Ok(entries) = fs::read_dir(path) else {
        return 0;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            total += dir_size_bytes(&p);
        } else if let Ok(meta) = p.metadata() {
            total += meta.len();
        }
    }
    total
}

fn generate_synthetic_file(index: usize) -> Vec<u8> {
    let mut buf = Vec::with_capacity(FILE_SIZE_BYTES);
    let header = format!("// synthetic file {index:04}\n");
    buf.extend_from_slice(header.as_bytes());
    let mut state = (index as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xA5A5_5A5A_1234_5678;
    let mut line_no = 0usize;
    while buf.len() < FILE_SIZE_BYTES {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let line = format!("pub const V_{index:04}_{line_no:04}: u64 = 0x{state:016x};\n");
        let remaining = FILE_SIZE_BYTES - buf.len();
        let bytes = line.as_bytes();
        buf.extend_from_slice(&bytes[..bytes.len().min(remaining)]);
        line_no += 1;
    }
    buf
}

fn probe_reflink_support(dir: &Path) -> &'static str {
    let src = dir.join(".reflink_probe_src");
    let dst = dir.join(".reflink_probe_dst");
    let _ = fs::write(&src, b"probe");
    let result = reflink_copy::reflink(&src, &dst);
    let _ = fs::remove_file(&src);
    let _ = fs::remove_file(&dst);
    match result {
        Ok(()) => "CoW reflink supported (used by reflink_or_copy)",
        Err(_) => "CoW reflink unavailable (copy fallback used)",
    }
}

#[test]
#[ignore]
fn bench_synthetic_workspace() {
    let bin_path = Path::new(env!("CARGO_BIN_EXE_erust"));
    let bin_bytes = fs::metadata(bin_path).unwrap().len();
    println!("=== ErustLLM Synthetic Benchmark ===");
    println!(
        "binary_path: {} ({} bytes / {:.2} MiB)",
        bin_path.display(),
        bin_bytes,
        bin_bytes as f64 / (1024.0 * 1024.0)
    );
    println!(
        "os: {} / arch: {}",
        std::env::consts::OS,
        std::env::consts::ARCH
    );

    let dir = TempDir::new().unwrap();
    let reflink_mode = probe_reflink_support(dir.path());
    println!("stage_clone_mode: {reflink_mode}");

    // Generate 1,000 files (~50 MiB total) across 20 directories.
    let gen_start = Instant::now();
    for i in 0..FILE_COUNT {
        let sub = dir.path().join(format!("pkg_{:02}", i % DIR_COUNT));
        fs::create_dir_all(&sub).unwrap();
        let data = generate_synthetic_file(i);
        fs::write(sub.join(format!("mod_{i:04}.rs")), data).unwrap();
    }
    println!(
        "synthetic_workspace: {FILE_COUNT} files, {:.2} MiB (generated in {:.1} ms)",
        (FILE_COUNT * FILE_SIZE_BYTES) as f64 / (1024.0 * 1024.0),
        gen_start.elapsed().as_secs_f64() * 1000.0
    );

    assert!(
        erust_cmd(dir.path())
            .arg("init")
            .output()
            .unwrap()
            .status
            .success()
    );

    // Cold snap
    let objects_dir = dir.path().join(".erust/objects");
    let obj_before_cold = dir_size_bytes(&objects_dir);
    let cold_start = Instant::now();
    let cold_out = erust_cmd(dir.path())
        .args(["snap", "--message", "cold"])
        .output()
        .unwrap();
    let cold_ms = cold_start.elapsed().as_secs_f64() * 1000.0;
    assert!(
        cold_out.status.success(),
        "{}",
        String::from_utf8_lossy(&cold_out.stderr)
    );
    let obj_after_cold = dir_size_bytes(&objects_dir);
    let cold_written = obj_after_cold.saturating_sub(obj_before_cold);
    println!(
        "snap_cold: {:.1} ms | object_bytes_written: {} ({:.2} MiB)",
        cold_ms,
        cold_written,
        cold_written as f64 / (1024.0 * 1024.0)
    );

    // Warm snap
    let warm_start = Instant::now();
    let warm_out = erust_cmd(dir.path())
        .args(["snap", "--message", "warm"])
        .output()
        .unwrap();
    let warm_ms = warm_start.elapsed().as_secs_f64() * 1000.0;
    assert!(
        warm_out.status.success(),
        "{}",
        String::from_utf8_lossy(&warm_out.stderr)
    );
    let obj_after_warm = dir_size_bytes(&objects_dir);
    let warm_written = obj_after_warm.saturating_sub(obj_after_cold);
    let dedup_ratio = if cold_written > 0 {
        100.0 * (1.0 - (warm_written as f64 / cold_written as f64))
    } else {
        100.0
    };
    println!(
        "snap_warm: {:.1} ms | object_bytes_written: {} | dedup_ratio: {:.2}%",
        warm_ms, warm_written, dedup_ratio
    );

    // tx begin
    let begin_start = Instant::now();
    let begin_out = erust_cmd(dir.path())
        .args(["tx", "begin", "-m", "bench delta"])
        .output()
        .unwrap();
    let begin_ms = begin_start.elapsed().as_secs_f64() * 1000.0;
    assert!(
        begin_out.status.success(),
        "{}",
        String::from_utf8_lossy(&begin_out.stderr)
    );
    let stage_path = String::from_utf8(begin_out.stdout)
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix("stage: "))
        .unwrap()
        .to_owned();
    let stage = Path::new(&stage_path);
    println!("tx_begin: {:.1} ms ({reflink_mode})", begin_ms);

    // Apply small delta: modify 5 files, add 2 files, delete 1 file.
    for i in 0..5 {
        let p = stage
            .join(format!("pkg_{:02}", i % DIR_COUNT))
            .join(format!("mod_{i:04}.rs"));
        let mut content = fs::read_to_string(&p).unwrap();
        content.push_str("// bench modification\n");
        fs::write(p, content).unwrap();
    }
    fs::write(stage.join("added_1.rs"), "pub fn one() -> u32 { 1 }\n").unwrap();
    fs::write(stage.join("added_2.rs"), "pub fn two() -> u32 { 2 }\n").unwrap();
    fs::remove_file(stage.join("pkg_09/mod_0009.rs")).unwrap();

    // tx commit (includes policy verification + OCC snapshot + atomic delta apply)
    let commit_start = Instant::now();
    let commit_out = erust_cmd(dir.path())
        .args(["tx", "commit"])
        .output()
        .unwrap();
    let commit_ms = commit_start.elapsed().as_secs_f64() * 1000.0;
    assert!(
        commit_out.status.success(),
        "{}",
        String::from_utf8_lossy(&commit_out.stderr)
    );
    println!(
        "tx_commit (verify+OCC+delta apply, 5M/2A/1D): {:.1} ms",
        commit_ms
    );

    // Ledger verify throughput on 2,000 entries.
    let ledger_dir = TempDir::new().unwrap();
    let ledger = Ledger::open(ledger_dir.path());
    for i in 0..LEDGER_ENTRIES {
        ledger
            .append(NewLedgerEntry {
                tx_id: Some(format!("tx-{i:04}")),
                event: if i == 0 {
                    LedgerEvent::Init
                } else {
                    LedgerEvent::ToolCall
                },
                pre_tree_hash: None,
                post_tree_hash: None,
                summary: format!("bench ledger entry {i}"),
            })
            .unwrap();
    }

    let lib_verify_start = Instant::now();
    let report = ledger.verify().unwrap();
    let lib_verify_secs = lib_verify_start.elapsed().as_secs_f64();
    assert_eq!(report.entries_verified, LEDGER_ENTRIES);
    println!(
        "ledger_verify_lib: {} entries in {:.2} ms ({:.0} entries/sec)",
        LEDGER_ENTRIES,
        lib_verify_secs * 1000.0,
        LEDGER_ENTRIES as f64 / lib_verify_secs
    );

    let cli_verify_start = Instant::now();
    let cli_verify_out = erust_cmd(ledger_dir.path())
        .args(["ledger", "verify"])
        .output()
        .unwrap();
    let cli_verify_secs = cli_verify_start.elapsed().as_secs_f64();
    assert!(
        cli_verify_out.status.success(),
        "{}",
        String::from_utf8_lossy(&cli_verify_out.stderr)
    );
    println!(
        "ledger_verify_cli: {} entries in {:.2} ms ({:.0} entries/sec, includes process startup)",
        LEDGER_ENTRIES,
        cli_verify_secs * 1000.0,
        LEDGER_ENTRIES as f64 / cli_verify_secs
    );

    println!(
        "memory_note: Peak RSS/heap are NOT sampled in-process by this harness; warm timings reflect OS page cache hits after cold snapshot/generation. Heap allocations scale with manifest/diff size rather than holding all 50 MiB of blobs simultaneously."
    );
}

#[test]
#[ignore]
fn bench_profile_phases() {
    use erust_cas::{CasStore, diff_manifests};
    use erust_policy::verify_tx;
    use erust_stage::{stage_dir, tx_begin};

    let dir = TempDir::new().unwrap();
    for i in 0..FILE_COUNT {
        let sub = dir.path().join(format!("pkg_{:02}", i % DIR_COUNT));
        fs::create_dir_all(&sub).unwrap();
        fs::write(
            sub.join(format!("mod_{i:04}.rs")),
            generate_synthetic_file(i),
        )
        .unwrap();
    }

    assert!(
        erust_cmd(dir.path())
            .arg("init")
            .output()
            .unwrap()
            .status
            .success()
    );
    let store = CasStore::open(dir.path()).unwrap();

    let t = Instant::now();
    let pre = store.snapshot_dir(dir.path()).unwrap();
    println!(
        "PHASE cold_snap_lib: {:.1} ms",
        t.elapsed().as_secs_f64() * 1000.0
    );

    let t = Instant::now();
    let warm = store.snapshot_dir(dir.path()).unwrap();
    assert_eq!(pre.tree_hash, warm.tree_hash);
    println!(
        "PHASE warm_snap_lib: {:.1} ms",
        t.elapsed().as_secs_f64() * 1000.0
    );

    let t = Instant::now();
    let meta = tx_begin(dir.path(), "profile").unwrap();
    println!(
        "PHASE tx_begin_lib: {:.1} ms",
        t.elapsed().as_secs_f64() * 1000.0
    );
    let stage = stage_dir(dir.path(), &meta.tx_id).unwrap();

    for i in 0..5 {
        let p = stage
            .join(format!("pkg_{:02}", i % DIR_COUNT))
            .join(format!("mod_{i:04}.rs"));
        let mut content = fs::read_to_string(&p).unwrap();
        content.push_str("// bench modification\n");
        fs::write(p, content).unwrap();
    }
    fs::write(stage.join("added_1.rs"), "pub fn one() -> u32 { 1 }\n").unwrap();
    fs::write(stage.join("added_2.rs"), "pub fn two() -> u32 { 2 }\n").unwrap();
    fs::remove_file(stage.join("pkg_09/mod_0009.rs")).unwrap();

    let t = Instant::now();
    let d = erust_stage::tx_diff(dir.path(), &meta.tx_id).unwrap();
    println!(
        "PHASE tx_diff: {:.1} ms (changed={}, +{} ~{} -{}, +{} -{} lines)",
        t.elapsed().as_secs_f64() * 1000.0,
        d.changed_file_count(),
        d.added.len(),
        d.modified.len(),
        d.deleted.len(),
        d.total_lines_added,
        d.total_lines_deleted
    );
    let t = Instant::now();
    let vr = verify_tx(dir.path(), &meta.tx_id).unwrap();
    assert!(vr.passed);
    println!(
        "PHASE verify_tx (2nd pass, warm): {:.1} ms",
        t.elapsed().as_secs_f64() * 1000.0
    );

    // 4b. Check standalone cold blob write WITH vs WITHOUT sync_data
    let raw_blobs: Vec<(String, Vec<u8>)> = (0..FILE_COUNT)
        .map(|i| {
            let b = generate_synthetic_file(i);
            let h = erust_cas::hash_bytes(&b);
            (h, b)
        })
        .collect();
    let tmp_sync = TempDir::new().unwrap();
    let t = Instant::now();
    for (h, b) in &raw_blobs {
        let p = tmp_sync.path().join(h);
        let mut f = fs::File::create(&p).unwrap();
        std::io::Write::write_all(&mut f, b).unwrap();
        f.sync_data().unwrap();
    }
    println!(
        "PHASE 1000_blobs_with_sync_data: {:.1} ms",
        t.elapsed().as_secs_f64() * 1000.0
    );
    let tmp_nosync = TempDir::new().unwrap();
    let t = Instant::now();
    for (h, b) in &raw_blobs {
        let p = tmp_nosync.path().join(h);
        fs::write(&p, b).unwrap();
    }
    println!(
        "PHASE 1000_blobs_no_sync_data: {:.1} ms",
        t.elapsed().as_secs_f64() * 1000.0
    );

    let t = Instant::now();
    let live = store.snapshot_dir(dir.path()).unwrap();
    assert_eq!(live.tree_hash, meta.pre_tree_hash);
    println!(
        "PHASE occ_live_snapshot: {:.1} ms",
        t.elapsed().as_secs_f64() * 1000.0
    );

    let t = Instant::now();
    let post = store.snapshot_dir(&stage).unwrap();
    println!(
        "PHASE stage_cas_snapshot: {:.1} ms",
        t.elapsed().as_secs_f64() * 1000.0
    );

    let delta = diff_manifests(&pre, &post);
    let t = Instant::now();
    for rel in &delta.deleted {
        fs::remove_file(dir.path().join(rel)).unwrap();
    }
    for rel in delta.added.iter().chain(delta.modified.iter()) {
        let entry = post.entries.iter().find(|e| e.path == *rel).unwrap();
        let bytes = store.get_blob(&entry.blake3).unwrap();
        let dst = dir.path().join(rel);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        let tmp = dst.with_extension("tmp");
        let mut f = fs::File::create(&tmp).unwrap();
        std::io::Write::write_all(&mut f, &bytes).unwrap();
        f.sync_data().unwrap();
        drop(f);
        fs::rename(&tmp, &dst).unwrap();
    }
    println!(
        "PHASE delta_apply (5M/2A/1D w/ sync_data): {:.1} ms",
        t.elapsed().as_secs_f64() * 1000.0
    );

    let t = Instant::now();
    fs::remove_dir_all(&stage).unwrap();
    println!(
        "PHASE remove_stage_dir: {:.1} ms",
        t.elapsed().as_secs_f64() * 1000.0
    );
}
