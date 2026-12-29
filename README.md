# ErustLLM (`v0.1.0`)

A pure-Rust, single-binary transactional runtime for coding agents. All agent edits happen inside an isolated staging copy backed by a BLAKE3 content-addressed store, gated by `erust.toml` policy and shell-free pre-commit checks, and recorded in a hash-chained JSONL audit log before atomic commit into the live workspace.

No async runtime, no bundled inference engine, and no OpenSSL dependency (pure-Rust `rustls` via `ureq` for OpenAI-compatible endpoints).

## Architecture

```mermaid
flowchart LR
    Live["Live Workspace"] -->|"erust tx begin<br/>(snapshot + reflink_or_copy)"| Stage[".erust/tx/<id>/stage/"]
    Stage -->|"erust run / manual edits<br/>(erust-mcp sandboxed tools)"| Stage
    Stage -->|"erust tx verify<br/>(erust-policy + pre_commit gates)"| Gate{"Policy & Gates Pass?"}
    Gate -->|"Yes"| Commit["erust tx commit<br/>(OCC check + atomic delta apply)"]
    Commit --> Live
    Gate -->|"No (TxRejected)"| Reject["Reject / Retry inside stage/"]
    Stage -->|"erust tx abort"| Abort["Discard stage/ (live untouched)"]

    CAS[".erust/objects & manifests<br/>(BLAKE3 CAS)"] --- Live
    CAS --- Stage
    Ledger[".erust/ledger.jsonl<br/>(BLAKE3 hash chain)"] --- Commit
    Ledger --- Reject
    Ledger --- Abort
```

### Workspace Crates

| Crate | Purpose |
| --- | --- |
| `erust-cas` | Content-addressed BLAKE3 blob store, deterministic sorted `TreeManifest` snapshots (`.gitignore`-aware, excludes `.git/` and `.erust/`), symlink escape checks, manifest diffs |
| `erust-ledger` | Append-only JSONL audit log (`.erust/ledger.jsonl`) with BLAKE3 hash chaining, `sync_data()`, and line/sequence-pinpointing integrity verification |
| `erust-stage` | CoW staging sandbox (`reflink_copy::reflink_or_copy`), in-memory `similar` unified diffs with binary detection, OCC conflict checks, atomic delta commit, clean abort |
| `erust-policy` | `erust.toml` loader (always read from live root, never `stage/`), path allow/deny globs, diff/size/binary limits, command allow/deny validator, shell-free `pre_commit` gates with timeout |
| `erust-mcp` | Built-in `stage/`-confined tools (`list_files`, `read_file`, `write_file`, `replace_in_file`, `delete_file`, `run_command`) returning `{ content, is_error, truncated, tool_trace_hash }` + newline-delimited JSON-RPC 2.0 MCP stdio client with `ToolCall` trace-hash ledger auditing |
| `erust-router` | Stateless synchronous OpenAI-compatible `POST /chat/completions` client reading API keys per request from `api_key_env`, with bounded exponential backoff retries (up to 3) on HTTP `429`/`5xx` and transient transport errors |
| `erust-cli` | Single `erust` binary tying together workspace commands, transactional lifecycle, `erust run`, and optional feature-gated `erust serve` |

## Quickstart

Build or install the default minimal binary:

```sh
cargo build --release -p erust-cli
```

Four-command transactional workflow:

```sh
erust init
erust tx begin -m "refactor module"
# edit files inside the printed .erust/tx/<tx_id>/stage/ directory
erust tx verify
erust tx commit
```

Additional commands:

```sh
erust snap -m "checkpoint"          # snapshot workspace into .erust/objects & manifests
erust tx status                     # inspect active tx and changed file count
erust tx diff --stat                # summary stats (omit --stat for unified diff)
erust tx abort                      # discard stage/; live workspace stays untouched
erust ledger log --limit 10         # inspect recent audit entries
erust ledger verify                 # verify full BLAKE3 hash chain
erust doctor                        # check lock, policy defaults, ledger, orphans, and reflink
erust run "add unit tests for foo"  # run configured LLM + tools inside a transaction
erust run --profile coder --max-turns 8 --dry-run "..."  # verify without committing
```

`erust tx commit` always re-runs `erust-policy` verification against the current `stage/` contents and locks `stage_tree_hash` before commit (no verify→commit TOCTOU). `--force` bypasses the OCC live-workspace conflict check only; it never bypasses policy verification. Manual edits to `erust.toml` require `--allow-policy-edit` on `erust tx verify`/`commit` and are always forbidden inside `erust run`.

## Configuration (`erust.toml`)

`erust init` writes a default `erust.toml` if one does not already exist:

- `[paths]` — `allow` and case-insensitive `deny` globs (`deny` always takes precedence; default denies `.git/**`, `.erust/**`, `erust.toml`, `.cargo/**`, `**/.cargo/config*`, `build.rs`, `**/build.rs`, `.env`, `.env.*`, `**/*.pem`, `**/*.key`, `**/id_rsa*`). `.git/**`, `.erust/**`, and `erust.toml` are hardcoded-denied inside `erust run`.
- `[limits]` — `max_files_changed` (50), `max_lines_added` (2000), `max_lines_deleted` (2000), `max_file_bytes` (5 MiB), `allow_binary_writes` (`false`).
- `[commands]` — `allow_prefixes` (word-boundary checked), case-insensitive `deny_substrings`, shell/script wrapper blocks, `git`/`cargo` flag-smuggling blocks, `timeout_secs` (120). All spawned children (`run_command`, `pre_commit`, MCP servers) run with a cleared environment forwarding only a safe allowlist.
- `[gates]` — `pre_commit` shell-free argv arrays executed inside `stage/` (stdout/stderr capped at `64 KiB` per stream so full compiler/test diagnostics survive for LLM self-repair).
- `[agent]` — `max_turns` (12), `max_gate_retries` (2), `max_context_bytes` (65536). `erust run` preloads a compact directory tree summary and active `erust.toml` policy constraints into the initial prompt within `max_context_bytes`.
- `[router]` — `default_profile` and `[router.profiles.<name>]` (`base_url`, `model`, `api_key_env`, `temperature`, `max_tokens`). API keys are read from the named environment variable per request and never stored in `erust.toml`.
- `[[mcp.servers]]` — optional external MCP servers over stdio (`name`, `command`, `args`, optional `env`), exposed to the agent under `mcp__<server>__<tool>`.

Legacy `erust.toml` files omitting `[agent]`, `[router]`, or `[mcp]` inherit defaults cleanly.

## Optional Localhost Daemon (`--features server`)

The HTTP JSON server is opt-in via the `server` Cargo feature so the default CLI stays minimal:

```sh
cargo build --release -p erust-cli --features server
erust serve --host 127.0.0.1 --port 7331
```

Security defaults:

- Refuses to bind non-loopback addresses (such as `0.0.0.0`) unless `--allow-remote` is explicitly passed.
- Enforces strict `Host` header validation (`127.0.0.1`, `localhost`, `[::1]` with matching port unless `--allow-remote`), rejects duplicate `Content-Length` / `Transfer-Encoding`, returns `431` on oversized headers and `413` on oversized bodies, and caps concurrency at 16 active connections (`503` when saturated) with 5 s I/O timeouts.
- Generates a random 256-bit bearer token via `getrandom` (OS CSPRNG) and prints it once to `stderr` on startup.
- Requires `Authorization: Bearer <token>` on every endpoint (constant-time byte comparison).
- `POST /v1/tx/abort` acquires the exclusive `.erust/lock` workspace lock (`409` on contention).

Endpoints:

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/v1/health` | Liveness and version JSON |
| `GET` | `/v1/tx/status` | Active transaction metadata and diff summary |
| `GET` | `/v1/ledger/verify` | Full hash-chain verification result (`409` on failure) |
| `POST` | `/v1/tx/abort` | Aborts the active transaction (`404` if none active) |

## Benchmarks

Reproduce locally:

```sh
cargo build --release
cargo test --release -p erust-cli --test bench -- --ignored --nocapture
```

Measured on **Microsoft Windows 11 Pro (`x86_64`)**, **Intel Core i5-4460 @ 3.20 GHz**, **15.9 GB RAM**, NTFS (no CoW reflink support; copy fallback active), synthetic workspace of **1,000 unique files (~48.83 MiB / 51.2 MB)** across 20 directories, delta of **5 modified / 2 added / 1 deleted**:

| Metric | Before (seq.) | After (parallel + in-mem OCC) | Notes |
| --- | ---: | ---: | --- |
| Release binary (`erust.exe`, default) | 4,104,192 B (3.91 MiB) | **4,151,808 B (3.96 MiB / 4.15 MB)** | `lto = true`, `codegen-units = 1`, `strip = true`, `panic = "abort"` |
| Release binary (`--features server`) | 4,152,832 B (3.96 MiB) | **4,201,472 B (4.01 MiB / 4.20 MB)** | `+49,664 B (+48.5 KiB)` for optional localhost server + `getrandom` |
| Cold `erust snap` | 9,038.8 ms | **3,135.9 ms (2.88× faster)** | Wrote `51,200,982 B` (48.83 MiB) to `.erust/objects/` with `sync_data()` |
| Warm `erust snap` | 295.6 ms | **211.0 ms (1.40× faster)** | Wrote **`0 B`** (`100.00%` deduplication) |
| `erust tx begin` | 1,497.8 ms | **782.7 ms (1.91× faster)** | Copy fallback used (NTFS has no reflink support via `reflink_or_copy`) |
| `erust tx commit` (5M / 2A / 1D) | 15,387.4 ms | **6,019.8 ms (2.56× faster)** | Includes `verify_tx`, in-memory OCC live scan, `stage/` CAS snapshot, and atomic delta apply |
| `ledger verify` (library, 2,000 entries) | 11.70 ms (170,958/s) | **21.74 ms (91,982 entries/s)** | In-process `Ledger::verify()` (run-to-run host variance noted) |
| `ledger verify` (CLI, 2,000 entries) | 23.94 ms (83,541/s) | **36.68 ms (54,519 entries/s)** | Includes Windows process startup |

#### `tx commit` & `cold snap` Phase Breakdown

Measured via `bench_profile_phases` (`cargo test --release -p erust-cli --test bench -- --ignored bench_profile_phases --nocapture`):

| Phase | Measured Time | Takeaway |
| --- | ---: | --- |
| `tx_diff` (1st read of fresh `stage/*.rs` files) | **5,784.0 ms** (was 16,483.6 ms seq.) | ~96% of `tx commit`; OS/AV first-read latency on 1,000 newly copied files |
| `verify_tx` (2nd read, warm `stage/*.rs` files) | **139.1 ms** (was 201.6 ms seq.) | 41× faster than 1st pass — proves diff/policy code itself is fast |
| `occ_live_snapshot` (in-memory) | **352.9 ms** | Never writes uncommitted live edits to `.erust/objects/` |
| `stage_cas_snapshot` | **212.9 ms** | Locks `post_tree_hash` into CAS |
| `delta_apply` (5M / 2A / 1D w/ `sync_data()`) | **18.4 ms** | Atomic temp-file + `sync_data()` + replace |
| `remove_stage_dir` | **209.4 ms** | Cleans 1,000 staged files |
| `1000_blobs_with_sync_data` vs `no_sync_data` | **4,059.1 ms vs 6,457.0 ms** (prev. run: 5,349 vs 5,245 ms) | `sync_data()` overhead is only ~2% (~104 ms) — strict `sync_data()` is retained on blobs, manifests, `meta.json`, and `ledger.jsonl` |

**Optimization summary:** Parallelizing file read/hash/ingest (`std::thread::scope`, up to 8 workers when ≥ 16 files), parallelizing `tx_begin` copies (with pre-created parent dirs), and performing the OCC check in memory cut `cold snap` 2.88× (`9.0 s → 3.1 s`) and `tx commit` 2.56× (`15.4 s → 6.0 s`) without weakening crash safety, deterministic `tree_hash` ordering, or OCC content hashing.

**Memory & cache caveat:** The benchmark harness does not sample peak RSS or allocator heap in-process. Warm timings benefit from OS page cache residency after synthetic generation and cold snapshot. Heap usage scales with manifest/diff size rather than buffering all 50 MiB of workspace blobs at once; exact RSS will differ from heap due to OS page tables, binary mapping, and file-system cache behavior.

## v0.1.0 Scope & Limitations

- **Single open transaction per workspace:** At most one `Active` or `Verified` transaction is allowed at a time.
- **Copy fallback on non-reflink filesystems:** Uses instant CoW reflinks on Btrfs/XFS/APFS/ReFS via `reflink_copy::reflink_or_copy`, and falls back to byte copying on NTFS/ext4.
- **No OS-kernel sandboxing yet:** There is no `seccomp`, Linux namespace, or Windows AppContainer isolation for child commands or MCP servers in `v0.1.0`. Enforcement is process- and path-level inside ErustLLM (shell-free argv execution, `erust.toml` allow/deny rules, symlink-escape rejection).
- **Full content scans on commit (no stat cache):** `erust tx commit` performs parallel full-file reads/hashes across `verify_tx`, in-memory OCC live verification, and `stage/` CAS snapshot to guarantee content integrity without trusting timestamps; on Windows NTFS with real-time AV, first-read scanning of newly copied `stage/` files dominates `tx commit` wall time.
- **Synchronous runtime:** HTTP (`ureq` with redirects disabled and 16 MiB body cap), stdio MCP (4 MiB JSON-RPC frame cap), and the optional `erust serve` server (bounded 16-connection thread pool) use blocking std I/O intended for local developer workflows rather than high-concurrency multi-tenant hosting.

## License

Apache-2.0
