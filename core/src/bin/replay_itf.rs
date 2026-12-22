//! CLI driver for replaying Quint `.itf.json` traces against the Rust `glossary-core` state machine.
//!
//! Modes:
//! 1. `replay_itf dir <directory> [--workers N]`
//!    Replays all `*.itf.json` files in `<directory>` in parallel.
//! 2. `replay_itf quint --spec <path/to/glossary_model.qnt> --traces <N> [--max-steps 20]`
//!    `[--workers N] [--batch-size 250] [--quint-bin quint] [--seed-base 0x9e3779b97f4a7c15]`
//!    `[--require-witnesses]`
//!    Generates `<N>` randomized traces from Quint in bounded-disk parallel waves and verifies
//!    step-for-step equivalence, Cedar authorization, invariants, Merkle receipts, and log replay.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{self, Command};
use std::sync::Mutex;
use std::thread;
use std::time::Instant;

use glossary_core::itf::{ReplayStats, verify_itf_dir_parallel};

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" {
        print_usage();
        return;
    }

    let start = Instant::now();
    let result = match args[0].as_str() {
        "dir" => run_dir_mode(&args[1..]),
        "quint" => run_quint_mode(&args[1..]),
        other => Err(format!(
            "unknown subcommand '{other}' (expected 'dir' or 'quint')"
        )),
    };

    match result {
        Ok((stats, require_witnesses)) => {
            let elapsed = start.elapsed().as_secs_f64();
            println!(
                "ok   replayed {} Quint ITF traces ({} steps, {} accepted, {} rejected, {} failovers, {} fenced, {} read probes, {} Merkle receipts) in {:.2}s",
                stats.traces,
                stats.steps,
                stats.accepted_commands,
                stats.rejected_commands,
                stats.lease_failovers,
                stats.fenced_rejections,
                stats.read_checks,
                stats.receipts_verified,
                elapsed
            );
            println!(
                "     witnesses: high_blast_cert={} superseded={} drifted={} erased={} deprecated={} source_erased={} policy_activated={}",
                stats.reaches_high_blast_certified,
                stats.reaches_certified_superseded,
                stats.reaches_certified_drifted,
                stats.reaches_certified_erased,
                stats.reaches_certified_deprecated,
                stats.reaches_source_erased,
                stats.reaches_policy_bundle_activated,
            );
            if require_witnesses && !stats.all_model_witnesses_reached() {
                eprintln!(
                    "FAIL one or more model reachability witnesses were never observed across {} traces",
                    stats.traces
                );
                process::exit(1);
            }
        }
        Err(err) => {
            eprintln!("FAIL {err}");
            process::exit(1);
        }
    }
}

fn print_usage() {
    println!("Usage:");
    println!("  replay_itf dir <itf_dir> [--workers N]");
    println!(
        "  replay_itf quint --spec <spec.qnt> --traces <N> [--max-steps 20] [--workers N] [--batch-size 250] [--quint-bin quint] [--require-witnesses]"
    );
}

fn default_workers() -> usize {
    thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(4)
        .max(1)
}

fn run_dir_mode(args: &[String]) -> Result<(ReplayStats, bool), String> {
    if args.is_empty() {
        return Err("missing <itf_dir> path".to_string());
    }
    let dir = PathBuf::from(&args[0]);
    let mut workers = default_workers();
    let mut require_witnesses = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--workers" => {
                i += 1;
                workers = args
                    .get(i)
                    .ok_or("missing value for --workers")?
                    .parse()
                    .map_err(|e| format!("invalid --workers: {e}"))?;
            }
            "--require-witnesses" => require_witnesses = true,
            flag => return Err(format!("unknown option '{flag}'")),
        }
        i += 1;
    }

    let stats = verify_itf_dir_parallel(&dir, workers).map_err(|e| e.to_string())?;
    if stats.traces == 0 {
        return Err(format!("no *.itf.json files found in {}", dir.display()));
    }
    Ok((stats, require_witnesses))
}

fn run_quint_mode(args: &[String]) -> Result<(ReplayStats, bool), String> {
    let mut spec_path: Option<PathBuf> = None;
    let mut total_traces: usize = 100;
    let mut max_steps: usize = 20;
    let mut workers: usize = default_workers();
    let mut batch_size: usize = 250;
    let mut quint_bin = String::from("quint");
    let mut seed_base: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut require_witnesses = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--spec" => {
                i += 1;
                spec_path = Some(PathBuf::from(
                    args.get(i).ok_or("missing value for --spec")?,
                ));
            }
            "--traces" => {
                i += 1;
                total_traces = args
                    .get(i)
                    .ok_or("missing value for --traces")?
                    .parse()
                    .map_err(|e| format!("invalid --traces: {e}"))?;
            }
            "--max-steps" => {
                i += 1;
                max_steps = args
                    .get(i)
                    .ok_or("missing value for --max-steps")?
                    .parse()
                    .map_err(|e| format!("invalid --max-steps: {e}"))?;
            }
            "--workers" => {
                i += 1;
                workers = args
                    .get(i)
                    .ok_or("missing value for --workers")?
                    .parse::<usize>()
                    .map_err(|e| format!("invalid --workers: {e}"))?
                    .max(1);
            }
            "--batch-size" => {
                i += 1;
                batch_size = args
                    .get(i)
                    .ok_or("missing value for --batch-size")?
                    .parse::<usize>()
                    .map_err(|e| format!("invalid --batch-size: {e}"))?
                    .max(1);
            }
            "--quint-bin" => {
                i += 1;
                quint_bin = args.get(i).ok_or("missing value for --quint-bin")?.clone();
            }
            "--seed-base" => {
                i += 1;
                let raw = args.get(i).ok_or("missing value for --seed-base")?;
                let trimmed = raw.strip_prefix("0x").unwrap_or(raw);
                seed_base = u64::from_str_radix(trimmed, 16)
                    .map_err(|e| format!("invalid hex --seed-base '{raw}': {e}"))?;
            }
            "--require-witnesses" => require_witnesses = true,
            flag => return Err(format!("unknown option '{flag}'")),
        }
        i += 1;
    }

    let spec_path = spec_path.ok_or("--spec <path/to/glossary_model.qnt> is required")?;
    if !spec_path.exists() {
        return Err(format!(
            "Quint spec file not found: {}",
            spec_path.display()
        ));
    }
    if total_traces == 0 {
        return Err("--traces must be >= 1".to_string());
    }

    // Build deterministic batch assignments `(batch_id, trace_count, seed)`.
    let mut batches: Vec<(usize, usize, u64)> = Vec::new();
    let mut remaining = total_traces;
    let mut batch_id = 0usize;
    while remaining > 0 {
        let count = remaining.min(batch_size);
        // SplitMix64 mixing so every batch gets an independent, reproducible 64-bit seed.
        let seed = splitmix64(
            seed_base.wrapping_add((batch_id as u64).wrapping_mul(0xbf58_476d_1ce4_e5b9)),
        );
        batches.push((batch_id, count, seed));
        remaining -= count;
        batch_id += 1;
    }

    let tmp_root = env::temp_dir().join(format!("glossary_itf_replay_{}", process::id()));
    if tmp_root.exists() {
        let _ = fs::remove_dir_all(&tmp_root);
    }
    fs::create_dir_all(&tmp_root).map_err(|e| {
        format!(
            "failed to create temp directory {}: {e}",
            tmp_root.display()
        )
    })?;

    let result = execute_waves(
        &batches, workers, &quint_bin, &spec_path, max_steps, &tmp_root,
    );

    let _ = fs::remove_dir_all(&tmp_root);
    result.map(|stats| (stats, require_witnesses))
}

fn execute_waves(
    batches: &[(usize, usize, u64)],
    workers: usize,
    quint_bin: &str,
    spec_path: &Path,
    max_steps: usize,
    tmp_root: &Path,
) -> Result<ReplayStats, String> {
    let mut grand_total = ReplayStats::default();

    for (wave_idx, wave) in batches.chunks(workers).enumerate() {
        let wave_dir = tmp_root.join(format!("wave_{wave_idx}"));
        fs::create_dir_all(&wave_dir)
            .map_err(|e| format!("failed to create wave dir {}: {e}", wave_dir.display()))?;

        let wave_stats = Mutex::new(ReplayStats::default());
        let first_err: Mutex<Option<String>> = Mutex::new(None);

        thread::scope(|scope| {
            for &(batch_id, count, seed) in wave {
                let batch_dir = wave_dir.join(format!("batch_{batch_id}"));
                let stats_ref = &wave_stats;
                let err_ref = &first_err;
                scope.spawn(move || {
                    if err_ref.lock().unwrap().is_some() {
                        return;
                    }
                    if let Err(e) = fs::create_dir_all(&batch_dir) {
                        *err_ref.lock().unwrap() = Some(format!("mkdir failed: {e}"));
                        return;
                    }
                    let out_pattern = batch_dir.join("trace_{seq}.itf.json");
                    let quiet_out = batch_dir.join("quint.out");
                    let status = Command::new(quint_bin)
                        .arg("run")
                        .arg(spec_path)
                        .arg("--backend=rust")
                        .arg("--no-invariant")
                        .arg("--n-threads=1")
                        .arg(format!("--out={}", quiet_out.display()))
                        .arg(format!("--max-samples={count}"))
                        .arg(format!("--n-traces={count}"))
                        .arg(format!("--max-steps={max_steps}"))
                        .arg(format!("--seed=0x{seed:016x}"))
                        .arg(format!("--out-itf={}", out_pattern.display()))
                        .output();

                    match status {
                        Ok(output) if output.status.success() => {}
                        Ok(output) => {
                            let stderr = String::from_utf8_lossy(&output.stderr);
                            let mut guard = err_ref.lock().unwrap();
                            if guard.is_none() {
                                *guard = Some(format!(
                                    "quint run failed on batch {batch_id} (seed 0x{seed:016x}): {stderr}"
                                ));
                            }
                            return;
                        }
                        Err(e) => {
                            let mut guard = err_ref.lock().unwrap();
                            if guard.is_none() {
                                *guard = Some(format!("failed to invoke '{quint_bin}': {e}"));
                            }
                            return;
                        }
                    }

                    match verify_itf_dir_parallel(&batch_dir, 1) {
                        Ok(st) if st.traces == count => {
                            *stats_ref.lock().unwrap() += st;
                        }
                        Ok(st) => {
                            let mut guard = err_ref.lock().unwrap();
                            if guard.is_none() {
                                *guard = Some(format!(
                                    "batch {batch_id} expected {count} traces, replayed {}",
                                    st.traces
                                ));
                            }
                        }
                        Err(e) => {
                            let mut guard = err_ref.lock().unwrap();
                            if guard.is_none() {
                                *guard = Some(format!("batch {batch_id} (seed 0x{seed:016x}): {e}"));
                            }
                        }
                    }
                });
            }
        });

        let _ = fs::remove_dir_all(&wave_dir);

        if let Some(err) = first_err.into_inner().unwrap() {
            return Err(err);
        }
        let w_stats = wave_stats.into_inner().unwrap();
        grand_total += w_stats;
        eprintln!(
            "  [wave {}/{}] verified {} traces cumulatively ({} steps)",
            wave_idx + 1,
            batches.len().div_ceil(workers),
            grand_total.traces,
            grand_total.steps
        );
    }

    Ok(grand_total)
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}
