//! Adversarial security, fuzzing, invalidation, symlink-attack, and concurrency test suite for
//! the content-addressed BLAKE3 incremental extraction & scan cache (`cache.rs`).

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier};
use std::thread;

use ironforge_ledger::{
    extract_repository, extract_repository_cached, scan_repository, scan_repository_cached,
    CloneConfig, ExtractOptions, LedgerScanOptions, CACHE_MAGIC, EXTRACTOR_CACHE_SCHEMA_VER,
    MAX_CACHE_ENTRIES, MAX_STRING_BYTES,
};
use proptest::prelude::*;

fn build_polyglot_sample_repo(root: &Path) {
    fs::create_dir_all(root.join("app")).expect("mkdir app");
    fs::create_dir_all(root.join("web")).expect("mkdir web");
    fs::create_dir_all(root.join("svc")).expect("mkdir svc");
    fs::create_dir_all(root.join("native")).expect("mkdir native");

    fs::write(
        root.join("app/auth.py"),
        r#"
def require_admin(user, req):
    return user.role == "admin" and user.tenant == req.tenant and user.mfa_ok and not user.tainted
"#,
    )
    .expect("write py auth");

    fs::write(
        root.join("app/routes.py"),
        r#"
from .auth import require_admin as guard

@app.post("/v2/refund", dependencies=[Depends(guard)])
def refund_handler(req):
    ledger.credit(req.account, req.amount)
    return {"ok": True}

@app.get("/v2/public-shell")
def public_shell(cmd):
    subprocess.run(cmd, shell=True)
    return {"ran": True}
"#,
    )
    .expect("write py routes");

    fs::write(
        root.join("web/server.ts"),
        r#"
export function requireAuth(user, req) {
    return user.role === "admin" && user.mfa_ok;
}
app.post("/api/admin/policy", requireAuth, async (req, res) => {
    await iam.attach_role_policy(req.body);
    res.json({ ok: true });
});
"#,
    )
    .expect("write ts");

    fs::write(
        root.join("svc/Controller.java"),
        r#"
@RequestMapping("/api/v2")
public class Controller {
    @PostMapping("/exec")
    @PreAuthorize("hasRole('ADMIN') and #tenant == principal.tenant")
    public void runCmd(String tenant, String cmd) {
        new ProcessBuilder(cmd);
    }
}
"#,
    )
    .expect("write java");

    fs::write(
        root.join("native/worker.c"),
        r#"
int run_job(const char *cmd) {
    return system(cmd);
}
"#,
    )
    .expect("write c");
}

fn find_snapshot_file(cache_dir: &Path) -> PathBuf {
    let mut entries: Vec<PathBuf> = fs::read_dir(cache_dir)
        .expect("read cache_dir")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                n.starts_with(&format!(
                    "scan-v{}-",
                    ironforge_ledger::EXTRACTOR_CACHE_SCHEMA_VER
                )) && n.ends_with(".bin")
            })
        })
        .collect();
    entries.sort();
    entries
        .into_iter()
        .next()
        .expect("expected snapshot cache file")
}

fn resign_blake3_footer(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 32);
    out.extend_from_slice(payload);
    let digest = blake3::hash(payload);
    out.extend_from_slice(digest.as_bytes());
    out
}

#[derive(Debug, Clone)]
enum CacheMutation {
    FlipByte { idx_frac: u16, mask: u8 },
    Truncate { len: usize },
    AppendGarbage { extra: Vec<u8> },
    PrependGarbage { prefix: Vec<u8> },
    ReplaceWithRandom { bytes: Vec<u8> },
    ResignBadMagic,
    ResignBadSchemaVer { ver: u32 },
    ResignBadHasScanFlag { flag: u8 },
    ResignOutOfBoundsOffsets { off: u32, len: u32 },
    ResignLengthBombCount { count: u32 },
    ResignLengthBombString { str_len: u32 },
    ResignCorruptPayloadByte { idx_frac: u16, mask: u8 },
}

fn arb_cache_mutation() -> impl Strategy<Value = CacheMutation> {
    prop_oneof![
        4 => (any::<u16>(), 1u8..=255u8).prop_map(|(idx_frac, mask)| CacheMutation::FlipByte { idx_frac, mask }),
        3 => (0usize..256usize).prop_map(|len| CacheMutation::Truncate { len }),
        2 => prop::collection::vec(any::<u8>(), 1..=64).prop_map(|extra| CacheMutation::AppendGarbage { extra }),
        2 => prop::collection::vec(any::<u8>(), 1..=32).prop_map(|prefix| CacheMutation::PrependGarbage { prefix }),
        2 => prop::collection::vec(any::<u8>(), 0..=256).prop_map(|bytes| CacheMutation::ReplaceWithRandom { bytes }),
        2 => Just(CacheMutation::ResignBadMagic),
        2 => (0u32..1000u32).prop_filter("non-current schema", |&v| v != EXTRACTOR_CACHE_SCHEMA_VER)
            .prop_map(|ver| CacheMutation::ResignBadSchemaVer { ver }),
        2 => (2u8..=255u8).prop_map(|flag| CacheMutation::ResignBadHasScanFlag { flag }),
        2 => (any::<u32>(), any::<u32>()).prop_map(|(off, len)| CacheMutation::ResignOutOfBoundsOffsets { off, len }),
        3 => prop::sample::select(vec![
            (MAX_CACHE_ENTRIES as u32) + 1,
            u32::MAX,
            0x7FFF_FFFF,
            500_000,
        ]).prop_map(|count| CacheMutation::ResignLengthBombCount { count }),
        3 => prop::sample::select(vec![
            (MAX_STRING_BYTES as u32) + 1,
            u32::MAX,
            0x4000_0000,
        ]).prop_map(|str_len| CacheMutation::ResignLengthBombString { str_len }),
        4 => (any::<u16>(), 1u8..=255u8).prop_map(|(idx_frac, mask)| CacheMutation::ResignCorruptPayloadByte { idx_frac, mask }),
    ]
}

fn apply_mutation(valid_snapshot: &[u8], mutation: &CacheMutation) -> Vec<u8> {
    let payload_end = valid_snapshot.len().saturating_sub(32);
    match mutation {
        CacheMutation::FlipByte { idx_frac, mask } => {
            let mut buf = valid_snapshot.to_vec();
            if !buf.is_empty() {
                let pos = (*idx_frac as usize) % buf.len();
                buf[pos] ^= *mask;
            }
            buf
        }
        CacheMutation::Truncate { len } => {
            let new_len = (*len).min(valid_snapshot.len().saturating_sub(1));
            valid_snapshot[..new_len].to_vec()
        }
        CacheMutation::AppendGarbage { extra } => {
            let mut buf = valid_snapshot.to_vec();
            buf.extend_from_slice(extra);
            buf
        }
        CacheMutation::PrependGarbage { prefix } => {
            let mut buf = prefix.clone();
            buf.extend_from_slice(valid_snapshot);
            buf
        }
        CacheMutation::ReplaceWithRandom { bytes } => bytes.clone(),
        CacheMutation::ResignBadMagic => {
            let mut payload = valid_snapshot[..payload_end].to_vec();
            if payload.len() >= 8 {
                payload[..8].copy_from_slice(b"EVIL9999");
            }
            resign_blake3_footer(&payload)
        }
        CacheMutation::ResignBadSchemaVer { ver } => {
            let mut payload = valid_snapshot[..payload_end].to_vec();
            if payload.len() >= 12 {
                payload[8..12].copy_from_slice(&ver.to_le_bytes());
            }
            resign_blake3_footer(&payload)
        }
        CacheMutation::ResignBadHasScanFlag { flag } => {
            let mut payload = valid_snapshot[..payload_end].to_vec();
            if payload.len() > 76 {
                payload[76] = *flag;
            }
            resign_blake3_footer(&payload)
        }
        CacheMutation::ResignOutOfBoundsOffsets { off, len } => {
            let mut payload = valid_snapshot[..payload_end].to_vec();
            if payload.len() >= 133 {
                // Corrupt `graph_off` / `graph_len` to invalid bounds (guarantee out-of-range).
                let bad_off = off.saturating_add(payload.len() as u32 + 16);
                let bad_len = (*len).max(1);
                payload[117..121].copy_from_slice(&bad_off.to_le_bytes());
                payload[121..125].copy_from_slice(&bad_len.to_le_bytes());
            }
            resign_blake3_footer(&payload)
        }
        CacheMutation::ResignLengthBombCount { count } => {
            let mut payload = valid_snapshot[..payload_end].to_vec();
            // Overwrite first `u32` count in `graph_section` (entries count after commit_sha string)
            // AND `files_section` count at byte offset 133!
            if payload.len() >= 137 {
                payload[133..137].copy_from_slice(&count.to_le_bytes());
            }
            // Also force graph_section to start with a huge string/vec count so Level-1 fails too.
            if payload.len() >= 125 {
                let graph_off =
                    u32::from_le_bytes([payload[117], payload[118], payload[119], payload[120]])
                        as usize;
                if graph_off + 4 <= payload.len() {
                    payload[graph_off..graph_off + 4].copy_from_slice(&count.to_le_bytes());
                }
            }
            resign_blake3_footer(&payload)
        }
        CacheMutation::ResignLengthBombString { str_len } => {
            let mut payload = valid_snapshot[..payload_end].to_vec();
            if payload.len() >= 125 {
                let graph_off =
                    u32::from_le_bytes([payload[117], payload[118], payload[119], payload[120]])
                        as usize;
                if graph_off + 4 <= payload.len() {
                    payload[graph_off..graph_off + 4].copy_from_slice(&str_len.to_le_bytes());
                }
            }
            resign_blake3_footer(&payload)
        }
        CacheMutation::ResignCorruptPayloadByte { idx_frac, mask } => {
            let mut payload = valid_snapshot[..payload_end].to_vec();
            // Corrupt a byte inside `graph_section` or `scan_section` and re-sign valid BLAKE3!
            if payload.len() > 133 {
                let span = payload.len() - 133;
                let pos = 133 + ((*idx_frac as usize) % span);
                payload[pos] ^= *mask;
            }
            resign_blake3_footer(&payload)
        }
    }
}

#[test]
fn cache_adversarial_256_case_bitflip_truncation_lengthbomb_fuzz() {
    let repo_dir = tempfile::tempdir().expect("repo tempdir");
    build_polyglot_sample_repo(repo_dir.path());
    let cache_dir = tempfile::tempdir().expect("cache tempdir");

    let cold = scan_repository(repo_dir.path(), "sha-fuzz-1", &LedgerScanOptions::default())
        .expect("cold scan");

    let mut cached_opts = LedgerScanOptions::default();
    cached_opts.extract.cache_dir = Some(cache_dir.path().to_path_buf());
    let (warm_seed, seed_stats) =
        scan_repository_cached(repo_dir.path(), "sha-fuzz-1", &cached_opts).expect("seed cache");
    assert_eq!(warm_seed.manifest_digest, cold.manifest_digest);
    assert!(!seed_stats.full_snapshot_hit);

    let snap_path = find_snapshot_file(cache_dir.path());
    let valid_bytes = fs::read(&snap_path).expect("read valid snapshot");
    assert!(valid_bytes.starts_with(&CACHE_MAGIC));

    let mut runner = proptest::test_runner::TestRunner::new(proptest::test_runner::Config {
        cases: 256,
        failure_persistence: None,
        ..proptest::test_runner::Config::default()
    });

    runner
        .run(&arb_cache_mutation(), |mutation| {
            let mutated = apply_mutation(&valid_bytes, &mutation);
            fs::write(&snap_path, &mutated).expect("write mutated snapshot");

            let (rep, stats) = scan_repository_cached(repo_dir.path(), "sha-fuzz-1", &cached_opts)
                .expect("corrupt cache must NEVER error or panic");

            // All integrity/magic/schema/offset/length-bomb mutations MUST be rejected and fall back
            // to the exact cold manifest & digest. For `ResignCorruptPayloadByte` (valid BLAKE3
            // forged by an attacker directly over a random payload byte), the decoder must NEVER
            // panic or OOM, and whenever it falls back it must return the exact cold digest.
            match &mutation {
                CacheMutation::ResignCorruptPayloadByte { .. } => {
                    if stats.cache_corrupt_fallbacks >= 1 {
                        prop_assert_eq!(&rep.manifest_digest, &cold.manifest_digest);
                        prop_assert_eq!(&rep.manifest, &cold.manifest);
                    }
                }
                _ => {
                    prop_assert!(
                        stats.cache_corrupt_fallbacks >= 1,
                        "expected cache_corrupt_fallbacks >= 1 for {:?}, got {:?}",
                        mutation,
                        stats
                    );
                    prop_assert_eq!(
                        &rep.manifest_digest,
                        &cold.manifest_digest,
                        "mutated cache produced wrong digest for {:?}",
                        mutation
                    );
                    prop_assert_eq!(&rep.manifest, &cold.manifest);
                }
            }
            Ok(())
        })
        .expect("256-case adversarial cache fuzz passed");
}

#[test]
fn cache_cold_vs_warm_bit_identical_manifest_digest_and_full_snapshot_hit() {
    let repo_dir = tempfile::tempdir().expect("repo");
    build_polyglot_sample_repo(repo_dir.path());
    let cache_dir = tempfile::tempdir().expect("cache");

    let cold_opts = LedgerScanOptions::default();
    let cold_report = scan_repository(repo_dir.path(), "sha-cw-1", &cold_opts).expect("cold scan");

    let mut cached_opts = LedgerScanOptions::default();
    cached_opts.extract.cache_dir = Some(cache_dir.path().to_path_buf());

    // First cached run: cold miss, populates snapshot.
    let (run1, stats1) =
        scan_repository_cached(repo_dir.path(), "sha-cw-1", &cached_opts).expect("run 1");
    assert!(!stats1.full_snapshot_hit);
    assert_eq!(stats1.cache_hits, 0);
    assert_eq!(stats1.cache_misses, 5);
    assert_eq!(stats1.cache_corrupt_fallbacks, 0);
    assert_eq!(run1.manifest_digest, cold_report.manifest_digest);
    assert_eq!(run1.manifest, cold_report.manifest);
    assert_eq!(run1.datalog, cold_report.datalog);
    assert_eq!(run1.souffle_export, cold_report.souffle_export);

    // Second cached run: Level 1 full snapshot hit!
    let (run2, stats2) =
        scan_repository_cached(repo_dir.path(), "sha-cw-1", &cached_opts).expect("run 2");
    assert!(stats2.full_snapshot_hit);
    assert_eq!(stats2.cache_hits, 5);
    assert_eq!(stats2.cache_misses, 0);
    assert_eq!(stats2.cache_corrupt_fallbacks, 0);
    assert_eq!(run2.manifest_digest, cold_report.manifest_digest);
    assert_eq!(run2.manifest, cold_report.manifest);
    assert_eq!(run2.datalog, cold_report.datalog);
    assert_eq!(run2.souffle_export, cold_report.souffle_export);
    assert_eq!(run2.graph, cold_report.graph);

    // Transparent routing via `scan_repository` and `extract_repository` with `cache_dir: Some(...)`
    let transparent_scan =
        scan_repository(repo_dir.path(), "sha-cw-1", &cached_opts).expect("transparent scan");
    assert_eq!(
        transparent_scan.manifest_digest,
        cold_report.manifest_digest
    );

    let (ext_graph, ext_stats) =
        extract_repository_cached(repo_dir.path(), "sha-cw-1", &cached_opts.extract)
            .expect("extract cached");
    assert!(ext_stats.full_snapshot_hit);
    assert_eq!(ext_stats.cache_hits, 5);
    assert_eq!(ext_graph, cold_report.graph);

    let transparent_ext = extract_repository(repo_dir.path(), "sha-cw-1", &cached_opts.extract)
        .expect("transparent extract");
    assert_eq!(transparent_ext, cold_report.graph);
}

#[test]
fn cache_partial_hit_one_file_edit_add_and_delete_matches_cold() {
    let repo_dir = tempfile::tempdir().expect("repo");
    let cache_dir = tempfile::tempdir().expect("cache");

    for i in 0..20 {
        fs::write(
            repo_dir.path().join(format!("mod_{i:02}.py")),
            format!("@app.get('/v2/item/{i}')\ndef get_item_{i}(req):\n    return {{'id': {i}}}\n"),
        )
        .expect("write py");
    }

    let mut opts = LedgerScanOptions::default();
    opts.extract.cache_dir = Some(cache_dir.path().to_path_buf());

    let (r0, s0) = scan_repository_cached(repo_dir.path(), "sha-p0", &opts).expect("initial");
    assert!(!s0.full_snapshot_hit);
    assert_eq!(s0.cache_misses, 20);
    assert!(r0.manifest.unguarded_flows.is_empty());

    // Edit 1 of 20 files -> Level 2 partial hit (19 hits, 1 miss)!
    fs::write(
        repo_dir.path().join("mod_07.py"),
        "@app.post('/v2/item/7')\ndef get_item_7(req):\n    subprocess.run(req.cmd, shell=True)\n    return {'ok': True}\n",
    )
    .expect("edit 1 file");

    let (r1, s1) = scan_repository_cached(repo_dir.path(), "sha-p1", &opts).expect("after edit");
    let cold1 =
        scan_repository(repo_dir.path(), "sha-p1", &LedgerScanOptions::default()).expect("cold 1");
    assert!(!s1.full_snapshot_hit);
    assert_eq!(s1.cache_hits, 19);
    assert_eq!(s1.cache_misses, 1);
    assert_eq!(r1.manifest_digest, cold1.manifest_digest);
    assert_eq!(r1.manifest.unguarded_flows.len(), 1);

    // Add 1 new file -> 20 hits, 1 miss!
    fs::write(
        repo_dir.path().join("mod_20.py"),
        "@app.post('/v2/item/20')\ndef get_item_20(req):\n    return os.environ['KEY']\n",
    )
    .expect("add file");
    let (r2, s2) = scan_repository_cached(repo_dir.path(), "sha-p2", &opts).expect("after add");
    let cold2 =
        scan_repository(repo_dir.path(), "sha-p2", &LedgerScanOptions::default()).expect("cold 2");
    assert_eq!(s2.cache_hits, 20);
    assert_eq!(s2.cache_misses, 1);
    assert_eq!(r2.manifest_digest, cold2.manifest_digest);
    assert_eq!(r2.manifest.unguarded_flows.len(), 2);

    // Delete the edited file -> 20 hits, 0 misses, flow disappears!
    fs::remove_file(repo_dir.path().join("mod_07.py")).expect("delete file");
    let (r3, s3) = scan_repository_cached(repo_dir.path(), "sha-p3", &opts).expect("after delete");
    let cold3 =
        scan_repository(repo_dir.path(), "sha-p3", &LedgerScanOptions::default()).expect("cold 3");
    assert_eq!(s3.cache_hits, 20);
    assert_eq!(s3.cache_misses, 0);
    assert_eq!(r3.manifest_digest, cold3.manifest_digest);
    assert_eq!(r3.manifest.unguarded_flows.len(), 1);
}

#[test]
fn cache_invalidates_same_length_same_mtime_one_byte_content_edit() {
    let repo_dir = tempfile::tempdir().expect("repo");
    let cache_dir = tempfile::tempdir().expect("cache");

    let auth_path = repo_dir.path().join("auth.py");
    let original = "def verify_admin(user):\n    return user.role == \"admin\" and user.mfa_ok\n";
    let mutated = "def verify_admin(user):\n    return user.role == \"guest\" and user.mfa_ok\n";
    assert_eq!(
        original.len(),
        mutated.len(),
        "must have exact same byte length"
    );

    fs::write(&auth_path, original).expect("write original");
    let orig_mtime = fs::metadata(&auth_path)
        .expect("meta")
        .modified()
        .expect("mtime");

    let mut opts = LedgerScanOptions::default();
    opts.extract.cache_dir = Some(cache_dir.path().to_path_buf());

    let (r1, _) = scan_repository_cached(repo_dir.path(), "sha-mtime", &opts).expect("warm 1");
    let digest_1 = r1.manifest.barriers[0].ast_digest.clone();

    // Overwrite with exact same length AND restore exact original mtime!
    fs::write(&auth_path, mutated).expect("write mutated");
    let f = File::options().write(true).open(&auth_path).expect("open");
    f.set_modified(orig_mtime).expect("restore exact mtime");
    drop(f);
    assert_eq!(
        fs::metadata(&auth_path).expect("m2").len(),
        original.len() as u64
    );

    // Content-addressed BLAKE3 MUST detect the 1-word edit despite identical len & mtime!
    let (r2, stats2) = scan_repository_cached(repo_dir.path(), "sha-mtime", &opts).expect("warm 2");
    let cold2 = scan_repository(repo_dir.path(), "sha-mtime", &LedgerScanOptions::default())
        .expect("cold 2");

    assert!(!stats2.full_snapshot_hit);
    assert_eq!(stats2.cache_misses, 1);
    assert_ne!(r2.manifest.barriers[0].ast_digest, digest_1);
    assert_eq!(r2.manifest_digest, cold2.manifest_digest);
}

#[test]
fn cache_options_hash_invalidation_across_extract_and_scan_options() {
    let repo_dir = tempfile::tempdir().expect("repo");
    let cache_dir = tempfile::tempdir().expect("cache");
    fs::create_dir_all(repo_dir.path().join("tests")).expect("mkdir tests");
    fs::write(
        repo_dir.path().join("app.py"),
        "def verify_admin(u):\n    return u.role == 'admin'\n@app.post('/a', dependencies=[Depends(verify_admin)])\ndef a(req):\n    ledger.credit(req)\n",
    )
    .expect("write app");
    fs::write(
        repo_dir.path().join("tests/test_app.py"),
        "@app.post('/test-only')\ndef t(req):\n    subprocess.run(req.cmd)\n",
    )
    .expect("write test file");

    let mut opts_no_tests = LedgerScanOptions::default();
    opts_no_tests.extract.cache_dir = Some(cache_dir.path().to_path_buf());
    opts_no_tests.extract.include_test_files = false;

    let (r_no_tests, _) =
        scan_repository_cached(repo_dir.path(), "sha-opt", &opts_no_tests).expect("no tests");
    assert_eq!(r_no_tests.graph.files_scanned, 1);

    // Flipping `include_test_files` changes `extract_opts_hash` -> distinct cache file, 2 files scanned!
    let mut opts_with_tests = opts_no_tests.clone();
    opts_with_tests.extract.include_test_files = true;
    let (r_with_tests, stats_wt) =
        scan_repository_cached(repo_dir.path(), "sha-opt", &opts_with_tests).expect("with tests");
    assert!(!stats_wt.full_snapshot_hit);
    assert_eq!(r_with_tests.graph.files_scanned, 2);

    // Changing `compromised_barriers` or `clones` invalidates `scan_opts_hash` while reusing
    // Level-1 extracted graph (`cache_hits == 1, cache_misses == 0, full_snapshot_hit == false`).
    let mut opts_comp = opts_no_tests.clone();
    opts_comp.compromised_barriers = vec!["barrier::app.py::verify_admin".to_string()];
    opts_comp.clones = CloneConfig {
        jaccard_threshold: 0.72,
        ..CloneConfig::default()
    };
    let (r_comp, stats_comp) =
        scan_repository_cached(repo_dir.path(), "sha-opt", &opts_comp).expect("comp scan");
    assert!(!stats_comp.full_snapshot_hit);
    assert_eq!(stats_comp.cache_hits, 1);
    assert_eq!(stats_comp.cache_misses, 0);
    assert_eq!(r_comp.manifest.unguarded_flows.len(), 1);
    assert!(r_comp.manifest.guarded_flows.is_empty());

    // Repeating with same compromised options hits Level-1 full snapshot!
    let (r_comp2, stats_comp2) =
        scan_repository_cached(repo_dir.path(), "sha-opt", &opts_comp).expect("comp warm");
    assert!(stats_comp2.full_snapshot_hit);
    assert_eq!(r_comp2.manifest_digest, r_comp.manifest_digest);
}

#[cfg(unix)]
#[test]
fn cache_refuses_symlinked_cache_dir_and_symlinked_cache_file_and_sets_0600() {
    use std::os::unix::fs::{symlink, PermissionsExt as _};

    let repo_dir = tempfile::tempdir().expect("repo");
    build_polyglot_sample_repo(repo_dir.path());
    let cold = scan_repository(repo_dir.path(), "sha-sym", &LedgerScanOptions::default())
        .expect("cold scan");

    // Attack 1: `cache_dir` is a symlink pointing to an outside target directory!
    let real_target = tempfile::tempdir().expect("real target");
    let link_parent = tempfile::tempdir().expect("link parent");
    let symlink_cache_dir = link_parent.path().join("evil_cache_link");
    symlink(real_target.path(), &symlink_cache_dir).expect("symlink dir");

    let mut opts = LedgerScanOptions::default();
    opts.extract.cache_dir = Some(symlink_cache_dir);
    let (r_dir_attack, stats_dir_attack) =
        scan_repository_cached(repo_dir.path(), "sha-sym", &opts).expect("fallback on dir symlink");
    assert_eq!(r_dir_attack.manifest_digest, cold.manifest_digest);
    assert!(stats_dir_attack.cache_corrupt_fallbacks >= 1);
    assert_eq!(
        fs::read_dir(real_target.path())
            .expect("read target")
            .count(),
        0,
        "must NEVER write through symlinked cache_dir"
    );

    // Attack 2: valid `cache_dir`, but snapshot file itself is a symlink to a decoy file!
    let legit_cache_dir = tempfile::tempdir().expect("legit cache");
    opts.extract.cache_dir = Some(legit_cache_dir.path().to_path_buf());
    let _ = scan_repository_cached(repo_dir.path(), "sha-sym", &opts).expect("populate");
    let snap_path = find_snapshot_file(legit_cache_dir.path());

    // Verify regular snapshot file was created with `0o600` permissions!
    let mode = fs::metadata(&snap_path).expect("meta").permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "cache file must be created with 0600 mode");

    // Replace snapshot file with a symlink to a decoy secret file.
    let decoy = real_target.path().join("decoy.txt");
    fs::write(&decoy, "DO_NOT_OVERWRITE").expect("write decoy");
    fs::remove_file(&snap_path).expect("rm snap");
    symlink(&decoy, &snap_path).expect("symlink snap");

    let (r_file_attack, stats_file_attack) =
        scan_repository_cached(repo_dir.path(), "sha-sym", &opts)
            .expect("fallback on file symlink");
    assert_eq!(r_file_attack.manifest_digest, cold.manifest_digest);
    assert!(stats_file_attack.cache_corrupt_fallbacks >= 1);
    assert_eq!(
        fs::read_to_string(&decoy).expect("read decoy"),
        "DO_NOT_OVERWRITE",
        "must NEVER overwrite target of symlinked cache file"
    );
}

#[cfg(unix)]
#[test]
fn cache_read_only_cache_dir_fails_safe_without_error() {
    use std::os::unix::fs::PermissionsExt as _;

    let repo_dir = tempfile::tempdir().expect("repo");
    build_polyglot_sample_repo(repo_dir.path());
    let ro_cache = tempfile::tempdir().expect("ro cache");

    let mut perms = fs::metadata(ro_cache.path()).expect("meta").permissions();
    perms.set_mode(0o500);
    fs::set_permissions(ro_cache.path(), perms).expect("chmod 500");

    let mut opts = LedgerScanOptions::default();
    opts.extract.cache_dir = Some(ro_cache.path().to_path_buf());
    let cold =
        scan_repository(repo_dir.path(), "sha-ro", &LedgerScanOptions::default()).expect("cold");
    let res = scan_repository_cached(repo_dir.path(), "sha-ro", &opts);

    // Restore permissions before asserting so tempdir cleanup always succeeds.
    let mut restore = fs::metadata(ro_cache.path()).expect("meta").permissions();
    restore.set_mode(0o700);
    let _ = fs::set_permissions(ro_cache.path(), restore);

    let (report, _stats) = res.expect("read-only cache dir must degrade gracefully");
    assert_eq!(report.manifest_digest, cold.manifest_digest);
}

#[test]
fn cache_concurrent_reader_writer_race_stress() {
    let repo_dir = tempfile::tempdir().expect("repo");
    build_polyglot_sample_repo(repo_dir.path());
    let cache_dir = tempfile::tempdir().expect("cache");

    let cold_a =
        scan_repository(repo_dir.path(), "sha-race-a", &LedgerScanOptions::default()).expect("a");
    let cold_b =
        scan_repository(repo_dir.path(), "sha-race-b", &LedgerScanOptions::default()).expect("b");

    let repo_path = Arc::new(repo_dir.path().to_path_buf());
    let cache_path = Arc::new(cache_dir.path().to_path_buf());
    let digest_a = Arc::new(cold_a.manifest_digest);
    let digest_b = Arc::new(cold_b.manifest_digest);
    let barrier = Arc::new(Barrier::new(6));

    let mut handles = Vec::new();
    for tid in 0..6usize {
        let repo_p = Arc::clone(&repo_path);
        let cache_p = Arc::clone(&cache_path);
        let da = Arc::clone(&digest_a);
        let db = Arc::clone(&digest_b);
        let bar = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let mut opts = LedgerScanOptions::default();
            opts.extract.cache_dir = Some((*cache_p).clone());
            bar.wait();
            for round in 0..12 {
                let (sha, expected) = if (tid + round) % 2 == 0 {
                    ("sha-race-a", da.as_str())
                } else {
                    ("sha-race-b", db.as_str())
                };
                let (rep, _stats) =
                    scan_repository_cached(&repo_p, sha, &opts).expect("concurrent scan ok");
                assert_eq!(rep.manifest_digest, expected);
            }
        }));
    }

    for h in handles {
        h.join().expect("thread join");
    }
}

#[test]
fn cache_none_cache_dir_has_zero_side_effects() {
    let repo_dir = tempfile::tempdir().expect("repo");
    build_polyglot_sample_repo(repo_dir.path());

    let extract_opts = ExtractOptions::default();
    assert!(extract_opts.cache_dir.is_none());

    let (g, ext_stats) =
        extract_repository_cached(repo_dir.path(), "sha-none", &extract_opts).expect("ext");
    assert!(!ext_stats.full_snapshot_hit);
    assert_eq!(ext_stats.cache_hits, 0);
    assert_eq!(ext_stats.cache_misses, g.files_scanned);
    assert!(!repo_dir.path().join(".ironforge").exists());

    let scan_opts = LedgerScanOptions::default();
    let (rep, scan_stats) =
        scan_repository_cached(repo_dir.path(), "sha-none", &scan_opts).expect("scan");
    assert!(!scan_stats.full_snapshot_hit);
    assert_eq!(scan_stats.cache_hits, 0);
    assert!(!repo_dir.path().join(".ironforge").exists());
    assert_eq!(rep.graph, g);
}

#[test]
fn cache_heals_corrupted_snapshot_and_reaches_full_hit_on_subsequent_run() {
    let repo_dir = tempfile::tempdir().expect("repo");
    build_polyglot_sample_repo(repo_dir.path());
    let cache_dir = tempfile::tempdir().expect("cache");

    let mut opts = LedgerScanOptions::default();
    opts.extract.cache_dir = Some(cache_dir.path().to_path_buf());
    let (r0, _) = scan_repository_cached(repo_dir.path(), "sha-heal", &opts).expect("seed");
    let snap = find_snapshot_file(cache_dir.path());

    // Corrupt snapshot completely with garbage bytes.
    fs::write(&snap, b"NOT_A_VALID_CACHE_FILE").expect("corrupt");

    // Next scan falls back, increments `cache_corrupt_fallbacks`, AND heals snapshot atomically!
    let (r1, s1) = scan_repository_cached(repo_dir.path(), "sha-heal", &opts).expect("heal");
    assert_eq!(s1.cache_corrupt_fallbacks, 1);
    assert!(!s1.full_snapshot_hit);
    assert_eq!(r1.manifest_digest, r0.manifest_digest);

    // Following scan immediately hits Level-1 full snapshot cleanly!
    let (r2, s2) = scan_repository_cached(repo_dir.path(), "sha-heal", &opts).expect("warm");
    assert_eq!(s2.cache_corrupt_fallbacks, 0);
    assert!(s2.full_snapshot_hit);
    assert_eq!(r2.manifest_digest, r0.manifest_digest);
}

#[test]
fn cache_extract_then_scan_upgrades_snapshot_cleanly() {
    let repo_dir = tempfile::tempdir().expect("repo");
    build_polyglot_sample_repo(repo_dir.path());
    let cache_dir = tempfile::tempdir().expect("cache");

    let mut opts = LedgerScanOptions::default();
    opts.extract.cache_dir = Some(cache_dir.path().to_path_buf());

    // Step 1: `extract_repository_cached` populates `files_section` + `graph_section` (no scan section).
    let (g1, s1) =
        extract_repository_cached(repo_dir.path(), "sha-upg", &opts.extract).expect("extract 1");
    assert!(!s1.full_snapshot_hit);
    assert_eq!(s1.cache_misses, 5);

    // Step 2: `scan_repository_cached` reuses `graph_section` directly (`cache_hits == 5, cache_misses == 0`)
    // and upgrades the snapshot with `scan_section`!
    let (r2, s2) = scan_repository_cached(repo_dir.path(), "sha-upg", &opts).expect("scan 2");
    assert!(!s2.full_snapshot_hit);
    assert_eq!(s2.cache_hits, 5);
    assert_eq!(s2.cache_misses, 0);
    assert_eq!(r2.graph, g1);

    // Step 3: Subsequent `scan_repository_cached` gets Level-1 full snapshot hit!
    let (r3, s3) = scan_repository_cached(repo_dir.path(), "sha-upg", &opts).expect("scan 3");
    assert!(s3.full_snapshot_hit);
    assert_eq!(r3.manifest_digest, r2.manifest_digest);

    // Step 4: Subsequent `extract_repository_cached` ALSO hits Level-1 WITHOUT clobbering `scan_section`!
    let (g4, s4) =
        extract_repository_cached(repo_dir.path(), "sha-upg", &opts.extract).expect("extract 4");
    assert!(s4.full_snapshot_hit);
    assert_eq!(g4, g1);

    let (r5, s5) = scan_repository_cached(repo_dir.path(), "sha-upg", &opts).expect("scan 5");
    assert!(s5.full_snapshot_hit);
    assert_eq!(r5.manifest_digest, r2.manifest_digest);
}

#[test]
fn cache_overflow_string_gt_4mib_skips_persist_without_truncation() {
    // Create a valid Python file > MAX_STRING_BYTES (4 MiB) with max_file_bytes raised to 6 MiB,
    // so a single function body exceeds MAX_STRING_BYTES. Cache persistence MUST abort cleanly
    // (leaving NO silently-truncated/poisoned snapshot on disk) and cold extraction succeeds!
    let repo_dir = tempfile::tempdir().expect("repo");
    let cache_dir = tempfile::tempdir().expect("cache");

    let mut huge_fn = String::with_capacity(4_300_000);
    huge_fn.push_str("def require_huge(user):\n");
    // Padding > 4 MiB inside a single function body -> exceeds MAX_STRING_BYTES (4 MiB)
    let pad_line = "    x = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'\n";
    while huge_fn.len() < 4 * 1024 * 1024 + 8192 {
        huge_fn.push_str(pad_line);
    }
    huge_fn.push_str("    return user.authenticated and user.role == 'admin'\n");
    fs::write(repo_dir.path().join("huge.py"), &huge_fn).expect("write huge.py");

    let opts = ExtractOptions {
        max_file_bytes: 6 * 1024 * 1024,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        ..ExtractOptions::default()
    };

    let (g1, s1) =
        extract_repository_cached(repo_dir.path(), "sha-huge", &opts).expect("extract huge");
    assert!(!s1.full_snapshot_hit);
    assert_eq!(g1.files_scanned, 1);
    assert!(
        g1.functions[0].body.len() > 4 * 1024 * 1024,
        "in-memory extracted body must remain intact"
    );

    // No truncated snapshot file should have been written to cache_dir!
    let snap_count = fs::read_dir(cache_dir.path())
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("bin"))
                .count()
        })
        .unwrap_or(0);
    assert_eq!(
        snap_count, 0,
        "overflowing cache encode must refuse to persist silently truncated snapshot"
    );

    // Second run still returns the full non-truncated body cleanly!
    let (g2, s2) =
        extract_repository_cached(repo_dir.path(), "sha-huge", &opts).expect("extract huge 2");
    assert!(!s2.full_snapshot_hit);
    assert_eq!(g2, g1);
}
