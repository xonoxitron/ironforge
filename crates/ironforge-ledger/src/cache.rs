//! Two-level content-addressed BLAKE3 incremental extraction & scan cache (`cache.rs`).
//!
//! Eliminates redundant parsing, AST digesting, clone shingling, and Datalog evaluation across
//! repeated repository scans without ever trusting `(mtime, file_len)` alone:
//! - **Level 1 (Whole-Repository Snapshot Hit):** Walks the repository, reads and SIMD-BLAKE3-hashes
//!   all supported files in parallel via `rayon`, computes `repo_tree_blake3`, verifies the trailing
//!   32-byte BLAKE3 integrity footer in constant time (`subtle::ConstantTimeEq`) BEFORE parsing a
//!   single byte, and parallel-decodes the precomputed [`ExtractedGraph`] / [`LedgerScanReport`].
//! - **Level 2 (Per-File Content-Addressed Partial Hit):** On partial repository edits, parses only
//!   the compact per-file index table (`(rel_path, file_blake3, blob_off, blob_len)`), decodes
//!   unchanged files' cached extraction outputs in parallel, re-extracts ONLY modified/added files,
//!   and persists the updated snapshot by copying unchanged raw blobs verbatim (zero re-encoding of
//!   unchanged files!).
//!
//! ## Security Defenses (`#![forbid(unsafe_code)]`)
//! - **Strict Integrity Verification:** Trailing 32-byte BLAKE3 verified via `subtle::ConstantTimeEq`
//!   before parsing any header or payload field.
//! - **Symlink & Non-Regular File Refusal:** Validates both `cache_dir` and cache files via
//!   `fs::symlink_metadata()` and opened-descriptor `file.metadata()`, refusing symlinks, FIFOs,
//!   sockets, and device nodes.
//! - **Atomic `0600` Writes:** Writes to a uniquely named temporary file opened with
//!   `OpenOptions::new().write(true).create_new(true)` (mode `0600` on Unix) and swaps via atomic
//!   `fs::rename()`.
//! - **Length-Bomb & Corruption Fail-Safe:** Enforces hard caps (`MAX_CACHE_FILE_BYTES = 64 MiB`,
//!   `MAX_CACHE_ENTRIES = 100_000`, `MAX_STRING_BYTES = 4 MiB`) and bounds-checked decoding; any
//!   tampering, truncation, schema mismatch, or unwritable cache directory increments
//!   [`CacheStats::cache_corrupt_fallbacks`] and falls back seamlessly to a clean cold extraction.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use intentseal_verify::canonicalize_jcs;
use ironforge_protocol::{
    FlowSourceKind, ObservedEdgeV1, ObservedSinkKind, SbmBarrier, SbmCloneFamily, SbmEntry,
    SbmGuardedFlow, SbmManifestV1, SbmOpaqueEscape, SbmSink, SbmUnguardedFlow, SinkTier,
    SBM_SCHEMA_V1,
};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq as _;

use crate::clones::{CloneAnalysisResult, CloneDriftFinding, FunctionFingerprint};
use crate::datalog::{
    BarrierMutatedFact, BoundaryExpansionFact, CloneDriftFact, DatalogResult, FxBuildHasher,
    OpaqueEscapeFact, ReachableFact, SouffleExport, SOUFFLE_PROGRAM_DL,
};
use crate::error::LedgerError;
use crate::extractor::imports::FileImport;
use crate::extractor::{
    collect_repo_file_paths, extract_repository_cold, extract_single_file,
    read_regular_file_checked, CallEdge, EntryBinding, ExtractOptions, ExtractedBarrierDetail,
    ExtractedFunction, ExtractedGraph, ExtractedSinkDetail, ExtractorState, FileExtractOutput,
    PendingRoute, ReadFileOutcome, SinkCategory, SinkSensitivityTier, SkippedFileKind,
    SkippedFileRecord, SourceLanguage,
};
use crate::{build_scan_report, LedgerScanOptions, LedgerScanReport};

/// 8-byte binary magic prefix identifying IRONFORGE v0.3+ extraction cache files.
pub const CACHE_MAGIC: [u8; 8] = *b"IFEC0001";

/// Binary cache schema version (bumped whenever extractor, sink, or import-resolver semantics change).
pub const EXTRACTOR_CACHE_SCHEMA_VER: u32 = 4;

/// Hard upper bound on cache file size read or written (64 MiB).
pub const MAX_CACHE_FILE_BYTES: usize = 64 * 1024 * 1024;

/// Hard upper bound on collection entry counts inside a binary cache file.
pub const MAX_CACHE_ENTRIES: usize = 100_000;

/// Hard upper bound on individual string length inside a binary cache file (4 MiB).
pub const MAX_STRING_BYTES: usize = 4 * 1024 * 1024;

const HEADER_LEN: usize = 133;
const FOOTER_LEN: usize = 32;
const BLAKE3_RAYON_THRESHOLD: usize = 128 * 1024;
const PARALLEL_CODEC_CHUNKS: usize = 8;
const PARALLEL_CODEC_MIN_ITEMS: usize = 32;
const MAX_CODEC_CHUNKS: usize = 64;

static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Telemetry returned by [`extract_repository_cached`] and [`scan_repository_cached`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheStats {
    /// Number of repository files served directly from verified content-addressed cache entries.
    pub cache_hits: usize,
    /// Number of repository files that required fresh extraction.
    pub cache_misses: usize,
    /// `true` when the Level-1 whole-repository snapshot matched (`repo_tree_blake3` + options hash).
    pub full_snapshot_hit: bool,
    /// Number of times a corrupt, tampered, incompatible, or unsafe cache artifact triggered clean
    /// fail-safe fallback to cold extraction.
    pub cache_corrupt_fallbacks: usize,
}

/// Walks and extracts `repo_root` using the content-addressed BLAKE3 incremental cache configured
/// in `options.cache_dir` (falling back cleanly to cold extraction when `cache_dir` is `None` or
/// when any cache integrity/security check fails).
pub fn extract_repository_cached(
    repo_root: &Path,
    commit_sha: impl Into<String>,
    options: &ExtractOptions,
) -> Result<(ExtractedGraph, CacheStats), LedgerError> {
    let commit_sha = commit_sha.into();
    let Some(cache_dir) = options.cache_dir.as_deref() else {
        let graph = extract_repository_cold(repo_root, commit_sha, options)?;
        let misses = graph.files_scanned;
        return Ok((
            graph,
            CacheStats {
                cache_hits: 0,
                cache_misses: misses,
                full_snapshot_hit: false,
                cache_corrupt_fallbacks: 0,
            },
        ));
    };

    let extract_opts_hash = compute_extract_options_hash(options);
    let cache_path = cache_snapshot_path(cache_dir, &extract_opts_hash);

    // Overlap repository walk+BLAKE3 hashing with snapshot load+constant-time BLAKE3 verification!
    let (hashed_res, load_outcome) = rayon::join(
        || walk_and_hash_repo_files(repo_root, options),
        || load_verified_cache(cache_dir, &cache_path),
    );
    let (hashed_files, skipped_files) = hashed_res?;
    let repo_tree_blake3 = compute_repo_tree_blake3(&hashed_files, &skipped_files);

    let mut stats = CacheStats::default();
    let mut cache_dir_usable = true;

    let verified = match load_outcome {
        CacheLoadOutcome::Hit(v) => Some(v),
        CacheLoadOutcome::Miss => None,
        CacheLoadOutcome::DirUnsafe => {
            cache_dir_usable = false;
            stats.cache_corrupt_fallbacks += 1;
            None
        }
        CacheLoadOutcome::CorruptOrIncompatible => {
            stats.cache_corrupt_fallbacks += 1;
            None
        }
    };

    // Level 1 Whole-Repo Extraction Snapshot Hit!
    if let Some(ref v) = verified {
        if v.header.extract_opts_hash == extract_opts_hash
            && v.header.repo_tree_blake3 == repo_tree_blake3
        {
            if let Some(mut graph) = decode_graph_section(v) {
                graph.commit_sha = commit_sha;
                stats.full_snapshot_hit = true;
                stats.cache_hits = hashed_files.len();
                stats.cache_misses = 0;
                return Ok((graph, stats));
            }
            stats.cache_corrupt_fallbacks += 1;
        }
    }

    // Level 2 Per-File Partial Hit (or cold miss).
    let (graph, encoded_files_section, hits, misses, index_corrupt) =
        extract_with_indexed_file_cache(
            &commit_sha,
            hashed_files,
            skipped_files,
            verified
                .as_ref()
                .filter(|v| v.header.extract_opts_hash == extract_opts_hash),
        );
    if index_corrupt {
        stats.cache_corrupt_fallbacks += 1;
    }
    stats.cache_hits = hits;
    stats.cache_misses = misses;
    stats.full_snapshot_hit = false;

    if cache_dir_usable {
        if let Some(ref files_bytes) = encoded_files_section {
            if let Some(encoded) = encode_snapshot_from_files_bytes(
                &extract_opts_hash,
                &repo_tree_blake3,
                None,
                files_bytes,
                &graph,
            ) {
                write_cache_atomic(cache_dir, &cache_path, &encoded);
            }
        }
    }

    Ok((graph, stats))
}

/// Executes a full Gate 2 repository scan (`extract` -> `clones` -> `datalog` -> `SBM/v1` +
/// Soufflé export) backed by the two-level content-addressed BLAKE3 cache in
/// `options.extract.cache_dir`.
///
/// Guarantees a 100% bit-identical [`LedgerScanReport`] and `manifest_digest` compared to cold
/// [`crate::scan_repository`].
pub fn scan_repository_cached(
    repo_root: &Path,
    commit_sha: impl Into<String>,
    options: &LedgerScanOptions,
) -> Result<(LedgerScanReport, CacheStats), LedgerError> {
    let commit_sha = commit_sha.into();
    let Some(cache_dir) = options.extract.cache_dir.as_deref() else {
        let graph = extract_repository_cold(repo_root, commit_sha.clone(), &options.extract)?;
        let misses = graph.files_scanned;
        let report = build_scan_report(graph, &commit_sha, options)?;
        return Ok((
            report,
            CacheStats {
                cache_hits: 0,
                cache_misses: misses,
                full_snapshot_hit: false,
                cache_corrupt_fallbacks: 0,
            },
        ));
    };

    let extract_opts_hash = compute_extract_options_hash(&options.extract);
    let scan_opts_hash = compute_scan_options_hash(options, &commit_sha);
    let cache_path = cache_snapshot_path(cache_dir, &extract_opts_hash);

    // 1. Overlap repository walk+BLAKE3 hashing with snapshot load+constant-time BLAKE3 check!
    let (hashed_res, load_outcome) = rayon::join(
        || walk_and_hash_repo_files(repo_root, &options.extract),
        || load_verified_cache(cache_dir, &cache_path),
    );
    let (hashed_files, skipped_files) = hashed_res?;
    let repo_tree_blake3 = compute_repo_tree_blake3(&hashed_files, &skipped_files);

    let mut stats = CacheStats::default();
    let mut cache_dir_usable = true;

    // 2. Inspect constant-time-verified snapshot outcome.
    let verified = match load_outcome {
        CacheLoadOutcome::Hit(v) => Some(v),
        CacheLoadOutcome::Miss => None,
        CacheLoadOutcome::DirUnsafe => {
            cache_dir_usable = false;
            stats.cache_corrupt_fallbacks += 1;
            None
        }
        CacheLoadOutcome::CorruptOrIncompatible => {
            stats.cache_corrupt_fallbacks += 1;
            None
        }
    };

    // 3. Level 1 Full-Snapshot Fast Path (both tree AND scan options match!).
    if let Some(ref v) = verified {
        if v.header.extract_opts_hash == extract_opts_hash
            && v.header.repo_tree_blake3 == repo_tree_blake3
            && v.header.has_scan_snapshot == 1
            && v.header.scan_opts_hash == scan_opts_hash
        {
            if let Some(report) = decode_full_scan_snapshot(v) {
                stats.full_snapshot_hit = true;
                stats.cache_hits = hashed_files.len();
                stats.cache_misses = 0;
                return Ok((report, stats));
            }
            stats.cache_corrupt_fallbacks += 1;
        }
    }

    // 4. Level 1 Extraction Hit (tree matches, only scan_opts/commit_sha differed or scan section
    //    absent): reuse `graph_section` AND copy raw `files_section` bytes verbatim!
    if let Some(ref v) = verified {
        if v.header.extract_opts_hash == extract_opts_hash
            && v.header.repo_tree_blake3 == repo_tree_blake3
        {
            let files_raw = v.files_section_slice();
            if let (Some(mut graph), Some(files_bytes)) = (decode_graph_section(v), files_raw) {
                graph.commit_sha = commit_sha.clone();
                let report = build_scan_report(graph, &commit_sha, options)?;
                stats.cache_hits = hashed_files.len();
                stats.cache_misses = 0;
                stats.full_snapshot_hit = false;
                if cache_dir_usable {
                    if let Some(encoded) = encode_snapshot_from_files_bytes(
                        &extract_opts_hash,
                        &repo_tree_blake3,
                        Some((&scan_opts_hash, &report)),
                        files_bytes,
                        &report.graph,
                    ) {
                        write_cache_atomic(cache_dir, &cache_path, &encoded);
                    }
                }
                return Ok((report, stats));
            }
            stats.cache_corrupt_fallbacks += 1;
        }
    }

    // 5. Level 2 Per-File Content-Addressed Partial Hit (or cold miss):
    //    Zero re-encoding of unchanged files and parallel decode of cached blobs!
    let (graph, encoded_files_section, hits, misses, index_corrupt) =
        extract_with_indexed_file_cache(
            &commit_sha,
            hashed_files,
            skipped_files,
            verified
                .as_ref()
                .filter(|v| v.header.extract_opts_hash == extract_opts_hash),
        );
    if index_corrupt {
        stats.cache_corrupt_fallbacks += 1;
    }
    stats.cache_hits = hits;
    stats.cache_misses = misses;
    stats.full_snapshot_hit = false;

    let report = build_scan_report(graph, &commit_sha, options)?;
    if cache_dir_usable {
        if let Some(ref files_bytes) = encoded_files_section {
            if let Some(encoded) = encode_snapshot_from_files_bytes(
                &extract_opts_hash,
                &repo_tree_blake3,
                Some((&scan_opts_hash, &report)),
                files_bytes,
                &report.graph,
            ) {
                write_cache_atomic(cache_dir, &cache_path, &encoded);
            }
        }
    }

    Ok((report, stats))
}

struct HashedRepoFile {
    rel_path: String,
    ext_lower: String,
    file_blake3: [u8; 32],
    content: String,
}

fn walk_and_hash_repo_files(
    repo_root: &Path,
    options: &ExtractOptions,
) -> Result<(Vec<HashedRepoFile>, Vec<SkippedFileRecord>), LedgerError> {
    let paths = collect_repo_file_paths(repo_root, options)?;
    let max_bytes = options.max_file_bytes as u64;

    let scanned: Vec<Result<HashedRepoFile, SkippedFileRecord>> = paths
        .into_par_iter()
        .map(|(rel_path, abs_path, ext_lower)| {
            match read_regular_file_checked(&rel_path, &abs_path, max_bytes) {
                ReadFileOutcome::Utf8(content) => {
                    let file_blake3 = *blake3::hash(content.as_bytes()).as_bytes();
                    Ok(HashedRepoFile {
                        rel_path,
                        ext_lower,
                        file_blake3,
                        content,
                    })
                }
                ReadFileOutcome::Skipped(record) => Err(record),
            }
        })
        .collect();

    let mut hashed = Vec::new();
    let mut skipped = Vec::new();
    for item in scanned {
        match item {
            Ok(hf) => hashed.push(hf),
            Err(rec) => skipped.push(rec),
        }
    }
    skipped.sort();
    skipped.dedup();
    Ok((hashed, skipped))
}

/// Level-2 indexed file cache extractor:
/// - Reads ONLY the tiny index table `(rel_path, file_blake3, blob_off, blob_len)` from `verified`.
/// - Decodes hit blobs AND extracts miss files in parallel across Rayon cores (zero redundant clones).
/// - Builds the next `files_section` byte buffer by copying unchanged raw blobs with `memcpy` and
///   encoding only newly extracted files!
fn extract_with_indexed_file_cache(
    commit_sha: &str,
    hashed_files: Vec<HashedRepoFile>,
    skipped_files: Vec<SkippedFileRecord>,
    verified: Option<&VerifiedCacheFile>,
) -> (ExtractedGraph, Option<Vec<u8>>, usize, usize, bool) {
    let mut index_corrupt = false;
    let mut cached_blobs: HashMap<(&str, [u8; 32]), &[u8], FxBuildHasher> =
        HashMap::with_hasher(FxBuildHasher);

    if let Some(v) = verified {
        if let Some(files_slice) = v.files_section_slice() {
            match parse_files_section_index(files_slice) {
                Some(entries) => {
                    cached_blobs.reserve(entries.len());
                    for (rel, hash, blob) in entries {
                        cached_blobs.insert((rel, hash), blob);
                    }
                }
                None => {
                    index_corrupt = true;
                }
            }
        } else {
            index_corrupt = true;
        }
    }

    enum FileWork<'a> {
        Hit {
            rel_path: String,
            file_blake3: [u8; 32],
            raw_blob: &'a [u8],
            fallback_ext: String,
            fallback_content: String,
        },
        Miss(HashedRepoFile),
    }

    let mut work: Vec<FileWork<'_>> = Vec::with_capacity(hashed_files.len());
    for hf in hashed_files {
        if let Some(&raw_blob) = cached_blobs.get(&(hf.rel_path.as_str(), hf.file_blake3)) {
            work.push(FileWork::Hit {
                rel_path: hf.rel_path,
                file_blake3: hf.file_blake3,
                raw_blob,
                fallback_ext: hf.ext_lower,
                fallback_content: hf.content,
            });
        } else {
            work.push(FileWork::Miss(hf));
        }
    }

    struct ProcessedFile<'a> {
        rel_path: String,
        file_blake3: [u8; 32],
        output: FileExtractOutput,
        /// Either borrowed verbatim from the prior snapshot (zero re-encode!) or freshly encoded.
        /// `None` if a field exceeded codec bounds (`MAX_STRING_BYTES` / `MAX_CACHE_ENTRIES`).
        encoded_blob: Option<BlobBytes<'a>>,
        was_hit: bool,
        had_corrupt_blob: bool,
    }

    enum BlobBytes<'a> {
        Borrowed(&'a [u8]),
        Owned(Vec<u8>),
    }

    impl BlobBytes<'_> {
        #[inline]
        fn as_slice(&self) -> &[u8] {
            match self {
                Self::Borrowed(s) => s,
                Self::Owned(v) => v.as_slice(),
            }
        }
    }

    let processed: Vec<ProcessedFile<'_>> = work
        .into_par_iter()
        .map(|item| match item {
            FileWork::Hit {
                rel_path,
                file_blake3,
                raw_blob,
                fallback_ext,
                fallback_content,
            } => {
                let mut r = BinReader::new(raw_blob);
                if let Some(output) = read_file_extract_output(&mut r) {
                    if r.remaining() == 0 {
                        return ProcessedFile {
                            rel_path,
                            file_blake3,
                            output,
                            encoded_blob: Some(BlobBytes::Borrowed(raw_blob)),
                            was_hit: true,
                            had_corrupt_blob: false,
                        };
                    }
                }
                // Individual blob decode failed -> clean per-file fallback!
                let output = extract_single_file(&rel_path, &fallback_ext, &fallback_content);
                let mut bw = BinWriter::with_capacity(256);
                write_file_extract_output(&mut bw, &output);
                ProcessedFile {
                    rel_path,
                    file_blake3,
                    output,
                    encoded_blob: bw.finish().map(BlobBytes::Owned),
                    was_hit: false,
                    had_corrupt_blob: true,
                }
            }
            FileWork::Miss(hf) => {
                let output = extract_single_file(&hf.rel_path, &hf.ext_lower, &hf.content);
                let mut bw = BinWriter::with_capacity(256);
                write_file_extract_output(&mut bw, &output);
                ProcessedFile {
                    rel_path: hf.rel_path,
                    file_blake3: hf.file_blake3,
                    output,
                    encoded_blob: bw.finish().map(BlobBytes::Owned),
                    was_hit: false,
                    had_corrupt_blob: false,
                }
            }
        })
        .collect();

    let mut hits = 0usize;
    let mut misses = 0usize;
    let mut total_blob_bytes = 0usize;
    let mut index_bytes_est = 4usize;
    let mut can_encode_files = processed.len() <= MAX_CACHE_ENTRIES;

    for pf in &processed {
        if pf.was_hit {
            hits += 1;
        } else {
            misses += 1;
        }
        if pf.had_corrupt_blob {
            index_corrupt = true;
        }
        if let Some(ref blob) = pf.encoded_blob {
            total_blob_bytes = total_blob_bytes.saturating_add(blob.as_slice().len());
            index_bytes_est = index_bytes_est.saturating_add(4 + pf.rel_path.len() + 32 + 8);
        } else {
            can_encode_files = false;
        }
    }

    if total_blob_bytes.saturating_add(index_bytes_est) > MAX_CACHE_FILE_BYTES {
        can_encode_files = false;
    }

    // Assemble next `files_section` (index table + contiguous raw blobs via fast `memcpy`) while
    // moving `FileExtractOutput` into `ExtractorState` with ZERO clones!
    if can_encode_files {
        let mut files_w =
            BinWriter::with_capacity(index_bytes_est.saturating_add(total_blob_bytes));
        if let Ok(count_u32) = u32::try_from(processed.len()) {
            files_w.write_u32(count_u32);
        } else {
            files_w.overflowed = true;
        }
        let mut blob_cursor: usize = 0;
        for pf in &processed {
            let blob_len = pf.encoded_blob.as_ref().map_or(0, |b| b.as_slice().len());
            files_w.write_str(&pf.rel_path);
            files_w.write_bytes_raw(&pf.file_blake3);
            if let (Ok(cur_u32), Ok(len_u32)) =
                (u32::try_from(blob_cursor), u32::try_from(blob_len))
            {
                files_w.write_u32(cur_u32);
                files_w.write_u32(len_u32);
            } else {
                files_w.overflowed = true;
            }
            blob_cursor = blob_cursor.saturating_add(blob_len);
        }
        let mut ctx = ExtractorState::new(commit_sha.to_string());
        for rec in skipped_files {
            ctx.record_skipped_file(rec);
        }
        for pf in processed {
            if let Some(ref blob) = pf.encoded_blob {
                files_w.write_bytes_raw(blob.as_slice());
            } else {
                files_w.overflowed = true;
            }
            ctx.merge_file_output(pf.output);
        }
        let graph = ctx.finalize();
        (graph, files_w.finish(), hits, misses, index_corrupt)
    } else {
        let mut ctx = ExtractorState::new(commit_sha.to_string());
        for rec in skipped_files {
            ctx.record_skipped_file(rec);
        }
        for pf in processed {
            ctx.merge_file_output(pf.output);
        }
        let graph = ctx.finalize();
        (graph, None, hits, misses, index_corrupt)
    }
}

type IndexedFileBlob<'a> = (&'a str, [u8; 32], &'a [u8]);

fn parse_files_section_index(slice: &[u8]) -> Option<Vec<IndexedFileBlob<'_>>> {
    let mut r = BinReader::new(slice);
    let count = r.read_u32()? as usize;
    if count > MAX_CACHE_ENTRIES {
        return None;
    }
    let mut raw_index: Vec<(&str, [u8; 32], usize, usize)> =
        Vec::with_capacity(count.min(r.remaining()));
    for _ in 0..count {
        let rel = r.read_str_ref()?;
        let hash = r.read_fixed::<32>()?;
        let rel_off = r.read_u32()? as usize;
        let len = r.read_u32()? as usize;
        raw_index.push((rel, hash, rel_off, len));
    }
    let blobs_base = r.pos;
    let blobs_slice = slice.get(blobs_base..)?;
    let mut out = Vec::with_capacity(raw_index.len());
    for (rel, hash, rel_off, len) in raw_index {
        let end = rel_off.checked_add(len)?;
        let blob = blobs_slice.get(rel_off..end)?;
        out.push((rel, hash, blob));
    }
    Some(out)
}

// =============================================================================
// HASHING & PATH HELPERS
// =============================================================================

#[derive(Serialize)]
struct CanonicalExtractOpts<'a> {
    ignore_dirs: Vec<&'a str>,
    max_file_bytes: usize,
    max_files: usize,
    include_test_files: bool,
}

fn compute_extract_options_hash(options: &ExtractOptions) -> [u8; 32] {
    let mut ignore_dirs: Vec<&str> = options.ignore_dirs.iter().map(String::as_str).collect();
    ignore_dirs.sort_unstable();
    ignore_dirs.dedup();
    let canonical = CanonicalExtractOpts {
        ignore_dirs,
        max_file_bytes: options.max_file_bytes,
        max_files: options.max_files,
        include_test_files: options.include_test_files,
    };
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ironforge.cache_opts.v3\0");
    if let Ok(jcs) = canonicalize_jcs(&canonical) {
        hasher.update(jcs.as_bytes());
    } else {
        hasher.update(&(options.max_file_bytes as u64).to_le_bytes());
        hasher.update(&(options.max_files as u64).to_le_bytes());
        hasher.update(&[u8::from(options.include_test_files)]);
    }
    *hasher.finalize().as_bytes()
}

#[derive(Serialize)]
struct CanonicalScanOpts<'a> {
    commit_sha: &'a str,
    clones_shingle_size: usize,
    clones_min_tokens: usize,
    clones_jaccard_bits: u64,
    clones_min_guarded: usize,
    clones_guarded_pct: u8,
    observed_edges: &'a [ObservedEdgeV1],
    compromised_barriers: Vec<&'a str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    extra_sbm_digests: Vec<String>,
    include_all_functions_in_clones: bool,
}

fn compute_scan_options_hash(options: &LedgerScanOptions, commit_sha: &str) -> [u8; 32] {
    let mut compromised: Vec<&str> = options
        .compromised_barriers
        .iter()
        .map(String::as_str)
        .collect();
    compromised.sort_unstable();
    compromised.dedup();

    let mut extra_sbm_digests: Vec<String> = options
        .extra_sbms
        .iter()
        .map(|sbm| {
            sbm.compute_digest()
                .unwrap_or_else(|_| format!("invalid:{}", sbm.schema))
        })
        .collect();
    extra_sbm_digests.sort_unstable();
    extra_sbm_digests.dedup();

    let canonical = CanonicalScanOpts {
        commit_sha,
        clones_shingle_size: options.clones.shingle_size,
        clones_min_tokens: options.clones.min_tokens,
        clones_jaccard_bits: options.clones.jaccard_threshold.to_bits(),
        clones_min_guarded: options.clones.min_guarded_siblings,
        clones_guarded_pct: options.clones.guarded_threshold_pct,
        observed_edges: &options.observed_edges,
        compromised_barriers: compromised,
        extra_sbm_digests,
        include_all_functions_in_clones: options.include_all_functions_in_clones,
    };
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ironforge.cache_scan_opts.v3\0");
    if let Ok(jcs) = canonicalize_jcs(&canonical) {
        hasher.update(jcs.as_bytes());
    } else {
        hasher.update(commit_sha.as_bytes());
        hasher.update(&options.clones.jaccard_threshold.to_bits().to_le_bytes());
    }
    *hasher.finalize().as_bytes()
}

fn compute_repo_tree_blake3(files: &[HashedRepoFile], skipped: &[SkippedFileRecord]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ironforge.repo_tree.v4\0");
    for hf in files {
        hasher.update(hf.rel_path.as_bytes());
        hasher.update(&[0u8]);
        hasher.update(&hf.file_blake3);
    }
    hasher.update(&[0xFFu8]);
    for sf in skipped {
        hasher.update(sf.file.as_bytes());
        hasher.update(&[0u8]);
        hasher.update(sf.kind.as_str().as_bytes());
        hasher.update(&[0u8]);
        hasher.update(sf.detail.as_bytes());
        hasher.update(&[u8::from(sf.has_bidi_or_tag_bytes)]);
    }
    *hasher.finalize().as_bytes()
}

fn cache_snapshot_path(cache_dir: &Path, extract_opts_hash: &[u8; 32]) -> PathBuf {
    let hex_full = hex::encode(extract_opts_hash);
    let prefix16 = &hex_full[..16];
    cache_dir.join(format!("scan-v4-{prefix16}.bin"))
}

fn blake3_bytes(data: &[u8]) -> [u8; 32] {
    if data.len() >= BLAKE3_RAYON_THRESHOLD {
        let mut h = blake3::Hasher::new();
        h.update_rayon(data);
        *h.finalize().as_bytes()
    } else {
        *blake3::hash(data).as_bytes()
    }
}

// =============================================================================
// HARDENED FILESYSTEM READ & ATOMIC `0600` WRITE
// =============================================================================

struct CacheHeader {
    extract_opts_hash: [u8; 32],
    repo_tree_blake3: [u8; 32],
    has_scan_snapshot: u8,
    scan_opts_hash: [u8; 32],
    files_off: usize,
    files_len: usize,
    graph_off: usize,
    graph_len: usize,
    scan_off: usize,
    scan_len: usize,
}

struct VerifiedCacheFile {
    raw: Vec<u8>,
    header: CacheHeader,
}

impl VerifiedCacheFile {
    fn files_section_slice(&self) -> Option<&[u8]> {
        let end = self.header.files_off.checked_add(self.header.files_len)?;
        self.raw.get(self.header.files_off..end)
    }
}

enum CacheLoadOutcome {
    Hit(VerifiedCacheFile),
    Miss,
    DirUnsafe,
    CorruptOrIncompatible,
}

fn check_cache_dir_safe_if_exists(cache_dir: &Path) -> Result<bool, ()> {
    match fs::symlink_metadata(cache_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                Err(())
            } else {
                Ok(true)
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(()),
    }
}

fn load_verified_cache(cache_dir: &Path, cache_path: &Path) -> CacheLoadOutcome {
    match check_cache_dir_safe_if_exists(cache_dir) {
        Ok(false) => return CacheLoadOutcome::Miss,
        Ok(true) => {}
        Err(()) => return CacheLoadOutcome::DirUnsafe,
    }

    let meta = match fs::symlink_metadata(cache_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return CacheLoadOutcome::Miss,
        Err(_) => return CacheLoadOutcome::CorruptOrIncompatible,
    };

    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return CacheLoadOutcome::CorruptOrIncompatible;
    }
    if meta.len() > MAX_CACHE_FILE_BYTES as u64 {
        return CacheLoadOutcome::CorruptOrIncompatible;
    }

    let Ok(file) = File::open(cache_path) else {
        return CacheLoadOutcome::CorruptOrIncompatible;
    };
    let Ok(fd_meta) = file.metadata() else {
        return CacheLoadOutcome::CorruptOrIncompatible;
    };
    if !fd_meta.is_file() || fd_meta.len() > MAX_CACHE_FILE_BYTES as u64 {
        return CacheLoadOutcome::CorruptOrIncompatible;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if meta.dev() != fd_meta.dev() || meta.ino() != fd_meta.ino() {
            return CacheLoadOutcome::CorruptOrIncompatible;
        }
    }

    let cap = (fd_meta.len() as usize).min(MAX_CACHE_FILE_BYTES);
    let mut raw = Vec::with_capacity(cap);
    let limit = (MAX_CACHE_FILE_BYTES as u64).saturating_add(1);
    if file.take(limit).read_to_end(&mut raw).is_err() {
        return CacheLoadOutcome::CorruptOrIncompatible;
    }
    if raw.len() > MAX_CACHE_FILE_BYTES || raw.len() < HEADER_LEN + FOOTER_LEN {
        return CacheLoadOutcome::CorruptOrIncompatible;
    }

    // Verify trailing 32-byte BLAKE3 integrity footer in constant time BEFORE parsing any field!
    let payload_end = raw.len() - FOOTER_LEN;
    let footer = &raw[payload_end..];
    let expected = blake3_bytes(&raw[..payload_end]);
    if !bool::from(expected.ct_eq(footer)) {
        return CacheLoadOutcome::CorruptOrIncompatible;
    }

    let Some(header) = parse_header(&raw[..payload_end]) else {
        return CacheLoadOutcome::CorruptOrIncompatible;
    };
    CacheLoadOutcome::Hit(VerifiedCacheFile { raw, header })
}

fn parse_header(payload: &[u8]) -> Option<CacheHeader> {
    let mut r = BinReader::new(payload);
    let magic = r.read_fixed::<8>()?;
    if magic != CACHE_MAGIC {
        return None;
    }
    let schema_ver = r.read_u32()?;
    if schema_ver != EXTRACTOR_CACHE_SCHEMA_VER {
        return None;
    }
    let extract_opts_hash = r.read_fixed::<32>()?;
    let repo_tree_blake3 = r.read_fixed::<32>()?;
    let has_scan_snapshot = r.read_u8()?;
    if has_scan_snapshot > 1 {
        return None;
    }
    let scan_opts_hash = r.read_fixed::<32>()?;
    let files_off = r.read_u32()? as usize;
    let files_len = r.read_u32()? as usize;
    let graph_off = r.read_u32()? as usize;
    let graph_len = r.read_u32()? as usize;
    let scan_off = r.read_u32()? as usize;
    let scan_len = r.read_u32()? as usize;

    let check_bounds = |off: usize, len: usize| -> Option<()> {
        if off < HEADER_LEN {
            return None;
        }
        let end = off.checked_add(len)?;
        if end > payload.len() {
            return None;
        }
        Some(())
    };
    check_bounds(files_off, files_len)?;
    check_bounds(graph_off, graph_len)?;
    check_bounds(scan_off, scan_len)?;
    if has_scan_snapshot == 0 && scan_len != 0 {
        return None;
    }
    if has_scan_snapshot == 1 && scan_len == 0 {
        return None;
    }

    Some(CacheHeader {
        extract_opts_hash,
        repo_tree_blake3,
        has_scan_snapshot,
        scan_opts_hash,
        files_off,
        files_len,
        graph_off,
        graph_len,
        scan_off,
        scan_len,
    })
}

fn write_cache_atomic(cache_dir: &Path, cache_path: &Path, bytes: &[u8]) {
    if bytes.len() > MAX_CACHE_FILE_BYTES {
        return;
    }

    match check_cache_dir_safe_if_exists(cache_dir) {
        Ok(true) => {}
        Ok(false) => {
            if fs::create_dir_all(cache_dir).is_err() {
                return;
            }
            if check_cache_dir_safe_if_exists(cache_dir) != Ok(true) {
                return;
            }
        }
        Err(()) => return,
    }

    if let Ok(meta) = fs::symlink_metadata(cache_path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return;
        }
    }

    let pid = std::process::id();
    for _ in 0..16 {
        let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = cache_dir.join(format!(".tmp-{pid}-{seq}.cache"));

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }

        match opts.open(&tmp_path) {
            Ok(mut file) => {
                let write_ok = file.write_all(bytes).and_then(|()| file.flush()).is_ok();
                drop(file);
                if !write_ok {
                    let _ = fs::remove_file(&tmp_path);
                    return;
                }
                if fs::rename(&tmp_path, cache_path).is_err() {
                    let _ = fs::remove_file(&tmp_path);
                }
                return;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return,
        }
    }
}

// =============================================================================
// COMPACT CHECKED SAFE-RUST BINARY CODEC + PARALLEL CHUNKED CODEC
// =============================================================================

struct BinWriter {
    buf: Vec<u8>,
    overflowed: bool,
}

impl BinWriter {
    fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap.min(MAX_CACHE_FILE_BYTES)),
            overflowed: false,
        }
    }

    fn finish(self) -> Option<Vec<u8>> {
        (!self.overflowed && self.buf.len() <= MAX_CACHE_FILE_BYTES).then_some(self.buf)
    }

    #[inline]
    fn write_u8(&mut self, v: u8) {
        if !self.overflowed {
            self.buf.push(v);
        }
    }

    #[inline]
    fn write_bool(&mut self, v: bool) {
        if !self.overflowed {
            self.buf.push(u8::from(v));
        }
    }

    #[inline]
    fn write_u16(&mut self, v: u16) {
        if !self.overflowed {
            self.buf.extend_from_slice(&v.to_le_bytes());
        }
    }

    #[inline]
    fn write_u32(&mut self, v: u32) {
        if !self.overflowed {
            self.buf.extend_from_slice(&v.to_le_bytes());
        }
    }

    #[inline]
    fn write_u64(&mut self, v: u64) {
        if !self.overflowed {
            self.buf.extend_from_slice(&v.to_le_bytes());
        }
    }

    #[inline]
    fn write_f64(&mut self, v: f64) {
        if !self.overflowed {
            self.buf.extend_from_slice(&v.to_le_bytes());
        }
    }

    #[inline]
    fn write_bytes_raw(&mut self, bytes: &[u8]) {
        if self.overflowed {
            return;
        }
        if self.buf.len().saturating_add(bytes.len()) > MAX_CACHE_FILE_BYTES {
            self.overflowed = true;
            return;
        }
        self.buf.extend_from_slice(bytes);
    }

    #[inline]
    fn write_str(&mut self, s: &str) {
        if self.overflowed {
            return;
        }
        if s.len() > MAX_STRING_BYTES {
            self.overflowed = true;
            return;
        }
        let Ok(len_u32) = u32::try_from(s.len()) else {
            self.overflowed = true;
            return;
        };
        if self.buf.len().saturating_add(4 + s.len()) > MAX_CACHE_FILE_BYTES {
            self.overflowed = true;
            return;
        }
        self.write_u32(len_u32);
        self.buf.extend_from_slice(s.as_bytes());
    }

    #[inline]
    fn write_opt_str(&mut self, opt: Option<&str>) {
        match opt {
            Some(s) => {
                self.write_u8(1);
                self.write_str(s);
            }
            None => self.write_u8(0),
        }
    }

    fn write_vec<T>(&mut self, items: &[T], mut f: impl FnMut(&mut Self, &T)) {
        if self.overflowed {
            return;
        }
        if items.len() > MAX_CACHE_ENTRIES {
            self.overflowed = true;
            return;
        }
        let Ok(len_u32) = u32::try_from(items.len()) else {
            self.overflowed = true;
            return;
        };
        self.write_u32(len_u32);
        for item in items {
            if self.overflowed {
                return;
            }
            f(self, item);
        }
    }

    fn write_chunked_vec<T: Sync>(&mut self, items: &[T], encode_item: fn(&mut Self, &T)) {
        if self.overflowed {
            return;
        }
        if items.len() > MAX_CACHE_ENTRIES {
            self.overflowed = true;
            return;
        }
        if items.len() < PARALLEL_CODEC_MIN_ITEMS {
            self.write_u32(1);
            let mut sub = BinWriter::with_capacity(items.len() * 64 + 4);
            sub.write_vec(items, encode_item);
            let Some(sub_buf) = sub.finish() else {
                self.overflowed = true;
                return;
            };
            let Ok(len_u32) = u32::try_from(sub_buf.len()) else {
                self.overflowed = true;
                return;
            };
            self.write_u32(len_u32);
            self.write_bytes_raw(&sub_buf);
            return;
        }
        let chunk_size = items.len().div_ceil(PARALLEL_CODEC_CHUNKS).max(1);
        let chunks: Vec<Option<Vec<u8>>> = items
            .par_chunks(chunk_size)
            .map(|chunk| {
                let mut sub = BinWriter::with_capacity(chunk.len() * 128 + 4);
                sub.write_vec(chunk, encode_item);
                sub.finish()
            })
            .collect();
        let Ok(chunk_count_u32) = u32::try_from(chunks.len()) else {
            self.overflowed = true;
            return;
        };
        self.write_u32(chunk_count_u32);
        for c_opt in &chunks {
            let Some(c) = c_opt else {
                self.overflowed = true;
                return;
            };
            let Ok(len_u32) = u32::try_from(c.len()) else {
                self.overflowed = true;
                return;
            };
            self.write_u32(len_u32);
        }
        for c in chunks.iter().flatten() {
            self.write_bytes_raw(c);
        }
    }
}

struct BinReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> BinReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    #[inline]
    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    #[inline]
    fn take_slice(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(len)?;
        let slice = self.data.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }

    #[inline]
    fn read_fixed<const N: usize>(&mut self) -> Option<[u8; N]> {
        let slice = self.take_slice(N)?;
        let mut arr = [0u8; N];
        arr.copy_from_slice(slice);
        Some(arr)
    }

    #[inline]
    fn read_u8(&mut self) -> Option<u8> {
        Some(self.read_fixed::<1>()?[0])
    }

    #[inline]
    fn read_bool(&mut self) -> Option<bool> {
        match self.read_u8()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }

    #[inline]
    fn read_u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.read_fixed::<2>()?))
    }

    #[inline]
    fn read_u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.read_fixed::<4>()?))
    }

    #[inline]
    fn read_u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.read_fixed::<8>()?))
    }

    #[inline]
    fn read_f64(&mut self) -> Option<f64> {
        Some(f64::from_le_bytes(self.read_fixed::<8>()?))
    }

    #[inline]
    fn read_str_ref(&mut self) -> Option<&'a str> {
        let len = self.read_u32()? as usize;
        if len > MAX_STRING_BYTES || len > self.remaining() {
            return None;
        }
        let slice = self.take_slice(len)?;
        std::str::from_utf8(slice).ok()
    }

    #[inline]
    fn read_string(&mut self) -> Option<String> {
        Some(self.read_str_ref()?.to_string())
    }

    #[inline]
    fn read_opt_string(&mut self) -> Option<Option<String>> {
        match self.read_u8()? {
            0 => Some(None),
            1 => Some(Some(self.read_string()?)),
            _ => None,
        }
    }

    fn read_vec<T>(&mut self, mut f: impl FnMut(&mut Self) -> Option<T>) -> Option<Vec<T>> {
        let count = self.read_u32()? as usize;
        if count > MAX_CACHE_ENTRIES {
            return None;
        }
        let mut out = Vec::with_capacity(count.min(self.remaining()));
        for _ in 0..count {
            out.push(f(self)?);
        }
        Some(out)
    }

    fn read_btreeset_string(&mut self) -> Option<BTreeSet<String>> {
        let count = self.read_u32()? as usize;
        if count > MAX_CACHE_ENTRIES {
            return None;
        }
        let mut out = BTreeSet::new();
        for _ in 0..count {
            out.insert(self.read_string()?);
        }
        Some(out)
    }

    fn read_chunked_vec<T: Send>(
        &mut self,
        decode_item: fn(&mut BinReader<'_>) -> Option<T>,
    ) -> Option<Vec<T>> {
        let num_chunks = self.read_u32()? as usize;
        if num_chunks == 0 || num_chunks > MAX_CODEC_CHUNKS {
            return None;
        }
        let mut lens = Vec::with_capacity(num_chunks);
        for _ in 0..num_chunks {
            lens.push(self.read_u32()? as usize);
        }
        let mut slices = Vec::with_capacity(num_chunks);
        for len in lens {
            slices.push(self.take_slice(len)?);
        }
        if num_chunks == 1 {
            let mut sub = BinReader::new(slices[0]);
            let v = sub.read_vec(decode_item)?;
            return (sub.remaining() == 0).then_some(v);
        }
        let decoded: Option<Vec<Vec<T>>> = slices
            .into_par_iter()
            .map(|slice| {
                let mut sub = BinReader::new(slice);
                let v = sub.read_vec(decode_item)?;
                (sub.remaining() == 0).then_some(v)
            })
            .collect();
        let parts = decoded?;
        let total: usize = parts.iter().map(Vec::len).sum();
        if total > MAX_CACHE_ENTRIES {
            return None;
        }
        let mut out = Vec::with_capacity(total);
        for part in parts {
            out.extend(part);
        }
        Some(out)
    }
}

// --- Enum Discriminant Codecs ---

fn encode_source_lang(v: SourceLanguage) -> u8 {
    match v {
        SourceLanguage::Python => 0,
        SourceLanguage::TypeScriptJavaScript => 1,
        SourceLanguage::Rust => 2,
        SourceLanguage::Go => 3,
        SourceLanguage::OpenApi => 4,
        SourceLanguage::Terraform => 5,
        SourceLanguage::KubernetesYaml => 6,
        SourceLanguage::JavaKotlin => 7,
        SourceLanguage::CCpp => 8,
    }
}

fn decode_source_lang(b: u8) -> Option<SourceLanguage> {
    match b {
        0 => Some(SourceLanguage::Python),
        1 => Some(SourceLanguage::TypeScriptJavaScript),
        2 => Some(SourceLanguage::Rust),
        3 => Some(SourceLanguage::Go),
        4 => Some(SourceLanguage::OpenApi),
        5 => Some(SourceLanguage::Terraform),
        6 => Some(SourceLanguage::KubernetesYaml),
        7 => Some(SourceLanguage::JavaKotlin),
        8 => Some(SourceLanguage::CCpp),
        _ => None,
    }
}

fn encode_sink_category(v: SinkCategory) -> u8 {
    match v {
        SinkCategory::IamPolicy => 0,
        SinkCategory::SecretsAccess => 1,
        SinkCategory::ShellExec => 2,
        SinkCategory::SqlRawOrLedger => 3,
        SinkCategory::ExternalEgress => 4,
        SinkCategory::DynamicEscape => 5,
    }
}

fn decode_sink_category(b: u8) -> Option<SinkCategory> {
    match b {
        0 => Some(SinkCategory::IamPolicy),
        1 => Some(SinkCategory::SecretsAccess),
        2 => Some(SinkCategory::ShellExec),
        3 => Some(SinkCategory::SqlRawOrLedger),
        4 => Some(SinkCategory::ExternalEgress),
        5 => Some(SinkCategory::DynamicEscape),
        _ => None,
    }
}

fn encode_sensitivity(v: SinkSensitivityTier) -> u8 {
    match v {
        SinkSensitivityTier::Tier0 => 0,
        SinkSensitivityTier::Tier1 => 1,
        SinkSensitivityTier::Tier2 => 2,
    }
}

fn decode_sensitivity(b: u8) -> Option<SinkSensitivityTier> {
    match b {
        0 => Some(SinkSensitivityTier::Tier0),
        1 => Some(SinkSensitivityTier::Tier1),
        2 => Some(SinkSensitivityTier::Tier2),
        _ => None,
    }
}

fn encode_sink_tier(v: SinkTier) -> u8 {
    match v {
        SinkTier::Tier0Iam => 0,
        SinkTier::Tier0Secret => 1,
        SinkTier::Tier0Exec => 2,
        SinkTier::Tier0Billing => 3,
        SinkTier::Tier1Standard => 4,
    }
}

fn decode_sink_tier(b: u8) -> Option<SinkTier> {
    match b {
        0 => Some(SinkTier::Tier0Iam),
        1 => Some(SinkTier::Tier0Secret),
        2 => Some(SinkTier::Tier0Exec),
        3 => Some(SinkTier::Tier0Billing),
        4 => Some(SinkTier::Tier1Standard),
        _ => None,
    }
}

fn encode_flow_source(v: FlowSourceKind) -> u8 {
    match v {
        FlowSourceKind::Static => 0,
        FlowSourceKind::OtelRuntime => 1,
    }
}

fn decode_flow_source(b: u8) -> Option<FlowSourceKind> {
    match b {
        0 => Some(FlowSourceKind::Static),
        1 => Some(FlowSourceKind::OtelRuntime),
        _ => None,
    }
}

fn encode_observed_sink_kind(v: ObservedSinkKind) -> u8 {
    match v {
        ObservedSinkKind::NetworkTls => 0,
        ObservedSinkKind::NetworkTcp => 1,
        ObservedSinkKind::FileRead => 2,
        ObservedSinkKind::FileWrite => 3,
        ObservedSinkKind::IpcPipe => 4,
        ObservedSinkKind::MemfdExec => 5,
        ObservedSinkKind::CloudApi => 6,
        ObservedSinkKind::AsyncBus => 7,
    }
}

fn decode_observed_sink_kind(b: u8) -> Option<ObservedSinkKind> {
    match b {
        0 => Some(ObservedSinkKind::NetworkTls),
        1 => Some(ObservedSinkKind::NetworkTcp),
        2 => Some(ObservedSinkKind::FileRead),
        3 => Some(ObservedSinkKind::FileWrite),
        4 => Some(ObservedSinkKind::IpcPipe),
        5 => Some(ObservedSinkKind::MemfdExec),
        6 => Some(ObservedSinkKind::CloudApi),
        7 => Some(ObservedSinkKind::AsyncBus),
        _ => None,
    }
}

// --- Domain Struct Codecs ---

fn write_sbm_entry(w: &mut BinWriter, e: &SbmEntry) {
    w.write_str(&e.id);
    w.write_str(&e.trust_zone);
    w.write_str(&e.route);
    w.write_str(&e.file);
}

fn read_sbm_entry(r: &mut BinReader<'_>) -> Option<SbmEntry> {
    Some(SbmEntry {
        id: r.read_string()?,
        trust_zone: r.read_string()?,
        route: r.read_string()?,
        file: r.read_string()?,
    })
}

fn write_sbm_barrier(w: &mut BinWriter, b: &SbmBarrier) {
    w.write_str(&b.id);
    w.write_str(&b.kind);
    w.write_str(&b.ast_digest);
    w.write_str(&b.policy_digest);
}

fn read_sbm_barrier(r: &mut BinReader<'_>) -> Option<SbmBarrier> {
    Some(SbmBarrier {
        id: r.read_string()?,
        kind: r.read_string()?,
        ast_digest: r.read_string()?,
        policy_digest: r.read_string()?,
    })
}

fn write_sbm_sink(w: &mut BinWriter, s: &SbmSink) {
    w.write_str(&s.id);
    w.write_u8(encode_sink_tier(s.tier));
    w.write_str(&s.resource);
    w.write_str(&s.iac_arn);
}

fn read_sbm_sink(r: &mut BinReader<'_>) -> Option<SbmSink> {
    Some(SbmSink {
        id: r.read_string()?,
        tier: decode_sink_tier(r.read_u8()?)?,
        resource: r.read_string()?,
        iac_arn: r.read_string()?,
    })
}

fn write_sbm_escape(w: &mut BinWriter, e: &SbmOpaqueEscape) {
    w.write_str(&e.id);
    w.write_str(&e.file);
    w.write_u32(e.line);
    w.write_str(&e.expression);
    w.write_opt_str(e.sink_hint.as_deref());
}

fn read_sbm_escape(r: &mut BinReader<'_>) -> Option<SbmOpaqueEscape> {
    Some(SbmOpaqueEscape {
        id: r.read_string()?,
        file: r.read_string()?,
        line: r.read_u32()?,
        expression: r.read_string()?,
        sink_hint: r.read_opt_string()?,
    })
}

fn write_barrier_detail(w: &mut BinWriter, b: &ExtractedBarrierDetail) {
    write_sbm_barrier(w, &b.barrier);
    w.write_str(&b.name);
    w.write_str(&b.file);
    w.write_u32(b.line);
    w.write_str(&b.raw_body);
}

fn read_barrier_detail(r: &mut BinReader<'_>) -> Option<ExtractedBarrierDetail> {
    Some(ExtractedBarrierDetail {
        barrier: read_sbm_barrier(r)?,
        name: r.read_string()?,
        file: r.read_string()?,
        line: r.read_u32()?,
        raw_body: r.read_string()?,
    })
}

fn write_sink_detail(w: &mut BinWriter, s: &ExtractedSinkDetail) {
    write_sbm_sink(w, &s.sink);
    w.write_u8(encode_sink_category(s.category));
    w.write_u8(encode_sensitivity(s.sensitivity));
    w.write_str(&s.file);
    w.write_u32(s.line);
    w.write_str(&s.snippet);
}

fn read_sink_detail(r: &mut BinReader<'_>) -> Option<ExtractedSinkDetail> {
    Some(ExtractedSinkDetail {
        sink: read_sbm_sink(r)?,
        category: decode_sink_category(r.read_u8()?)?,
        sensitivity: decode_sensitivity(r.read_u8()?)?,
        file: r.read_string()?,
        line: r.read_u32()?,
        snippet: r.read_string()?,
    })
}

fn write_extracted_fn(w: &mut BinWriter, f: &ExtractedFunction) {
    w.write_str(&f.id);
    w.write_str(&f.name);
    w.write_str(&f.file);
    w.write_u32(f.line);
    w.write_u8(encode_source_lang(f.language));
    w.write_str(&f.body);
    w.write_bool(f.is_barrier_def);
    w.write_bool(f.is_route_handler);
    w.write_vec(&f.attached_barriers, |w, s| w.write_str(s));
    w.write_vec(&f.barrier_names, |w, s| w.write_str(s));
    w.write_vec(&f.raw_callees, |w, (s, l)| {
        w.write_str(s);
        w.write_u32(*l);
    });
    w.write_vec(&f.direct_sinks, |w, s| w.write_str(s));
    w.write_vec(&f.direct_escapes, |w, s| w.write_str(s));
    w.write_vec(&f.async_produces, |w, s| w.write_str(s));
    w.write_vec(&f.async_consumes, |w, s| w.write_str(s));
}

fn read_extracted_fn(r: &mut BinReader<'_>) -> Option<ExtractedFunction> {
    Some(ExtractedFunction {
        id: r.read_string()?,
        name: r.read_string()?,
        file: r.read_string()?,
        line: r.read_u32()?,
        language: decode_source_lang(r.read_u8()?)?,
        body: r.read_string()?,
        is_barrier_def: r.read_bool()?,
        is_route_handler: r.read_bool()?,
        attached_barriers: r.read_vec(BinReader::read_string)?,
        barrier_names: r.read_vec(BinReader::read_string)?,
        raw_callees: r.read_vec(|r| Some((r.read_string()?, r.read_u32()?)))?,
        direct_sinks: r.read_vec(BinReader::read_string)?,
        direct_escapes: r.read_vec(BinReader::read_string)?,
        async_produces: r.read_vec(BinReader::read_string)?,
        async_consumes: r.read_vec(BinReader::read_string)?,
    })
}

fn write_file_import(w: &mut BinWriter, imp: &FileImport) {
    w.write_str(&imp.local_name);
    w.write_opt_str(imp.original_name.as_deref());
    w.write_str(&imp.module_spec);
}

fn read_file_import(r: &mut BinReader<'_>) -> Option<FileImport> {
    Some(FileImport {
        local_name: r.read_string()?,
        original_name: r.read_opt_string()?,
        module_spec: r.read_string()?,
    })
}

fn write_pending_route(w: &mut BinWriter, pr: &PendingRoute) {
    write_sbm_entry(w, &pr.entry);
    w.write_opt_str(pr.handler_name.as_deref());
    w.write_opt_str(pr.handler_node_id.as_deref());
    w.write_vec(&pr.barrier_names, |w, s| w.write_str(s));
    w.write_str(&pr.file);
}

fn read_pending_route(r: &mut BinReader<'_>) -> Option<PendingRoute> {
    Some(PendingRoute {
        entry: read_sbm_entry(r)?,
        handler_name: r.read_opt_string()?,
        handler_node_id: r.read_opt_string()?,
        barrier_names: r.read_vec(BinReader::read_string)?,
        file: r.read_string()?,
    })
}

fn write_file_extract_output(w: &mut BinWriter, out: &FileExtractOutput) {
    w.write_str(&out.rel_path);
    w.write_vec(&out.pending_routes, write_pending_route);
    w.write_vec(&out.barriers, write_barrier_detail);
    w.write_vec(&out.sinks, write_sink_detail);
    w.write_vec(&out.functions, write_extracted_fn);
    w.write_vec(&out.opaque_escapes, write_sbm_escape);
    w.write_vec(&out.node_escapes, |w, (a, b)| {
        w.write_str(a);
        w.write_str(b);
    });
    w.write_vec(&out.imports, write_file_import);
    w.write_u32(out.files_scanned as u32);
}

fn read_file_extract_output(r: &mut BinReader<'_>) -> Option<FileExtractOutput> {
    Some(FileExtractOutput {
        rel_path: r.read_string()?,
        pending_routes: r.read_vec(read_pending_route)?,
        barriers: r.read_vec(read_barrier_detail)?,
        sinks: r.read_vec(read_sink_detail)?,
        functions: r.read_vec(read_extracted_fn)?,
        opaque_escapes: r.read_vec(read_sbm_escape)?,
        node_escapes: r.read_vec(|r| Some((r.read_string()?, r.read_string()?)))?,
        imports: r.read_vec(read_file_import)?,
        files_scanned: r.read_u32()? as usize,
    })
}

fn encode_skipped_file_kind(k: SkippedFileKind) -> u8 {
    match k {
        SkippedFileKind::NonUtf8Source => 0,
        SkippedFileKind::ExceedsMaxBytes => 1,
        SkippedFileKind::SymlinkRefused => 2,
        SkippedFileKind::NonRegularFile => 3,
        SkippedFileKind::IoError => 4,
    }
}

fn decode_skipped_file_kind(b: u8) -> Option<SkippedFileKind> {
    match b {
        0 => Some(SkippedFileKind::NonUtf8Source),
        1 => Some(SkippedFileKind::ExceedsMaxBytes),
        2 => Some(SkippedFileKind::SymlinkRefused),
        3 => Some(SkippedFileKind::NonRegularFile),
        4 => Some(SkippedFileKind::IoError),
        _ => None,
    }
}

fn write_skipped_file_record(w: &mut BinWriter, s: &SkippedFileRecord) {
    w.write_str(&s.file);
    w.write_u8(encode_skipped_file_kind(s.kind));
    w.write_str(&s.detail);
    match s.byte_len {
        Some(n) => {
            w.write_bool(true);
            w.write_u64(n);
        }
        None => {
            w.write_bool(false);
        }
    }
    w.write_bool(s.has_bidi_or_tag_bytes);
}

fn read_skipped_file_record(r: &mut BinReader<'_>) -> Option<SkippedFileRecord> {
    let file = r.read_string()?;
    let kind = decode_skipped_file_kind(r.read_u8()?)?;
    let detail = r.read_string()?;
    let byte_len = if r.read_bool()? {
        Some(r.read_u64()?)
    } else {
        None
    };
    let has_bidi_or_tag_bytes = r.read_bool()?;
    Some(SkippedFileRecord {
        file,
        kind,
        detail,
        byte_len,
        has_bidi_or_tag_bytes,
    })
}

fn write_extracted_graph(w: &mut BinWriter, g: &ExtractedGraph) {
    w.write_str(&g.commit_sha);
    w.write_vec(&g.entries, write_sbm_entry);
    w.write_vec(&g.entry_bindings, |w, b| {
        w.write_str(&b.entry_id);
        w.write_str(&b.handler_node_id);
        w.write_vec(&b.barrier_ids, |w, s| w.write_str(s));
    });
    w.write_vec(&g.barriers, write_barrier_detail);
    w.write_vec(&g.sinks, write_sink_detail);
    // Parallel-chunked encoding/decoding of the heavy function table!
    w.write_chunked_vec(&g.functions, write_extracted_fn);
    w.write_vec(&g.call_edges, |w, e| {
        w.write_str(&e.caller);
        w.write_str(&e.callee);
        w.write_str(&e.file);
        w.write_u32(e.line);
    });
    w.write_vec(&g.opaque_escapes, write_sbm_escape);
    w.write_vec(&g.node_escapes, |w, (a, b)| {
        w.write_str(a);
        w.write_str(b);
    });
    w.write_u32(g.files_scanned as u32);
    w.write_vec(&g.skipped_files, write_skipped_file_record);
}

fn read_extracted_graph(r: &mut BinReader<'_>) -> Option<ExtractedGraph> {
    Some(ExtractedGraph {
        commit_sha: r.read_string()?,
        entries: r.read_vec(read_sbm_entry)?,
        entry_bindings: r.read_vec(|r| {
            Some(EntryBinding {
                entry_id: r.read_string()?,
                handler_node_id: r.read_string()?,
                barrier_ids: r.read_vec(BinReader::read_string)?,
            })
        })?,
        barriers: r.read_vec(read_barrier_detail)?,
        sinks: r.read_vec(read_sink_detail)?,
        functions: r.read_chunked_vec(read_extracted_fn)?,
        call_edges: r.read_vec(|r| {
            Some(CallEdge {
                caller: r.read_string()?,
                callee: r.read_string()?,
                file: r.read_string()?,
                line: r.read_u32()?,
            })
        })?,
        opaque_escapes: r.read_vec(read_sbm_escape)?,
        node_escapes: r.read_vec(|r| Some((r.read_string()?, r.read_string()?)))?,
        files_scanned: r.read_u32()? as usize,
        skipped_files: r.read_vec(read_skipped_file_record)?,
    })
}

fn write_guarded_flow(w: &mut BinWriter, f: &SbmGuardedFlow) {
    w.write_str(&f.entry_id);
    w.write_str(&f.barrier_id);
    w.write_str(&f.sink_id);
    w.write_u8(encode_flow_source(f.source_kind));
}

fn read_guarded_flow(r: &mut BinReader<'_>) -> Option<SbmGuardedFlow> {
    Some(SbmGuardedFlow {
        entry_id: r.read_string()?,
        barrier_id: r.read_string()?,
        sink_id: r.read_string()?,
        source_kind: decode_flow_source(r.read_u8()?)?,
    })
}

fn write_unguarded_flow(w: &mut BinWriter, f: &SbmUnguardedFlow) {
    w.write_str(&f.entry_id);
    w.write_str(&f.sink_id);
    w.write_u8(encode_flow_source(f.source_kind));
}

fn read_unguarded_flow(r: &mut BinReader<'_>) -> Option<SbmUnguardedFlow> {
    Some(SbmUnguardedFlow {
        entry_id: r.read_string()?,
        sink_id: r.read_string()?,
        source_kind: decode_flow_source(r.read_u8()?)?,
    })
}

fn write_observed_edge(w: &mut BinWriter, e: &ObservedEdgeV1) {
    w.write_str(&e.schema);
    w.write_str(&e.ocsf_version);
    w.write_u32(e.class_uid);
    w.write_str(&e.trace_id);
    w.write_u64(e.observed_at_ms);
    w.write_str(&e.node_spiffe_id);
    w.write_str(&e.source_proc);
    w.write_opt_str(e.source_elf_build_id.as_deref());
    w.write_opt_str(e.source_entry_hint.as_deref());
    w.write_str(&e.sink_uri);
    w.write_u8(encode_observed_sink_kind(e.sink_kind));
    w.write_opt_str(e.lineage_hex.as_deref());
    w.write_u32(e.taint_c);
    w.write_u16(e.taint_i);
    w.write_u64(e.count);
    w.write_u64(e.first_seen_ms);
    w.write_u64(e.last_seen_ms);
    w.write_bool(e.matches_bundle_baseline);
    w.write_opt_str(e.reproducer_ref.as_deref());
}

fn read_observed_edge(r: &mut BinReader<'_>) -> Option<ObservedEdgeV1> {
    Some(ObservedEdgeV1 {
        schema: r.read_string()?,
        ocsf_version: r.read_string()?,
        class_uid: r.read_u32()?,
        trace_id: r.read_string()?,
        observed_at_ms: r.read_u64()?,
        node_spiffe_id: r.read_string()?,
        source_proc: r.read_string()?,
        source_elf_build_id: r.read_opt_string()?,
        source_entry_hint: r.read_opt_string()?,
        sink_uri: r.read_string()?,
        sink_kind: decode_observed_sink_kind(r.read_u8()?)?,
        lineage_hex: r.read_opt_string()?,
        taint_c: r.read_u32()?,
        taint_i: r.read_u16()?,
        count: r.read_u64()?,
        first_seen_ms: r.read_u64()?,
        last_seen_ms: r.read_u64()?,
        matches_bundle_baseline: r.read_bool()?,
        reproducer_ref: r.read_opt_string()?,
    })
}

fn write_fingerprint_entry(w: &mut BinWriter, entry: &(&str, &FunctionFingerprint)) {
    let (k, fp) = *entry;
    w.write_str(k);
    w.write_str(&fp.fn_id);
    w.write_vec(&fp.normalized_tokens, |w, s| w.write_str(s));
    w.write_u32(fp.shingles.len() as u32);
    for s in &fp.shingles {
        w.write_str(s);
    }
    w.write_vec(&fp.minhash, |w, &v| w.write_u64(v));
    w.write_bool(fp.has_barrier);
}

fn read_fingerprint_entry(r: &mut BinReader<'_>) -> Option<(String, FunctionFingerprint)> {
    let key = r.read_string()?;
    let fp = FunctionFingerprint {
        fn_id: r.read_string()?,
        normalized_tokens: r.read_vec(BinReader::read_string)?,
        shingles: r.read_btreeset_string()?,
        minhash: r.read_vec(BinReader::read_u64)?,
        has_barrier: r.read_bool()?,
    };
    Some((key, fp))
}

fn encode_manifest_and_digest(report: &LedgerScanReport) -> Option<Vec<u8>> {
    let mut w = BinWriter::with_capacity(16 * 1024);
    let m = &report.manifest;
    w.write_str(&m.schema);
    w.write_str(&m.commit_sha);
    w.write_vec(&m.entries, write_sbm_entry);
    w.write_vec(&m.barriers, write_sbm_barrier);
    w.write_vec(&m.sinks, write_sbm_sink);
    w.write_vec(&m.guarded_flows, write_guarded_flow);
    w.write_vec(&m.unguarded_flows, write_unguarded_flow);
    w.write_vec(&m.clone_families, |w, c| {
        w.write_str(&c.fn_id);
        w.write_str(&c.family_hash);
        w.write_bool(c.has_barrier);
    });
    w.write_vec(&m.opaque_escapes, write_sbm_escape);
    w.write_vec(&m.observed_edges, write_observed_edge);
    w.write_str(&report.manifest_digest);
    w.finish()
}

fn decode_manifest_and_digest(slice: &[u8]) -> Option<(SbmManifestV1, String)> {
    let mut r = BinReader::new(slice);
    let schema = r.read_string()?;
    if schema != SBM_SCHEMA_V1 {
        return None;
    }
    let manifest = SbmManifestV1 {
        schema,
        commit_sha: r.read_string()?,
        entries: r.read_vec(read_sbm_entry)?,
        barriers: r.read_vec(read_sbm_barrier)?,
        sinks: r.read_vec(read_sbm_sink)?,
        guarded_flows: r.read_vec(read_guarded_flow)?,
        unguarded_flows: r.read_vec(read_unguarded_flow)?,
        clone_families: r.read_vec(|r| {
            Some(SbmCloneFamily {
                fn_id: r.read_string()?,
                family_hash: r.read_string()?,
                has_barrier: r.read_bool()?,
            })
        })?,
        opaque_escapes: r.read_vec(read_sbm_escape)?,
        observed_edges: r.read_vec(read_observed_edge)?,
    };
    let manifest_digest = r.read_string()?;
    if !manifest_digest
        .strip_prefix("blake3:")
        .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
    {
        return None;
    }
    (r.remaining() == 0).then_some((manifest, manifest_digest))
}

fn encode_datalog_and_souffle(report: &LedgerScanReport) -> Option<Vec<u8>> {
    let mut w = BinWriter::with_capacity(16 * 1024);
    let d = &report.datalog;
    w.write_u32(d.fixpoint_iterations as u32);
    w.write_vec(&d.reachable, |w, f| {
        w.write_str(&f.entry_id);
        w.write_str(&f.sink_id);
        w.write_u8(encode_flow_source(f.source_kind));
    });
    w.write_vec(&d.guarded_flows, write_guarded_flow);
    w.write_vec(&d.unguarded_flows, write_unguarded_flow);
    w.write_vec(&d.opaque_escapes, |w, f| {
        w.write_str(&f.entry_id);
        w.write_str(&f.site_id);
        w.write_u8(encode_flow_source(f.source_kind));
    });
    w.write_vec(&d.boundary_expansions, |w, f| {
        w.write_str(&f.entry_id);
        w.write_str(&f.sink_id);
        w.write_u8(encode_sink_tier(f.tier));
    });
    w.write_vec(&d.clone_authz_drift, |w, f| {
        w.write_str(&f.fn_missing);
        w.write_str(&f.family_hash);
    });
    w.write_vec(&d.barrier_mutations, |w, f| {
        w.write_str(&f.barrier_id);
        w.write_str(&f.old_ast_digest);
        w.write_str(&f.new_ast_digest);
        w.write_str(&f.old_policy_digest);
        w.write_str(&f.new_policy_digest);
    });
    if report.souffle_export.facts.len() > MAX_CACHE_ENTRIES {
        return None;
    }
    let facts_len = u32::try_from(report.souffle_export.facts.len()).ok()?;
    w.write_u32(facts_len);
    for (name, content) in &report.souffle_export.facts {
        w.write_str(name);
        w.write_str(content);
    }
    w.finish()
}

fn decode_datalog_and_souffle(slice: &[u8]) -> Option<(DatalogResult, SouffleExport)> {
    let mut r = BinReader::new(slice);
    let datalog = DatalogResult {
        fixpoint_iterations: r.read_u32()? as usize,
        reachable: r.read_vec(|r| {
            Some(ReachableFact {
                entry_id: r.read_string()?,
                sink_id: r.read_string()?,
                source_kind: decode_flow_source(r.read_u8()?)?,
            })
        })?,
        guarded_flows: r.read_vec(read_guarded_flow)?,
        unguarded_flows: r.read_vec(read_unguarded_flow)?,
        opaque_escapes: r.read_vec(|r| {
            Some(OpaqueEscapeFact {
                entry_id: r.read_string()?,
                site_id: r.read_string()?,
                source_kind: decode_flow_source(r.read_u8()?)?,
            })
        })?,
        boundary_expansions: r.read_vec(|r| {
            Some(BoundaryExpansionFact {
                entry_id: r.read_string()?,
                sink_id: r.read_string()?,
                tier: decode_sink_tier(r.read_u8()?)?,
            })
        })?,
        clone_authz_drift: r.read_vec(|r| {
            Some(CloneDriftFact {
                fn_missing: r.read_string()?,
                family_hash: r.read_string()?,
            })
        })?,
        barrier_mutations: r.read_vec(|r| {
            Some(BarrierMutatedFact {
                barrier_id: r.read_string()?,
                old_ast_digest: r.read_string()?,
                new_ast_digest: r.read_string()?,
                old_policy_digest: r.read_string()?,
                new_policy_digest: r.read_string()?,
            })
        })?,
    };
    let facts_count = r.read_u32()? as usize;
    if facts_count > MAX_CACHE_ENTRIES {
        return None;
    }
    let mut facts = BTreeMap::new();
    for _ in 0..facts_count {
        let k = r.read_string()?;
        let v = r.read_string()?;
        facts.insert(k, v);
    }
    let souffle_export = SouffleExport {
        program_dl: SOUFFLE_PROGRAM_DL.to_string(),
        facts,
    };
    (r.remaining() == 0).then_some((datalog, souffle_export))
}

fn encode_clone_analysis(ca: &CloneAnalysisResult) -> Option<Vec<u8>> {
    let mut w = BinWriter::with_capacity(16 * 1024);
    w.write_vec(&ca.sbm_clone_families, |w, c| {
        w.write_str(&c.fn_id);
        w.write_str(&c.family_hash);
        w.write_bool(c.has_barrier);
    });
    w.write_vec(&ca.drift_findings, |w, f| {
        w.write_str(&f.fn_missing_barrier);
        w.write_str(&f.file);
        w.write_u32(f.line);
        w.write_str(&f.family_hash);
        w.write_vec(&f.guarded_siblings, |w, s| w.write_str(s));
        w.write_u32(f.total_siblings as u32);
        w.write_u8(f.guarded_pct);
        w.write_f64(f.max_jaccard_similarity);
        w.write_f64(f.minhash_similarity);
    });
    let fp_entries: Vec<(&str, &FunctionFingerprint)> = ca
        .fingerprints
        .iter()
        .map(|(k, v)| (k.as_str(), v))
        .collect();
    w.write_chunked_vec(&fp_entries, write_fingerprint_entry);
    w.finish()
}

fn decode_clone_analysis(slice: &[u8]) -> Option<CloneAnalysisResult> {
    let mut r = BinReader::new(slice);
    let sbm_clone_families = r.read_vec(|r| {
        Some(SbmCloneFamily {
            fn_id: r.read_string()?,
            family_hash: r.read_string()?,
            has_barrier: r.read_bool()?,
        })
    })?;
    let drift_findings = r.read_vec(|r| {
        Some(CloneDriftFinding {
            fn_missing_barrier: r.read_string()?,
            file: r.read_string()?,
            line: r.read_u32()?,
            family_hash: r.read_string()?,
            guarded_siblings: r.read_vec(BinReader::read_string)?,
            total_siblings: r.read_u32()? as usize,
            guarded_pct: r.read_u8()?,
            max_jaccard_similarity: r.read_f64()?,
            minhash_similarity: r.read_f64()?,
        })
    })?;
    let fp_vec = r.read_chunked_vec(read_fingerprint_entry)?;
    if r.remaining() != 0 {
        return None;
    }
    let fingerprints: BTreeMap<String, FunctionFingerprint> = fp_vec.into_iter().collect();
    Some(CloneAnalysisResult {
        sbm_clone_families,
        drift_findings,
        fingerprints,
    })
}

fn encode_scan_section(report: &LedgerScanReport) -> Option<Vec<u8>> {
    // Encode all 3 independent sub-sections in parallel!
    let ((man_opt, dl_opt), ca_opt) = rayon::join(
        || {
            rayon::join(
                || encode_manifest_and_digest(report),
                || encode_datalog_and_souffle(report),
            )
        },
        || encode_clone_analysis(&report.clone_analysis),
    );
    let man_buf = man_opt?;
    let dl_buf = dl_opt?;
    let ca_buf = ca_opt?;
    let man_len = u32::try_from(man_buf.len()).ok()?;
    let dl_len = u32::try_from(dl_buf.len()).ok()?;
    let ca_len = u32::try_from(ca_buf.len()).ok()?;
    let mut w = BinWriter::with_capacity(12 + man_buf.len() + dl_buf.len() + ca_buf.len());
    w.write_u32(man_len);
    w.write_u32(dl_len);
    w.write_u32(ca_len);
    w.write_bytes_raw(&man_buf);
    w.write_bytes_raw(&dl_buf);
    w.write_bytes_raw(&ca_buf);
    w.finish()
}

fn encode_snapshot_from_files_bytes(
    extract_opts_hash: &[u8; 32],
    repo_tree_blake3: &[u8; 32],
    scan_snapshot: Option<(&[u8; 32], &LedgerScanReport)>,
    files_section_bytes: &[u8],
    graph: &ExtractedGraph,
) -> Option<Vec<u8>> {
    // Encode `graph_section` and `scan_section` concurrently!
    let (graph_opt, scan_opt) = rayon::join(
        || {
            let mut gw = BinWriter::with_capacity(32 * 1024);
            write_extracted_graph(&mut gw, graph);
            gw.finish()
        },
        || scan_snapshot.map(|(hash, report)| encode_scan_section(report).map(|b| (*hash, b))),
    );

    let graph_bytes = graph_opt?;
    let (has_scan_snapshot, scan_opts_hash, scan_bytes) = match scan_opt {
        Some(Some((hash, bytes))) => (1u8, hash, bytes),
        Some(None) => return None,
        None => (0u8, [0u8; 32], Vec::new()),
    };

    let files_off = HEADER_LEN;
    let files_len = files_section_bytes.len();
    let graph_off = files_off.checked_add(files_len)?;
    let graph_len = graph_bytes.len();
    let scan_off = graph_off.checked_add(graph_len)?;
    let scan_len = scan_bytes.len();

    let total_payload = scan_off.checked_add(scan_len)?;
    let total_file = total_payload.checked_add(FOOTER_LEN)?;
    if total_file > MAX_CACHE_FILE_BYTES {
        return None;
    }

    let mut w = BinWriter::with_capacity(total_file);
    w.write_bytes_raw(&CACHE_MAGIC);
    w.write_u32(EXTRACTOR_CACHE_SCHEMA_VER);
    w.write_bytes_raw(extract_opts_hash);
    w.write_bytes_raw(repo_tree_blake3);
    w.write_u8(has_scan_snapshot);
    w.write_bytes_raw(&scan_opts_hash);
    w.write_u32(u32::try_from(files_off).ok()?);
    w.write_u32(u32::try_from(files_len).ok()?);
    w.write_u32(u32::try_from(graph_off).ok()?);
    w.write_u32(u32::try_from(graph_len).ok()?);
    w.write_u32(u32::try_from(scan_off).ok()?);
    w.write_u32(u32::try_from(scan_len).ok()?);
    debug_assert_eq!(w.buf.len(), HEADER_LEN);

    w.write_bytes_raw(files_section_bytes);
    w.write_bytes_raw(&graph_bytes);
    w.write_bytes_raw(&scan_bytes);

    let footer = blake3_bytes(&w.buf);
    w.write_bytes_raw(&footer);
    w.finish()
}

fn decode_graph_section(v: &VerifiedCacheFile) -> Option<ExtractedGraph> {
    let slice = v
        .raw
        .get(v.header.graph_off..v.header.graph_off.checked_add(v.header.graph_len)?)?;
    let mut r = BinReader::new(slice);
    let graph = read_extracted_graph(&mut r)?;
    (r.remaining() == 0).then_some(graph)
}

fn decode_full_scan_snapshot(v: &VerifiedCacheFile) -> Option<LedgerScanReport> {
    let graph_end = v.header.graph_off.checked_add(v.header.graph_len)?;
    let scan_end = v.header.scan_off.checked_add(v.header.scan_len)?;
    let graph_slice = v.raw.get(v.header.graph_off..graph_end)?;
    let scan_slice = v.raw.get(v.header.scan_off..scan_end)?;

    let mut sr = BinReader::new(scan_slice);
    let man_len = sr.read_u32()? as usize;
    let dl_len = sr.read_u32()? as usize;
    let ca_len = sr.read_u32()? as usize;
    let man_slice = sr.take_slice(man_len)?;
    let dl_slice = sr.take_slice(dl_len)?;
    let ca_slice = sr.take_slice(ca_len)?;
    if sr.remaining() != 0 {
        return None;
    }

    // Decode all 4 independent sections (`graph`, `manifest`, `datalog+souffle`, `clones`)
    // concurrently across Rayon cores!
    let ((graph_opt, man_opt), (dl_opt, ca_opt)) = rayon::join(
        || {
            rayon::join(
                || {
                    let mut r = BinReader::new(graph_slice);
                    let g = read_extracted_graph(&mut r)?;
                    (r.remaining() == 0).then_some(g)
                },
                || decode_manifest_and_digest(man_slice),
            )
        },
        || {
            rayon::join(
                || decode_datalog_and_souffle(dl_slice),
                || decode_clone_analysis(ca_slice),
            )
        },
    );

    let graph = graph_opt?;
    let (manifest, manifest_digest) = man_opt?;
    let (datalog, souffle_export) = dl_opt?;
    let clone_analysis = ca_opt?;

    Some(LedgerScanReport {
        manifest,
        manifest_digest,
        graph,
        datalog,
        clone_analysis,
        souffle_export,
    })
}
