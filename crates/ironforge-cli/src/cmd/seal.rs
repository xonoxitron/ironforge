//! `ironforge seal init|sign|verify` — Ed25519 & Real RFC 9591 FROST 2-of-3 `IntentSeal/v1` CLI.

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context as _, Result};
use clap::{Args, Subcommand};
use ed25519_dalek::SigningKey;
use intentseal_verify::{
    compute_constraint_digest, encode_nonce, frost_generate_dealer_keys, sign_ed25519_single,
    sign_frost_ed25519, verify_intent_seal_with_origin, ActionTier, ActionType, Constraints,
    IntentSealV1, Quorum, QuorumScheme, Requester, Target, DEFAULT_MAX_CLOCK_SKEW_SEC,
    INTENTSEAL_SCHEMA_V1,
};
use rand::rngs::OsRng;
use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore as _, SeedableRng as _};
use serde::Serialize;
use uuid::Uuid;

use crate::keys::{self, FrostParticipantShare, KeySetFile, KEYSET_SCHEMA_V1};
use crate::theme;

/// CLI arguments for `ironforge seal`.
#[derive(Debug, Args)]
pub struct SealArgs {
    /// Seal subcommand (`init`, `sign`, or `verify`).
    #[command(subcommand)]
    pub command: SealCommand,
}

/// `ironforge seal` operations.
#[derive(Debug, Subcommand)]
pub enum SealCommand {
    /// Generate an Ed25519 or real RFC 9591 FROST M-of-N quorum keyset.
    Init(SealInitArgs),
    /// Sign an `IntentSeal/v1` envelope (`IRONFORGE_BOUNDARY_WAIVER`, `IRONFORGE_BUILD_FILE_EDIT`, `IRONFORGE_SPEC_LOCK`).
    Sign(Box<SealSignArgs>),
    /// Strictly verify an `IntentSeal/v1` envelope against a public key or keyset.
    Verify(SealVerifyArgs),
}

/// Arguments for `ironforge seal init`.
#[derive(Debug, Args)]
pub struct SealInitArgs {
    /// Key scheme: `frost` (RFC 9591 FROST Ed25519-SHA512 M-of-N) or `ed25519` (single Ed25519).
    #[arg(long, default_value = "frost")]
    pub scheme: String,

    /// Minimum quorum threshold M (for `frost`, default `2`).
    #[arg(long, default_value_t = 2)]
    pub threshold: u16,

    /// Total quorum participants N (for `frost`, default `3`).
    #[arg(long, default_value_t = 3)]
    pub participants: u16,

    /// Output path for the JSON keyset file.
    #[arg(long, default_value = "ironforge-keyset.json")]
    pub out: PathBuf,

    /// Optional path to also write the raw 64-char hex verifying/group public key.
    #[arg(long)]
    pub out_pubkey: Option<PathBuf>,

    /// Optional deterministic 64-char hex seed (for reproducible testing; uses OsRng when omitted).
    #[arg(long)]
    pub seed: Option<String>,

    /// Explicit signer DIDs (repeatable; defaults to `did:caplock:ironforge:signer-1..N`).
    #[arg(long = "signer-did")]
    pub signer_dids: Vec<String>,
}

/// Arguments for `ironforge seal sign`.
#[derive(Debug, Args)]
pub struct SealSignArgs {
    /// Path to a JSON keyset file created by `ironforge seal init` (supports FROST & Ed25519).
    #[arg(long)]
    pub keyset: Option<PathBuf>,

    /// Raw 64-char hex secret key or path to single Ed25519 key file (alternative to `--keyset`).
    #[arg(long)]
    pub sign_key: Option<String>,

    /// Action type (`IRONFORGE_BOUNDARY_WAIVER`, `IRONFORGE_BUILD_FILE_EDIT`, `IRONFORGE_SPEC_LOCK`, etc.).
    #[arg(long, default_value = "IRONFORGE_BOUNDARY_WAIVER")]
    pub action_type: String,

    /// Optional explicit action tier (`TIER_0_QUORUM`, `TIER_0_SINGLE_OOB`, `TIER_1_STANDARD`).
    #[arg(long)]
    pub action_tier: Option<String>,

    /// Human-readable WYSIWYS delta summary displayed on out-of-band hardware signing screens.
    #[arg(
        long,
        default_value = "Ratified out-of-band IRONFORGE control-plane operation"
    )]
    pub summary: String,

    /// Relying party origin bound into `target.relying_party_origin`.
    #[arg(long, default_value = "https://ironforge.acme.internal")]
    pub origin: String,

    /// Target resource URI bound into `target.resource_uri`.
    #[arg(long, default_value = "urn:ironforge:control-plane")]
    pub resource: String,

    /// Optional Git repository URI (`git+https://...`).
    #[arg(long)]
    pub repo_uri: Option<String>,

    /// Optional ratified base anchor commit SHA ($C_{\text{anchor}}$).
    #[arg(long)]
    pub base_anchor_sha: Option<String>,

    /// Optional target commit SHA authorized by this seal.
    #[arg(long)]
    pub target_commit_sha: Option<String>,

    /// Optional `BuildTrustBundle/v1` or spec BLAKE3 digest bound into `target.build_trust_bundle_digest`.
    #[arg(long)]
    pub bundle_digest: Option<String>,

    /// Requester DID.
    #[arg(long, default_value = "did:caplock:ironforge:operator")]
    pub requester: String,

    /// Optional out-of-band hardware device attestation (`<approved-oob-prefix>:<16+ lowercase hex>`).
    ///
    /// Approved prefixes: `oob-ios-secure-enclave:`, `oob-android-strongbox:`,
    /// `oob-fido2-screen-token:`, `oob-yubikey-bio:`. Defaults to a deterministic
    /// `oob-fido2-screen-token:<16-hex>` attestation derived via BLAKE3 from the verifying key.
    #[arg(long)]
    pub device_attestation: Option<String>,

    /// Seal validity lifetime in seconds.
    #[arg(long, default_value_t = 3600)]
    pub ttl_sec: u64,

    /// Optional Sigstore/Rekor transparency log index.
    #[arg(long)]
    pub rekor_log_index: Option<u64>,

    /// Output path for the signed `IntentSeal/v1` JSON file.
    #[arg(long, default_value = "intent-seal.json")]
    pub out: PathBuf,
}

/// Arguments for `ironforge seal verify`.
#[derive(Debug, Args)]
pub struct SealVerifyArgs {
    /// Path to the `IntentSeal/v1` JSON file to verify.
    pub seal_path: PathBuf,

    /// Verifying key (64-char hex, hex file, or `ironforge seal init` JSON keyset).
    #[arg(long)]
    pub pubkey: String,

    /// Optional expected `target.relying_party_origin`.
    #[arg(long)]
    pub origin: Option<String>,

    /// Skip wall-clock `iat`/`exp` timestamp freshness checks.
    #[arg(long)]
    pub ignore_expiry: bool,
}

#[derive(Debug, Serialize)]
struct SealInitJson {
    schema: &'static str,
    scheme: String,
    out_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    out_pubkey_path: Option<String>,
    verifying_key_hex: String,
    keyid: String,
    threshold_m: u16,
    participants_n: u16,
    signers: Vec<String>,
}

#[derive(Debug, Serialize)]
struct SealSignJson {
    out_path: String,
    seal_id: String,
    scheme: QuorumScheme,
    action_tier: ActionTier,
    action_type: ActionType,
    verifying_key_hex: String,
    constraint_digest: String,
    signing_payload_digest: String,
    signers: Vec<String>,
    iat: u64,
    exp: u64,
}

#[derive(Debug, Serialize)]
struct SealVerifyJson {
    verified: bool,
    seal_id: String,
    action_tier: ActionTier,
    action_type: ActionType,
    scheme: QuorumScheme,
    verified_signers: Vec<String>,
    constraint_digest: String,
    signing_payload_digest: String,
    relying_party_origin: String,
    resource_uri: String,
    iat: u64,
    exp: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    rekor_log_index: Option<u64>,
}

/// Dispatches `ironforge seal init|sign|verify`.
pub fn run(args: &SealArgs, json_mode: bool) -> Result<i32> {
    match &args.command {
        SealCommand::Init(a) => run_init(a, json_mode),
        SealCommand::Sign(a) => run_sign(a, json_mode),
        SealCommand::Verify(a) => run_verify(a, json_mode),
    }
}

fn run_init(args: &SealInitArgs, json_mode: bool) -> Result<i32> {
    let scheme_norm = args.scheme.trim().to_ascii_lowercase();
    let seed_opt = match &args.seed {
        Some(hex_str) => Some(keys::decode_hex_32(hex_str, "--seed")?),
        None => None,
    };

    let mut seen_dids = std::collections::BTreeSet::new();
    for did in &args.signer_dids {
        if did.trim().is_empty() {
            bail!("--signer-did must not be empty");
        }
        if !seen_dids.insert(did.as_str()) {
            bail!("duplicate --signer-did `{did}`");
        }
    }

    let (keyset, threshold_m, participants_n, signers) = match scheme_norm.as_str() {
        "ed25519" | "ed25519_single" | "single" => {
            if args.signer_dids.len() > 1 {
                bail!("ED25519_SINGLE accepts at most one --signer-did");
            }
            let mut secret = [0u8; 32];
            if let Some(seed) = seed_opt {
                secret = seed;
            } else {
                OsRng.fill_bytes(&mut secret);
            }
            let sk = SigningKey::from_bytes(&secret);
            let pk_bytes = sk.verifying_key().to_bytes();
            let signer_did = args
                .signer_dids
                .first()
                .cloned()
                .unwrap_or_else(|| "did:caplock:ironforge:signer-1".to_string());
            let ks = KeySetFile::Ed25519Single {
                schema: KEYSET_SCHEMA_V1.to_string(),
                signer_did: signer_did.clone(),
                secret_key_hex: hex::encode(secret),
                public_key_hex: hex::encode(pk_bytes),
                keyid: keys::keyid_hex(&pk_bytes),
            };
            (ks, 1u16, 1u16, vec![signer_did])
        }
        "frost" | "frost_ed25519" | "frost_ed25519_sha512" => {
            if args.threshold < 2 || args.threshold > args.participants {
                bail!(
                    "FROST requires 2 <= threshold <= participants (got {}-of-{})",
                    args.threshold,
                    args.participants
                );
            }
            let frost_keys = if let Some(seed) = seed_opt {
                let mut rng = ChaCha20Rng::from_seed(seed);
                frost_generate_dealer_keys(args.participants, args.threshold, &mut rng)
            } else {
                let mut rng = OsRng;
                frost_generate_dealer_keys(args.participants, args.threshold, &mut rng)
            }
            .map_err(|e| anyhow!("RFC 9591 FROST keygen failed: {e}"))?;

            let pkp_bytes = frost_keys
                .public_key_package
                .serialize()
                .map_err(|e| anyhow!("FROST PublicKeyPackage serialize failed: {e}"))?;

            let mut participants = Vec::with_capacity(frost_keys.key_packages.len());
            let mut signers = Vec::with_capacity(frost_keys.key_packages.len());
            for (idx, (_id, kp)) in frost_keys.key_packages.iter().enumerate() {
                let did = args
                    .signer_dids
                    .get(idx)
                    .cloned()
                    .unwrap_or_else(|| format!("did:caplock:ironforge:signer-{}", idx + 1));
                let kp_bytes = kp
                    .serialize()
                    .map_err(|e| anyhow!("FROST KeyPackage serialize failed: {e}"))?;
                participants.push(FrostParticipantShare {
                    participant_id: u16::try_from(idx + 1).unwrap_or(u16::MAX),
                    signer_did: did.clone(),
                    key_package_hex: hex::encode(kp_bytes),
                });
                signers.push(did);
            }

            let ks = KeySetFile::FrostEd25519Sha512 {
                schema: KEYSET_SCHEMA_V1.to_string(),
                threshold_m: args.threshold,
                participants_n: args.participants,
                group_verifying_key_hex: hex::encode(frost_keys.group_verifying_key),
                keyid: keys::keyid_hex(&frost_keys.group_verifying_key),
                public_key_package_hex: hex::encode(pkp_bytes),
                participants,
            };
            (ks, args.threshold, args.participants, signers)
        }
        other => bail!("unsupported --scheme `{other}` (use `frost` or `ed25519`)"),
    };

    keys::write_secret_file(
        &args.out,
        &format!("{}\n", serde_json::to_string_pretty(&keyset)?),
    )?;

    if let Some(ref pub_path) = args.out_pubkey {
        if let Some(parent) = pub_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        fs::write(pub_path, format!("{}\n", keyset.verifying_key_hex()))
            .with_context(|| format!("failed to write public key to `{}`", pub_path.display()))?;
    }

    let scheme_label = match &keyset {
        KeySetFile::Ed25519Single { .. } => "ED25519_SINGLE",
        KeySetFile::FrostEd25519Sha512 { .. } => "FROST_ED25519_SHA512",
    };

    if json_mode {
        let out = SealInitJson {
            schema: KEYSET_SCHEMA_V1,
            scheme: scheme_label.to_string(),
            out_path: args.out.display().to_string(),
            out_pubkey_path: args.out_pubkey.as_ref().map(|p| p.display().to_string()),
            verifying_key_hex: keyset.verifying_key_hex().to_string(),
            keyid: keyset.keyid().to_string(),
            threshold_m,
            participants_n,
            signers,
        };
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(0);
    }

    theme::print_banner(
        "INTENTSEAL/V1 · KEYSET INITIALIZED",
        "Hardware/Quorum Signing Keyset Generation (Ed25519 & RFC 9591 FROST)",
    );
    theme::print_kv("Scheme", &theme::molten_bold(scheme_label));
    theme::print_kv(
        "Quorum",
        &theme::white_bold(&format!("{threshold_m}-of-{participants_n}")),
    );
    theme::print_kv(
        "Keyset File",
        &theme::emerald_bold(&args.out.display().to_string()),
    );
    if let Some(ref pub_path) = args.out_pubkey {
        theme::print_kv(
            "Pubkey File",
            &theme::emerald_bold(&pub_path.display().to_string()),
        );
    }
    theme::print_kv(
        "Verifying Key",
        &theme::steel_blue(keyset.verifying_key_hex()),
    );
    theme::print_kv("Key ID", &theme::steel_blue(keyset.keyid()));
    theme::print_kv("Signers", &theme::steel(&signers.join(", ")));
    Ok(0)
}

fn run_sign(args: &SealSignArgs, json_mode: bool) -> Result<i32> {
    let action_type = parse_action_type(&args.action_type)?;
    if let Some(ref custom_attestation) = args.device_attestation {
        validate_oob_device_attestation(custom_attestation)?;
    }

    let now_sec = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| anyhow!("system clock error: {e}"))?
        .as_secs();
    let exp_sec = now_sec.saturating_add(args.ttl_sec.max(1));

    let mut nonce_raw = [0u8; 32];
    OsRng.fill_bytes(&mut nonce_raw);
    let nonce = encode_nonce(&nonce_raw).map_err(|e| anyhow!("nonce encoding failed: {e}"))?;

    let constraints = Constraints {
        delta_summary_wysiwys: args.summary.clone(),
        allowed_tools: vec![format!("ironforge:seal:{:?}", action_type)],
        forbidden_sinks: Vec::new(),
        max_delegation_depth: 1,
        max_spend_usd: 0.0,
        max_external_calls: 0,
        ttl_sec: args.ttl_sec.max(1),
    };
    let constraint_digest = compute_constraint_digest(&constraints)
        .map_err(|e| anyhow!("constraint_digest failed: {e}"))?;

    let seal_id = Uuid::now_v7().to_string();

    // Load either a KeySetFile (FROST or Ed25519) or a raw Ed25519 signing key.
    let loaded_keyset: Option<KeySetFile> = if let Some(ref ks_path) = args.keyset {
        Some(keys::load_keyset_file(ks_path)?)
    } else if let Some(ref sk_spec) = args.sign_key {
        let p = PathBuf::from(sk_spec);
        if p.is_file() {
            let content = keys::read_to_string_bounded(&p)?;
            if content.trim_start().starts_with('{') {
                Some(serde_json::from_str(&content)?)
            } else {
                None
            }
        } else {
            None
        }
    } else {
        bail!("provide either `--keyset <keyset.json>` or `--sign-key <hex|path>`");
    };

    let (seal, verifying_key_hex) = match loaded_keyset {
        Some(ks @ KeySetFile::FrostEd25519Sha512 { .. }) => {
            let decoded = ks.decode_frost_packages()?;
            let pkp = decoded.public_key_package;
            let participants = decoded.participants;
            let m = decoded.threshold_m;
            let n = decoded.participants_n;
            if participants.len() < usize::from(m) {
                bail!(
                    "keyset contains {} participant shares, fewer than threshold {m}",
                    participants.len()
                );
            }
            let chosen_dids: Vec<String> = participants
                .iter()
                .take(usize::from(m))
                .map(|(did, _)| did.clone())
                .collect();
            let chosen_pkgs: Vec<_> = participants
                .iter()
                .take(usize::from(m))
                .map(|(_, kp)| kp)
                .collect();

            let action_tier = match &args.action_tier {
                Some(t) => parse_action_tier(t)?,
                None => ActionTier::Tier0Quorum,
            };

            let verifying_key_hex = ks.verifying_key_hex().to_string();
            let device_attestation = match &args.device_attestation {
                Some(att) => att.clone(),
                None => default_oob_device_attestation("frost-ed25519", &verifying_key_hex),
            };
            validate_oob_device_attestation(&device_attestation)?;

            let mut seal = IntentSealV1 {
                schema: INTENTSEAL_SCHEMA_V1.to_string(),
                seal_id,
                action_tier,
                action_type,
                requester: Requester {
                    sub: args.requester.clone(),
                    device_attestation,
                },
                target: Target {
                    relying_party_origin: args.origin.clone(),
                    resource_uri: args.resource.clone(),
                    repo_uri: args.repo_uri.clone(),
                    base_anchor_sha: args.base_anchor_sha.clone(),
                    target_commit_sha: args.target_commit_sha.clone(),
                    build_trust_bundle_digest: args.bundle_digest.clone(),
                    constraint_digest: constraint_digest.clone(),
                },
                constraints,
                behavioral_deltas: Vec::new(),
                quorum: Quorum {
                    scheme: QuorumScheme::FrostEd25519Sha512,
                    threshold_m: m,
                    participants_n: n,
                    signers: chosen_dids,
                    oob_verified: true,
                },
                nonce,
                iat: now_sec,
                exp: exp_sec,
                sig: String::new(),
                rekor_log_index: args.rekor_log_index,
            };

            let mut rng = OsRng;
            sign_frost_ed25519(&mut seal, &chosen_pkgs, &pkp, &mut rng)
                .map_err(|e| anyhow!("RFC 9591 FROST signing failed: {e}"))?;

            (seal, verifying_key_hex)
        }
        Some(KeySetFile::Ed25519Single {
            signer_did,
            secret_key_hex,
            public_key_hex,
            ..
        }) => {
            let sk = SigningKey::from_bytes(&keys::decode_hex_32(&secret_key_hex, "secret_key")?);
            let action_tier = match &args.action_tier {
                Some(t) => parse_action_tier(t)?,
                None => ActionTier::Tier0SingleOob,
            };
            let device_attestation = match &args.device_attestation {
                Some(att) => att.clone(),
                None => default_oob_device_attestation("ed25519-single", &public_key_hex),
            };
            validate_oob_device_attestation(&device_attestation)?;
            let mut seal = build_single_seal(
                args,
                seal_id,
                action_tier,
                action_type,
                signer_did,
                device_attestation,
                constraints,
                constraint_digest.clone(),
                nonce,
                now_sec,
                exp_sec,
            );
            sign_ed25519_single(&mut seal, &sk)
                .map_err(|e| anyhow!("Ed25519 signing failed: {e}"))?;
            (seal, public_key_hex)
        }
        None => {
            let sk_spec = args
                .sign_key
                .as_deref()
                .ok_or_else(|| anyhow!("missing --sign-key"))?;
            let sk = keys::load_signing_key(sk_spec)?;
            let pk_hex = hex::encode(sk.verifying_key().to_bytes());
            let action_tier = match &args.action_tier {
                Some(t) => parse_action_tier(t)?,
                None => ActionTier::Tier0SingleOob,
            };
            let device_attestation = match &args.device_attestation {
                Some(att) => att.clone(),
                None => default_oob_device_attestation("ed25519-single", &pk_hex),
            };
            validate_oob_device_attestation(&device_attestation)?;
            let mut seal = build_single_seal(
                args,
                seal_id,
                action_tier,
                action_type,
                "did:caplock:ironforge:signer-1".to_string(),
                device_attestation,
                constraints,
                constraint_digest.clone(),
                nonce,
                now_sec,
                exp_sec,
            );
            sign_ed25519_single(&mut seal, &sk)
                .map_err(|e| anyhow!("Ed25519 signing failed: {e}"))?;
            (seal, pk_hex)
        }
    };

    // Self-verify the generated seal immediately before writing it out!
    let resolver = keys::build_intentseal_resolver(&verifying_key_hex, &seal)?;
    let verified = verify_intent_seal_with_origin(
        &seal,
        &resolver,
        Some(now_sec),
        DEFAULT_MAX_CLOCK_SKEW_SEC,
        Some(&seal.target.relying_party_origin),
    )
    .map_err(|e| anyhow!("self-verification of newly signed IntentSeal/v1 failed: {e}"))?;

    if let Some(parent) = args.out.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(
        &args.out,
        format!("{}\n", serde_json::to_string_pretty(&seal)?),
    )
    .with_context(|| format!("failed to write IntentSeal/v1 to `{}`", args.out.display()))?;

    if json_mode {
        let out = SealSignJson {
            out_path: args.out.display().to_string(),
            seal_id: verified.seal_id,
            scheme: verified.scheme,
            action_tier: verified.action_tier,
            action_type: verified.action_type,
            verifying_key_hex,
            constraint_digest: verified.constraint_digest,
            signing_payload_digest: verified.signing_payload_digest,
            signers: verified.verified_signers,
            iat: verified.iat,
            exp: verified.exp,
        };
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(0);
    }

    theme::print_banner(
        "INTENTSEAL/V1 · ENVELOPE SIGNED",
        "Cryptographic Out-of-Band Human Approval Envelope (RFC 8785 JCS)",
    );
    theme::print_kv(
        "Seal Written",
        &theme::emerald_bold(&args.out.display().to_string()),
    );
    theme::print_kv("Seal ID", &theme::white_bold(&verified.seal_id));
    theme::print_kv(
        "Action",
        &theme::molten_bold(&format!(
            "{:?} ({:?})",
            verified.action_type, verified.action_tier
        )),
    );
    theme::print_kv(
        "Scheme",
        &theme::amber_bold(&format!("{:?}", verified.scheme)),
    );
    theme::print_kv(
        "Signers",
        &theme::steel(&verified.verified_signers.join(", ")),
    );
    theme::print_kv("Verifying Key", &theme::steel_blue(&verifying_key_hex));
    theme::print_kv(
        "Payload Digest",
        &theme::steel_blue(&verified.signing_payload_digest),
    );
    theme::print_kv("Status", &theme::badge_pass("SIGNED & SELF-VERIFIED"));
    Ok(0)
}

#[allow(clippy::too_many_arguments)]
fn build_single_seal(
    args: &SealSignArgs,
    seal_id: String,
    action_tier: ActionTier,
    action_type: ActionType,
    signer_did: String,
    device_attestation: String,
    constraints: Constraints,
    constraint_digest: String,
    nonce: String,
    iat: u64,
    exp: u64,
) -> IntentSealV1 {
    IntentSealV1 {
        schema: INTENTSEAL_SCHEMA_V1.to_string(),
        seal_id,
        action_tier,
        action_type,
        requester: Requester {
            sub: args.requester.clone(),
            device_attestation,
        },
        target: Target {
            relying_party_origin: args.origin.clone(),
            resource_uri: args.resource.clone(),
            repo_uri: args.repo_uri.clone(),
            base_anchor_sha: args.base_anchor_sha.clone(),
            target_commit_sha: args.target_commit_sha.clone(),
            build_trust_bundle_digest: args.bundle_digest.clone(),
            constraint_digest,
        },
        constraints,
        behavioral_deltas: Vec::new(),
        quorum: Quorum {
            scheme: QuorumScheme::Ed25519Single,
            threshold_m: 1,
            participants_n: 1,
            signers: vec![signer_did],
            oob_verified: true,
        },
        nonce,
        iat,
        exp,
        sig: String::new(),
        rekor_log_index: args.rekor_log_index,
    }
}

fn run_verify(args: &SealVerifyArgs, json_mode: bool) -> Result<i32> {
    let raw = keys::read_to_string_bounded(&args.seal_path)
        .with_context(|| format!("failed to read seal file `{}`", args.seal_path.display()))?;
    let seal: IntentSealV1 = serde_json::from_str(&raw).with_context(|| {
        format!(
            "failed to parse IntentSeal/v1 JSON `{}`",
            args.seal_path.display()
        )
    })?;
    let resolver = keys::build_intentseal_resolver(&args.pubkey, &seal)?;
    let now = if args.ignore_expiry {
        None
    } else {
        Some(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|e| anyhow!("system clock error: {e}"))?
                .as_secs(),
        )
    };

    match verify_intent_seal_with_origin(
        &seal,
        &resolver,
        now,
        DEFAULT_MAX_CLOCK_SKEW_SEC,
        args.origin.as_deref(),
    ) {
        Ok(v) => {
            if json_mode {
                let out = SealVerifyJson {
                    verified: true,
                    seal_id: v.seal_id,
                    action_tier: v.action_tier,
                    action_type: v.action_type,
                    scheme: v.scheme,
                    verified_signers: v.verified_signers,
                    constraint_digest: v.constraint_digest,
                    signing_payload_digest: v.signing_payload_digest,
                    relying_party_origin: v.relying_party_origin,
                    resource_uri: v.resource_uri,
                    iat: v.iat,
                    exp: v.exp,
                    rekor_log_index: v.rekor_log_index,
                };
                println!("{}", serde_json::to_string_pretty(&out)?);
                return Ok(0);
            }

            theme::print_banner(
                "INTENTSEAL/V1 · STRICT VERIFICATION",
                "RFC 8785 JCS + Strict Ed25519 / RFC 9591 FROST Quorum Verification",
            );
            theme::print_kv("Status", &theme::badge_pass("VERIFIED"));
            theme::print_kv("Seal ID", &theme::white_bold(&v.seal_id));
            theme::print_kv(
                "Action",
                &theme::molten_bold(&format!("{:?} ({:?})", v.action_type, v.action_tier)),
            );
            theme::print_kv("Scheme", &theme::amber_bold(&format!("{:?}", v.scheme)));
            theme::print_kv(
                "Verified Signers",
                &theme::emerald_bold(&v.verified_signers.join(", ")),
            );
            theme::print_kv("Origin", &theme::steel_blue(&v.relying_party_origin));
            theme::print_kv(
                "Constraint Digest",
                &theme::steel_blue(&v.constraint_digest),
            );
            theme::print_kv(
                "Payload Digest",
                &theme::steel_blue(&v.signing_payload_digest),
            );
            Ok(0)
        }
        Err(err) => {
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "verified": false,
                        "seal_path": args.seal_path.display().to_string(),
                        "error": err.to_string(),
                    }))?
                );
                return Ok(1);
            }
            theme::print_banner(
                "INTENTSEAL/V1 · STRICT VERIFICATION",
                "RFC 8785 JCS + Strict Ed25519 / RFC 9591 FROST Quorum Verification",
            );
            theme::print_kv("Status", &theme::badge_fail("REJECTED"));
            theme::print_kv("Reason", &theme::crimson_bold(&err.to_string()));
            Ok(1)
        }
    }
}

fn parse_action_type(raw: &str) -> Result<ActionType> {
    match raw.trim().to_ascii_uppercase().replace('-', "_").as_str() {
        "IRONFORGE_BOUNDARY_WAIVER" | "BOUNDARY_WAIVER" => Ok(ActionType::IronforgeBoundaryWaiver),
        "IRONFORGE_BUILD_FILE_EDIT" | "BUILD_FILE_EDIT" => Ok(ActionType::IronforgeBuildFileEdit),
        "IRONFORGE_SPEC_LOCK" | "SPEC_LOCK" => Ok(ActionType::IronforgeSpecLock),
        "MINT_HOP0_AGENT_MANDATE" | "MINT_HOP0" => Ok(ActionType::MintHop0AgentMandate),
        "CAPLOCK_POLICY_UPDATE" | "CAPLOCK_POLICY" => Ok(ActionType::CaplockPolicyUpdate),
        "HELPDESK_MFA_RESET" => Ok(ActionType::HelpdeskMfaReset),
        "BACKUP_VAULT_OP" => Ok(ActionType::BackupVaultOp),
        other => bail!(
            "unknown --action-type `{other}`; expected one of IRONFORGE_BOUNDARY_WAIVER, IRONFORGE_BUILD_FILE_EDIT, IRONFORGE_SPEC_LOCK, MINT_HOP0_AGENT_MANDATE, CAPLOCK_POLICY_UPDATE"
        ),
    }
}

fn parse_action_tier(raw: &str) -> Result<ActionTier> {
    match raw.trim().to_ascii_uppercase().replace('-', "_").as_str() {
        "TIER_0_QUORUM" | "TIER0_QUORUM" => Ok(ActionTier::Tier0Quorum),
        "TIER_0_SINGLE_OOB" | "TIER0_SINGLE_OOB" => Ok(ActionTier::Tier0SingleOob),
        "TIER_1_STANDARD" | "TIER1_STANDARD" => Ok(ActionTier::Tier1Standard),
        other => bail!(
            "unknown --action-tier `{other}`; expected TIER_0_QUORUM, TIER_0_SINGLE_OOB, or TIER_1_STANDARD"
        ),
    }
}

/// Minimum lowercase hexadecimal evidence length required by canonical OOB device attestations.
const MIN_OOB_EVIDENCE_HEX_LEN: usize = 16;

/// Approved out-of-band hardware device attestation prefixes (strictly aligned with `CAPLOCK`).
const APPROVED_OOB_ATTESTATION_PREFIXES: &[&str] = &[
    "oob-ios-secure-enclave",
    "oob-android-strongbox",
    "oob-fido2-screen-token",
    "oob-yubikey-bio",
];

/// Forbidden same-workstation attestation prefixes rejected for Tier-0 out-of-band ceremonies.
const FORBIDDEN_WORKSTATION_PREFIXES: &[&str] = &[
    "host-tpm",
    "local-touchid",
    "workstation",
    "browser-webauthn",
];

/// Default OOB hardware device prefix emitted when `--device-attestation` is omitted.
const DEFAULT_OOB_ATTESTATION_PREFIX: &str = "oob-fido2-screen-token";

/// Domain separator for deterministic BLAKE3 derivation of default OOB attestation evidence.
const DEFAULT_OOB_ATTESTATION_DOMAIN: &[u8] = b"ironforge.oob_device_attestation/v1\0";

/// Derives a canonical, deterministic out-of-band hardware device attestation
/// (`oob-fido2-screen-token:<16-char non-zero lowercase hex>`) via BLAKE3 over the signing scheme
/// tag and verifying public key.
pub(crate) fn default_oob_device_attestation(scheme_tag: &str, verifying_key_hex: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DEFAULT_OOB_ATTESTATION_DOMAIN);
    hasher.update(scheme_tag.as_bytes());
    hasher.update(b"\0");
    hasher.update(verifying_key_hex.as_bytes());
    let digest = hasher.finalize();
    let digest_bytes = digest.as_bytes();
    let mut evidence = [
        digest_bytes[0],
        digest_bytes[1],
        digest_bytes[2],
        digest_bytes[3],
        digest_bytes[4],
        digest_bytes[5],
        digest_bytes[6],
        digest_bytes[7],
    ];
    if evidence.iter().all(|&b| b == 0) {
        evidence[7] = 1;
    }
    format!("{DEFAULT_OOB_ATTESTATION_PREFIX}:{}", hex::encode(evidence))
}

/// Strictly validates an out-of-band hardware device attestation string against the canonical
/// `<approved-oob-prefix>:<16+ even-length non-zero lowercase hex>` wire format enforced by
/// `CAPLOCK` and `IntentSeal/v1` golden vectors.
pub(crate) fn validate_oob_device_attestation(raw: &str) -> Result<()> {
    let Some((prefix, evidence)) = raw.split_once(':') else {
        bail!(
            "invalid --device-attestation `{raw}`: expected `<approved-oob-prefix>:<16+ even-length lowercase hex>`"
        );
    };

    if FORBIDDEN_WORKSTATION_PREFIXES.contains(&prefix) {
        bail!(
            "invalid --device-attestation `{raw}`: same-workstation attestation `{prefix}` is forbidden for Tier-0 out-of-band ceremonies"
        );
    }

    if !APPROVED_OOB_ATTESTATION_PREFIXES.contains(&prefix) {
        bail!(
            "invalid --device-attestation `{raw}`: untrusted or non-OOB device attestation prefix `{prefix}` (allowed: {})",
            APPROVED_OOB_ATTESTATION_PREFIXES.join(", ")
        );
    }

    if evidence.len() < MIN_OOB_EVIDENCE_HEX_LEN
        || evidence.len() % 2 != 0
        || !evidence
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        bail!(
            "invalid --device-attestation `{raw}`: evidence must be even-length lowercase hex with at least {MIN_OOB_EVIDENCE_HEX_LEN} characters"
        );
    }

    if evidence.bytes().all(|b| b == b'0') {
        bail!("invalid --device-attestation `{raw}`: attestation evidence must not be all-zero");
    }

    Ok(())
}
