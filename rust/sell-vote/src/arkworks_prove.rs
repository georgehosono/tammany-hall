//! Shared arkworks/Groth16 proving library -- the arkworks counterpart of
//! `prove.rs`, same split for the same reason: `setup` (expensive, ~2.5 min
//! measured for this circuit, do once) and `prove` (the actual per-request
//! work, ~1 min measured -- see the migration plan for the full timing
//! breakdown). Used by `bin/prove_cli`/`bin/prover_server` once this
//! backend replaces the halo2 one; coexists with `prove.rs` until then.

use std::path::{Path, PathBuf};

use ark_bn254::{Bn254, Fq, Fq2, Fr, G1Affine, G2Affine};
use ark_ec::AffineRepr;
use ark_ff::{BigInteger, PrimeField};
use ark_groth16::{Groth16, PreparedVerifyingKey, Proof, ProvingKey, VerifyingKey};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_snark::SNARK;
use rand::rngs::OsRng;
use serde::Serialize;

use crate::arkworks_circuit::{expected_nullifier, BallotCastCircuit, BallotCastWitness};
use crate::demo_witness::{keygen_only_witness, ElectionParams};

/// Everything needed to prove, minus the per-proof witness -- mirrors
/// `prove::ProvingContext`'s role exactly.
pub struct ProvingContext {
    pk: ProvingKey<Bn254>,
    pvk: PreparedVerifyingKey<Bn254>,
}

/// Where [`setup`] persists the proving key for a given circuit `key`, and
/// [`load`] reads it back from -- see [`load`]'s docs for why this
/// indirection is load-bearing, not just a convenience cache. `key`
/// distinguishes proving keys for different circuits: `"demo"` for
/// `demo_election_params()` (used by `prove_cli`/tests), or a real
/// election's candidate id (each candidate's `message` constant differs,
/// so each needs its own setup -- see `election_params.rs`).
fn pk_path_for(key: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("params").join(format!("groth16_pk_{key}.bin"))
}

/// Whether [`setup`] has already run (and persisted a proving key) for
/// `key` -- lets a caller (e.g. `prover_server`) choose `load` over the
/// expensive `setup` without needing to catch `load`'s panic on a missing
/// file.
pub fn key_exists(key: &str) -> bool {
    pk_path_for(key).exists()
}

/// Real Groth16 `circuit_specific_setup`, using the same
/// [`keygen_only_witness`] inert-but-decode-valid filler `prove::setup`'s
/// halo2 equivalent uses (only the baked-*constant* fields -- verifying
/// key/message/election key -- affect the resulting verifying key).
///
/// **Must be run exactly once per circuit version, with its output
/// persisted and reused thereafter** -- unlike the halo2/KZG path (whose
/// `keygen_vk`/`keygen_pk` are *deterministic* given the shared universal
/// SRS, so independent callers happen to agree), Groth16's
/// `circuit_specific_setup` draws fresh random toxic waste every call. Two
/// independent calls produce two unrelated, mutually incompatible key
/// pairs -- proofs made with one will never verify against the other's
/// verifying key. (This was a real bug here: `bin/gen_groth16_verifier` and
/// `bin/prove_cli` each called `setup` independently, baking a different
/// verifying key into `Groth16Verifier.sol` than the one `prove_cli`'s
/// proofs were actually made against -- every proof failed to verify until
/// both were pointed at the one persisted key from a single `setup` call.)
pub fn setup(election: &ElectionParams, key: &str) -> ProvingContext {
    let witness = keygen_only_witness(election);
    let circuit = BallotCastCircuit { witness };
    let mut rng = OsRng;
    let (pk, vk) = Groth16::<Bn254>::circuit_specific_setup(circuit, &mut rng).unwrap();
    let pvk = Groth16::<Bn254>::process_vk(&vk).unwrap();

    let path = pk_path_for(key);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    // Uncompressed, not `serialize_compressed`: compressed points must be
    // decompressed (a modular sqrt each) on every load, and for a proving
    // key this large that dominates -- loading took ~10 minutes compressed
    // in practice, vs. a proving step that itself takes ~1 minute. A
    // bigger file that loads in seconds is the right trade for a key
    // that's computed once but loaded on every `prove_cli`/`prover_server`
    // startup.
    let mut bytes = Vec::new();
    pk.serialize_uncompressed(&mut bytes).unwrap();
    std::fs::write(&path, &bytes).unwrap_or_else(|e| panic!("{}: {e}", path.display()));

    ProvingContext { pk, pvk }
}

/// Loads the proving key [`setup`] persisted, for `prove`/`prove_to_output`
/// callers (`bin/prove_cli`, `bin/prover_server`) that must use the exact
/// same key `Groth16Verifier.sol`'s baked-in verifying key came from -- see
/// [`setup`]'s docs for why re-running setup instead would silently produce
/// proofs that never verify.
pub fn load(key: &str) -> ProvingContext {
    let path = pk_path_for(key);
    let bytes = std::fs::read(&path).unwrap_or_else(|e| {
        panic!(
            "{}: {e}\nRun `setup` for this key first and persist its proving key here \
             (`bin/gen_groth16_verifier` for \"demo\", or `POST /setup` for a real candidate).",
            path.display()
        )
    });
    // `_unchecked`: skips per-point on-curve/subgroup validation, which
    // dominated load time for a proving key this large (millions of G1/G2
    // elements) even uncompressed -- ~6-7 minutes checked vs. seconds
    // unchecked. Safe here specifically because this file is our own
    // trusted output from `setup` above, written and read on the same
    // machine, never untrusted/attacker-supplied input.
    let pk = ProvingKey::<Bn254>::deserialize_uncompressed_unchecked(&bytes[..]).unwrap();
    let pvk = Groth16::<Bn254>::process_vk(&pk.vk).unwrap();
    ProvingContext { pk, pvk }
}

fn fq_hex(f: &Fq) -> String {
    format!("0x{}", hex::encode(f.into_bigint().to_bytes_be()))
}

fn fr_hex(f: &Fr) -> String {
    format!("0x{}", hex::encode(f.into_bigint().to_bytes_be()))
}

/// Structured Groth16 proof, ready to pass as `Groth16Verifier.verifyProof`'s
/// (and so `BallotPayout.claimPayout`'s) `a`/`b`/`c` arguments directly --
/// deliberately not an opaque blob (see the migration plan on why: the
/// original halo2 calldata-shape bug this avoids).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProofData {
    pub a: [String; 2],
    /// EIP-197 order: `b[0] = [x.c1, x.c0]`, `b[1] = [y.c1, y.c0]` --
    /// imaginary component first, matching `Groth16Verifier.sol`'s
    /// `verifyProof` parameter layout exactly.
    pub b: [[String; 2]; 2],
    pub c: [String; 2],
}

fn encode_proof(proof: &Proof<Bn254>) -> ProofData {
    let (ax, ay): (Fq, Fq) = proof.a.xy().unwrap();
    let (bx, by): (Fq2, Fq2) = proof.b.xy().unwrap();
    let (cx, cy): (Fq, Fq) = proof.c.xy().unwrap();
    ProofData {
        a: [fq_hex(&ax), fq_hex(&ay)],
        b: [[fq_hex(&bx.c1), fq_hex(&bx.c0)], [fq_hex(&by.c1), fq_hex(&by.c0)]],
        c: [fq_hex(&cx), fq_hex(&cy)],
    }
}

/// A witness that doesn't actually satisfy the relation (e.g. a real
/// ballot's `v_b` that doesn't decrypt to *this* deployment's target
/// candidate, or a randomizer that doesn't match the ballot it's paired
/// with) still lets `Groth16::prove` run to completion -- Groth16 proving
/// is a mechanical computation over whatever witness values it's given, it
/// doesn't itself check the relation holds. Self-verification is what
/// actually catches that, and it's a real, expected failure mode for
/// caller-supplied data (not a broken proving key), so it's a plain error
/// here, not a panic.
#[derive(Debug)]
pub struct SelfVerificationFailed;

impl std::fmt::Display for SelfVerificationFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the proof did not self-verify -- the supplied ballot/randomizer likely doesn't satisfy \
             this deployment's relation (e.g. it decrypts to a different candidate, or the randomizer \
             doesn't match the ballot)"
        )
    }
}

impl std::error::Error for SelfVerificationFailed {}

/// The actual per-proof work: build the prover-stage circuit from a real
/// witness, generate a real Groth16 proof, self-verify it (cheap relative
/// to proving, and catches a witness that doesn't satisfy the relation
/// immediately rather than letting a bad proof reach the chain), and
/// return the nullifier (as a hex `0x`-prefixed field element, matching
/// `claimPayout`'s `uint256`) and structured proof data.
pub fn prove(ctx: &ProvingContext, witness: &BallotCastWitness) -> Result<(String, ProofData), SelfVerificationFailed> {
    let nullifier = expected_nullifier(witness);
    let circuit = BallotCastCircuit { witness: witness.clone() };
    let mut rng = OsRng;
    let proof = Groth16::<Bn254>::prove(&ctx.pk, circuit, &mut rng).unwrap();

    let valid = Groth16::<Bn254>::verify_with_processed_vk(&ctx.pvk, &[nullifier], &proof).unwrap();
    if !valid {
        return Err(SelfVerificationFailed);
    }

    Ok((fr_hex(&nullifier), encode_proof(&proof)))
}

/// Extracts the verifying key's constants in the exact order/format
/// `Groth16Verifier.sol`'s template expects (see `bin/gen_groth16_verifier`),
/// including the EIP-197 G2 calldata ordering.
pub fn vk_solidity_constants(vk: &VerifyingKey<Bn254>) -> Vec<(&'static str, String)> {
    let g1 = |p: &G1Affine| -> (String, String) {
        let (x, y): (Fq, Fq) = p.xy().unwrap();
        (fq_hex(&x), fq_hex(&y))
    };
    let g2 = |p: &G2Affine| -> (String, String, String, String) {
        let (x, y): (Fq2, Fq2) = p.xy().unwrap();
        (fq_hex(&x.c1), fq_hex(&x.c0), fq_hex(&y.c1), fq_hex(&y.c0))
    };

    let mut out = Vec::new();
    let (ax, ay) = g1(&vk.alpha_g1);
    out.push(("ALPHA_X", ax));
    out.push(("ALPHA_Y", ay));
    let (bx1, bx0, by1, by0) = g2(&vk.beta_g2);
    out.push(("BETA_X1", bx1));
    out.push(("BETA_X0", bx0));
    out.push(("BETA_Y1", by1));
    out.push(("BETA_Y0", by0));
    let (gx1, gx0, gy1, gy0) = g2(&vk.gamma_g2);
    out.push(("GAMMA_X1", gx1));
    out.push(("GAMMA_X0", gx0));
    out.push(("GAMMA_Y1", gy1));
    out.push(("GAMMA_Y0", gy0));
    let (dx1, dx0, dy1, dy0) = g2(&vk.delta_g2);
    out.push(("DELTA_X1", dx1));
    out.push(("DELTA_X0", dx0));
    out.push(("DELTA_Y1", dy1));
    out.push(("DELTA_Y0", dy0));
    assert_eq!(vk.gamma_abc_g1.len(), 2, "expected exactly 1 public input (+1 constant term)");
    let (ic0x, ic0y) = g1(&vk.gamma_abc_g1[0]);
    out.push(("IC0X", ic0x));
    out.push(("IC0Y", ic0y));
    let (ic1x, ic1y) = g1(&vk.gamma_abc_g1[1]);
    out.push(("IC1X", ic1x));
    out.push(("IC1Y", ic1y));
    out
}

pub fn pk_verifying_key(ctx: &ProvingContext) -> &VerifyingKey<Bn254> {
    &ctx.pk.vk
}

/// `nullifier` + the structured proof, flattened into one JSON-serializable
/// value -- exactly `BallotPayout.claimPayout`'s four arguments, and (via
/// `serde_json`) a natural fixture format for `forge`'s `vm.parseJson`.
#[derive(Debug, Clone, Serialize)]
pub struct ProveOutput {
    pub nullifier: String,
    pub a: [String; 2],
    pub b: [[String; 2]; 2],
    pub c: [String; 2],
}

pub fn prove_to_output(
    ctx: &ProvingContext,
    witness: &BallotCastWitness,
) -> Result<ProveOutput, SelfVerificationFailed> {
    let (nullifier, proof) = prove(ctx, witness)?;
    Ok(ProveOutput { nullifier, a: proof.a, b: proof.b, c: proof.c })
}
