//! Nullifier: `Poseidon(w)`, computed natively over BN254's `Fr` (the
//! proving field itself) -- no non-native arithmetic needed, unlike
//! everything else in this relation. Ported from
//! `sell-vote/src/verify.rs`'s `poseidon.hash_fix_len_array(ctx, gate,
//! w.inner().limbs())`.
//!
//! One deliberate difference from the halo2 reference: there, `w` is
//! represented as CRT limbs (an artifact of halo2-base's non-native field
//! chip) and Poseidon absorbs those limbs. Here `w` is just a native `Fr`
//! witness (reconstructed from the same bits used for `elgamal::check`'s
//! `[w]pk`), so Poseidon absorbs the single field element directly. This
//! changes the nullifier's exact value versus the halo2 circuit, but not
//! its purpose (a unique, deterministic commitment to `w`) or security
//! property (hiding/binding via Poseidon) -- there's no requirement that
//! nullifiers match bit-for-bit across the two proving systems.

use crate::OuterFr;
use ark_crypto_primitives::crh::poseidon::constraints::{CRHGadget, CRHParametersVar};
use ark_crypto_primitives::crh::poseidon::CRH;
use ark_crypto_primitives::crh::{CRHScheme, CRHSchemeGadget};
use ark_crypto_primitives::sponge::poseidon::traits::find_poseidon_ark_and_mds;
use ark_crypto_primitives::sponge::poseidon::PoseidonConfig;
use ark_ff::PrimeField;
use ark_r1cs_std::alloc::AllocVar;
use ark_r1cs_std::fields::fp::FpVar;
use ark_relations::gr1cs::{ConstraintSystemRef, SynthesisError};

/// BN254's `Fr` has no built-in default Poseidon parameter set in this
/// fork (unlike e.g. BLS12-377/381 upstream), so the round constants/MDS
/// matrix are generated directly via the same Grain-LFSR procedure the
/// default-parameter path uses internally. Width 3 (rate 2, capacity 1) is
/// more than enough for a single-field-element input; `full_rounds`/
/// `partial_rounds`/`alpha` match commonly-used Poseidon-over-BN254
/// parameter choices.
pub fn params() -> PoseidonConfig<OuterFr> {
    const RATE: usize = 2;
    const CAPACITY: usize = 1;
    const FULL_ROUNDS: u64 = 8;
    const PARTIAL_ROUNDS: u64 = 57;
    const ALPHA: u64 = 5;
    let (ark, mds) = find_poseidon_ark_and_mds::<OuterFr>(
        OuterFr::MODULUS_BIT_SIZE as u64,
        RATE,
        FULL_ROUNDS,
        PARTIAL_ROUNDS,
        0,
    );
    PoseidonConfig::new(
        FULL_ROUNDS as usize,
        PARTIAL_ROUNDS as usize,
        ALPHA,
        mds,
        ark,
        RATE,
        CAPACITY,
    )
}

pub fn nullifier_native(w: OuterFr) -> OuterFr {
    CRH::<OuterFr>::evaluate(&params(), [w]).unwrap()
}

/// Computes the nullifier in-circuit and returns it (the relation's single
/// public output).
pub fn nullifier_circuit(
    cs: ConstraintSystemRef<OuterFr>,
    w: &FpVar<OuterFr>,
) -> Result<FpVar<OuterFr>, SynthesisError> {
    let params_var = CRHParametersVar::new_constant(cs, params())?;
    CRHGadget::<OuterFr>::evaluate(&params_var, std::slice::from_ref(w))
}
