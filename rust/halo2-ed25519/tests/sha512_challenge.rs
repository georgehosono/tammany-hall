use halo2_base::{
    halo2_proofs::halo2curves::{bn256, ed25519::Fr, ff::FromUniformBytes},
    utils::testing::base_test,
};
use halo2_ed25519::{ecc::FrChip, sha512::challenge::digest_to_scalar};
use rand::{rngs::StdRng, Rng, SeedableRng};

const K: u32 = 16;
const LOOKUP_BITS: usize = 15;
const LIMB_BITS: usize = 88;
const NUM_LIMBS: usize = 3;

/// Cross-checks `digest_to_scalar` (the in-circuit "read 64 bytes as a
/// little-endian integer, reduce mod L" reduction) against
/// `Fr::from_uniform_bytes`, the native RFC 8032-equivalent reduction this
/// crate already relies on elsewhere (see `eddsa.rs` tests' native
/// `challenge()` helper).
fn run_case(seed: u64) {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut digest_bytes = [0u8; 64];
    rng.fill(&mut digest_bytes);

    // digest words as SHA-512 would output them: big-endian per 8-byte word.
    let words: [u64; 8] = std::array::from_fn(|i| {
        u64::from_be_bytes(digest_bytes[i * 8..i * 8 + 8].try_into().unwrap())
    });

    let expected = Fr::from_uniform_bytes(&digest_bytes);

    base_test().k(K).lookup_bits(LOOKUP_BITS).run(|ctx, range| {
        let fr_chip = FrChip::new(range, LIMB_BITS, NUM_LIMBS);
        let digest = words.map(|w| ctx.load_witness(bn256::Fr::from(w)));
        let scalar = digest_to_scalar(&fr_chip, ctx, &digest);
        let inner: halo2_ecc::bigint::ProperCrtUint<_> = scalar.into();
        assert_eq!(inner.value(), halo2_base::utils::fe_to_biguint(&expected));
    });
}

#[test]
fn test_random_digest_1() {
    run_case(1);
}

#[test]
fn test_random_digest_2() {
    run_case(2);
}

#[test]
fn test_zero_digest() {
    let expected = Fr::from_uniform_bytes(&[0u8; 64]);
    base_test().k(K).lookup_bits(LOOKUP_BITS).run(|ctx, range| {
        let fr_chip = FrChip::new(range, LIMB_BITS, NUM_LIMBS);
        let digest = [0u64; 8].map(|w| ctx.load_witness(bn256::Fr::from(w)));
        let scalar = digest_to_scalar(&fr_chip, ctx, &digest);
        let inner: halo2_ecc::bigint::ProperCrtUint<_> = scalar.into();
        assert_eq!(inner.value(), halo2_base::utils::fe_to_biguint(&expected));
    });
}

#[test]
fn test_max_digest() {
    let bytes = [0xffu8; 64];
    let expected = Fr::from_uniform_bytes(&bytes);
    let words: [u64; 8] =
        std::array::from_fn(|i| u64::from_be_bytes(bytes[i * 8..i * 8 + 8].try_into().unwrap()));
    base_test().k(K).lookup_bits(LOOKUP_BITS).run(|ctx, range| {
        let fr_chip = FrChip::new(range, LIMB_BITS, NUM_LIMBS);
        let digest = words.map(|w| ctx.load_witness(bn256::Fr::from(w)));
        let scalar = digest_to_scalar(&fr_chip, ctx, &digest);
        let inner: halo2_ecc::bigint::ProperCrtUint<_> = scalar.into();
        assert_eq!(inner.value(), halo2_base::utils::fe_to_biguint(&expected));
    });
}
