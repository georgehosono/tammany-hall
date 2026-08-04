//! In-circuit tests for the ristretto255 gadget (`src/ristretto.rs`):
//! compress/decompress round-trips, adversarial rejection of malformed
//! encodings, and the cofactor-aware `equals` check (the property plain
//! edwards point equality does *not* have).

use halo2_base::{
    halo2_proofs::halo2curves::{
        bn256,
        ed25519::Fq,
        ff::{Field, PrimeField},
    },
    utils::testing::base_test,
};
use halo2_ed25519::{
    ecc::{curve_d, EdwardsChip, FqChip},
    ristretto::RistrettoChip,
};

const K: u32 = 19;
const LOOKUP_BITS: usize = 18;
const LIMB_BITS: usize = 88;
const NUM_LIMBS: usize = 3;

fn dalek_scalar_mul_base_bytes(scalar_bytes: [u8; 32]) -> [u8; 32] {
    use curve25519_dalek::{ristretto::RistrettoPoint, scalar::Scalar};
    let scalar = Scalar::from_bytes_mod_order(scalar_bytes);
    RistrettoPoint::mul_base(&scalar).compress().to_bytes()
}

#[test]
fn test_compress_decompress_round_trip() {
    let bytes = dalek_scalar_mul_base_bytes([7u8; 32]);
    base_test().k(K).lookup_bits(LOOKUP_BITS).run(|ctx, range| {
        let fq_chip = FqChip::new(range, LIMB_BITS, NUM_LIMBS);
        let edwards = EdwardsChip::new(&fq_chip, ctx);
        let ristretto = RistrettoChip::new(edwards, ctx);

        let pt = ristretto.decompress(ctx, bytes);
        let re_bytes = ristretto.compress(ctx, &pt);
        for (i, (actual, &expected)) in re_bytes.iter().zip(bytes.iter()).enumerate() {
            assert_eq!(*actual.value(), bn256::Fr::from(expected as u64), "byte {i}");
        }
    });
}

#[test]
fn test_identity_round_trip() {
    base_test().k(K).lookup_bits(LOOKUP_BITS).run(|ctx, range| {
        let fq_chip = FqChip::new(range, LIMB_BITS, NUM_LIMBS);
        let edwards = EdwardsChip::new(&fq_chip, ctx);
        let ristretto = RistrettoChip::new(edwards, ctx);

        let pt = ristretto.decompress(ctx, [0u8; 32]);
        let re_bytes = ristretto.compress(ctx, &pt);
        for (i, byte) in re_bytes.iter().enumerate() {
            assert_eq!(*byte.value(), bn256::Fr::ZERO, "byte {i}");
        }
    });
}

#[test]
fn test_generator_compresses_to_dalek_basepoint() {
    let expected = curve25519_dalek::constants::RISTRETTO_BASEPOINT_COMPRESSED.to_bytes();
    base_test().k(K).lookup_bits(LOOKUP_BITS).run(|ctx, range| {
        let fq_chip = FqChip::new(range, LIMB_BITS, NUM_LIMBS);
        let edwards = EdwardsChip::new(&fq_chip, ctx);
        let ristretto = RistrettoChip::new(edwards, ctx);

        let g = ristretto.generator(ctx);
        let bytes = ristretto.compress(ctx, &g);
        for (i, (actual, &expected)) in bytes.iter().zip(expected.iter()).enumerate() {
            assert_eq!(*actual.value(), bn256::Fr::from(expected as u64), "byte {i}");
        }
    });
}

#[test]
#[should_panic(expected = "non-negative")]
fn test_decompress_rejects_malformed_bytes() {
    // `d` is negative mod p (a specific known fact about edwards25519's d,
    // also relied on by curve25519-dalek's own `decompress_negative_s_fails`
    // test), so its canonical byte encoding fails ristretto's
    // non-negative-s check.
    let d_bytes: [u8; 32] = curve_d().to_repr();
    base_test().k(K).lookup_bits(LOOKUP_BITS).run(|ctx, range| {
        let fq_chip = FqChip::new(range, LIMB_BITS, NUM_LIMBS);
        let edwards = EdwardsChip::new(&fq_chip, ctx);
        let ristretto = RistrettoChip::new(edwards, ctx);
        ristretto.decompress(ctx, d_bytes);
    });
}

#[test]
fn test_equals_holds_across_torsion_offset_but_not_coordinates() {
    let bytes = dalek_scalar_mul_base_bytes([3u8; 32]);
    base_test().k(K).lookup_bits(LOOKUP_BITS).run(|ctx, range| {
        let fq_chip = FqChip::new(range, LIMB_BITS, NUM_LIMBS);
        let edwards = EdwardsChip::new(&fq_chip, ctx);
        let ristretto = RistrettoChip::new(edwards, ctx);

        let p = ristretto.decompress(ctx, bytes);

        // The point of order 2 on *any* twisted Edwards curve
        // -x^2+y^2=1+dx^2y^2: (0,-1) gives LHS -0+1=1, RHS 1+d*0=1,
        // regardless of d. Adding it moves to a different edwards
        // representative of the *same* ristretto point.
        let order2 = ristretto.edwards.assign_point(ctx, Fq::ZERO, -Fq::ONE);
        let p2 = ristretto.edwards.add(ctx, &p.inner, &order2);
        let p_prime = halo2_ed25519::ristretto::RistrettoPoint { inner: p2 };

        // Different edwards coordinates...
        assert_ne!(p.inner.x.value(), p_prime.inner.x.value());

        // ...but the same ristretto point.
        let eq = ristretto.equals(ctx, &p, &p_prime);
        assert_eq!(*eq.value(), bn256::Fr::ONE);

        // And a compress/compress comparison agrees with `equals`.
        let bytes_p = ristretto.compress(ctx, &p);
        let bytes_p_prime = ristretto.compress(ctx, &p_prime);
        for (i, (a, b)) in bytes_p.iter().zip(bytes_p_prime.iter()).enumerate() {
            assert_eq!(*a.value(), *b.value(), "byte {i}");
        }
    });
}

#[test]
fn test_equals_rejects_different_points() {
    let bytes_a = dalek_scalar_mul_base_bytes([1u8; 32]);
    let bytes_b = dalek_scalar_mul_base_bytes([2u8; 32]);
    base_test().k(K).lookup_bits(LOOKUP_BITS).run(|ctx, range| {
        let fq_chip = FqChip::new(range, LIMB_BITS, NUM_LIMBS);
        let edwards = EdwardsChip::new(&fq_chip, ctx);
        let ristretto = RistrettoChip::new(edwards, ctx);

        let a = ristretto.decompress(ctx, bytes_a);
        let b = ristretto.decompress(ctx, bytes_b);
        let eq = ristretto.equals(ctx, &a, &b);
        assert_eq!(*eq.value(), bn256::Fr::ZERO);
    });
}
