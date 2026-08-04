use halo2_base::{
    halo2_proofs::halo2curves::{
        ed25519::{Ed25519, Ed25519Affine, Fq, Fr},
        ff::Field,
        group::{Curve, Group},
    },
    utils::testing::base_test,
};
use halo2_ecc::fields::FieldChip;
use halo2_ed25519::ecc::{generator, EdwardsChip, FqChip, FrChip};
use rand::{rngs::StdRng, SeedableRng};

const K: u32 = 18;
const LOOKUP_BITS: usize = 17;
const LIMB_BITS: usize = 88;
const NUM_LIMBS: usize = 3;

#[test]
fn test_generator_on_curve() {
    base_test().k(K).lookup_bits(LOOKUP_BITS).run(|ctx, range| {
        let fq_chip = FqChip::new(range, LIMB_BITS, NUM_LIMBS);
        let edwards = EdwardsChip::new(&fq_chip, ctx);
        let g = edwards.assign_constant_point(ctx, generator());
        edwards.check_on_curve(ctx, &g);
    });
}

#[test]
fn test_add_matches_native() {
    let mut rng = StdRng::seed_from_u64(0);
    let a_native = Ed25519::random(&mut rng);
    let b_native = Ed25519::random(&mut rng);
    let sum_native = (a_native + b_native).to_affine();
    let a_aff = a_native.to_affine();
    let b_aff = b_native.to_affine();

    base_test().k(K).lookup_bits(LOOKUP_BITS).run(|ctx, range| {
        let fq_chip = FqChip::new(range, LIMB_BITS, NUM_LIMBS);
        let edwards = EdwardsChip::new(&fq_chip, ctx);
        let a = edwards.assign_constant_point(ctx, a_aff);
        let b = edwards.assign_constant_point(ctx, b_aff);
        let sum = edwards.add(ctx, &a, &b);
        assert_eq!(sum.x.value(), fe_to_biguint(&sum_native.x));
        assert_eq!(sum.y.value(), fe_to_biguint(&sum_native.y));
    });
}

#[test]
fn test_double_matches_native() {
    let mut rng = StdRng::seed_from_u64(1);
    let a_native = Ed25519::random(&mut rng);
    let doubled_native = a_native.double().to_affine();
    let a_aff = a_native.to_affine();

    base_test().k(K).lookup_bits(LOOKUP_BITS).run(|ctx, range| {
        let fq_chip = FqChip::new(range, LIMB_BITS, NUM_LIMBS);
        let edwards = EdwardsChip::new(&fq_chip, ctx);
        let a = edwards.assign_constant_point(ctx, a_aff);
        let doubled = edwards.double(ctx, &a);
        assert_eq!(doubled.x.value(), fe_to_biguint(&doubled_native.x));
        assert_eq!(doubled.y.value(), fe_to_biguint(&doubled_native.y));
    });
}

#[test]
fn test_identity_is_identity() {
    base_test().k(K).lookup_bits(LOOKUP_BITS).run(|ctx, range| {
        let fq_chip = FqChip::new(range, LIMB_BITS, NUM_LIMBS);
        let edwards = EdwardsChip::new(&fq_chip, ctx);
        let identity = edwards.assign_constant_point(ctx, Ed25519Affine::identity());
        let is_id = edwards.is_identity(ctx, &identity);
        assert_eq!(
            is_id.value(),
            &halo2_base::halo2_proofs::halo2curves::bn256::Fr::ONE
        );

        let g = edwards.assign_constant_point(ctx, generator());
        let is_id = edwards.is_identity(ctx, &g);
        assert_eq!(
            is_id.value(),
            &halo2_base::halo2_proofs::halo2curves::bn256::Fr::ZERO
        );
    });
}

#[test]
fn test_scalar_multiply_matches_native() {
    let mut rng = StdRng::seed_from_u64(2);
    let scalar = Fr::random(&mut rng);
    let base_native = Ed25519::random(&mut rng);
    let expected = (base_native * scalar).to_affine();
    let base_aff = base_native.to_affine();

    base_test().k(K).lookup_bits(LOOKUP_BITS).run(|ctx, range| {
        let fq_chip = FqChip::new(range, LIMB_BITS, NUM_LIMBS);
        let fr_chip = FrChip::new(range, LIMB_BITS, NUM_LIMBS);
        let edwards = EdwardsChip::new(&fq_chip, ctx);

        let base = edwards.assign_constant_point(ctx, base_aff);
        let s = fr_chip.load_private(ctx, scalar);
        let bits = edwards.scalar_to_bits(ctx, s.limbs());

        let result = edwards.scalar_multiply(ctx, &base, &bits);
        assert_eq!(result.x.value(), fe_to_biguint(&expected.x));
        assert_eq!(result.y.value(), fe_to_biguint(&expected.y));
    });
}

fn fe_to_biguint(fe: &Fq) -> num_bigint::BigUint {
    halo2_base::utils::fe_to_biguint(fe)
}

#[test]
fn test_compress_point_matches_encoding() {
    let mut rng = StdRng::seed_from_u64(9);
    let native = Ed25519::random(&mut rng);
    let aff = native.to_affine();
    let expected: [u8; 32] = aff.to_bytes();

    base_test().k(K).lookup_bits(LOOKUP_BITS).run(|ctx, range| {
        let fq_chip = FqChip::new(range, LIMB_BITS, NUM_LIMBS);
        let edwards = EdwardsChip::new(&fq_chip, ctx);
        let pt = edwards.assign_constant_point(ctx, aff);
        let bytes = edwards.compress_point(ctx, &pt);
        for i in 0..32 {
            assert_eq!(
                *bytes[i].value(),
                halo2_base::halo2_proofs::halo2curves::bn256::Fr::from(expected[i] as u64),
                "byte {i}"
            );
        }
    });
}
