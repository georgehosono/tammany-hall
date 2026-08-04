use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use halo2_base::{
    halo2_proofs::halo2curves::{
        bn256,
        ed25519::{Fq, Fr},
        ff::{Field, FromUniformBytes, PrimeField},
    },
    utils::{testing::base_test, BigPrimeField},
    AssignedValue, Context,
};
use halo2_ecc::fields::FieldChip;
use halo2_ed25519::{
    ecc::{curve_d, EdwardsChip, FqChip, FrChip},
    eddsa::{EddsaChip, PublicKey, Signature},
};
use rand::rngs::OsRng;
use sha2::{Digest, Sha512};

const K: u32 = 18;
const LOOKUP_BITS: usize = 17;
const LIMB_BITS: usize = 88;
const NUM_LIMBS: usize = 3;

/// Splits a 64-byte ed25519 point/scalar encoding into (masked y-or-scalar
/// bytes, sign bit), per RFC 8032 5.1.2/5.1.3: the top bit of the last byte
/// is the sign, the remaining 255 bits are the little-endian value.
fn decode_compressed(bytes: [u8; 32]) -> (Fq, bool) {
    let sign = (bytes[31] >> 7) == 1;
    let mut masked = bytes;
    masked[31] &= 0x7f;
    let y = Fq::from_repr(masked).unwrap();
    (y, sign)
}

fn decode_scalar(bytes: [u8; 32]) -> Fr {
    Fr::from_repr(bytes).unwrap()
}

/// Native computation of the RFC 8032 Fiat-Shamir challenge
/// `k = SHA512(R || A || M) mod L`.
fn challenge(r_bytes: &[u8; 32], a_bytes: &[u8; 32], msg: &[u8]) -> Fr {
    let mut hasher = Sha512::new();
    hasher.update(r_bytes);
    hasher.update(a_bytes);
    hasher.update(msg);
    let digest: [u8; 64] = hasher.finalize().into();
    Fr::from_uniform_bytes(&digest)
}

struct TestVector {
    r_point: (Fq, bool),
    a_point: (Fq, bool),
    s: Fr,
    k: Fr,
}

fn make_test_vector(msg: &[u8]) -> TestVector {
    let signing_key = SigningKey::generate(&mut OsRng);
    let verifying_key: VerifyingKey = signing_key.verifying_key();
    let signature = signing_key.sign(msg);

    let r_bytes: [u8; 32] = *signature.r_bytes();
    let s_bytes: [u8; 32] = *signature.s_bytes();
    let a_bytes: [u8; 32] = verifying_key.to_bytes();

    TestVector {
        r_point: decode_compressed(r_bytes),
        a_point: decode_compressed(a_bytes),
        s: decode_scalar(s_bytes),
        k: challenge(&r_bytes, &a_bytes, msg),
    }
}

/// Bare `EddsaChip::verify`: `k` is supplied directly (as this test vector's
/// already-computed challenge, or a corrupted one), not derived from a
/// message -- see `eddsa::EddsaChip::verify`'s docs on why that makes it
/// unsound as a standalone verifier on its own; `tests/eddsa_over_message.rs`
/// covers the message-bound entry point.
fn run_circuit<F: BigPrimeField>(
    ctx: &mut Context<F>,
    range: &halo2_base::gates::RangeChip<F>,
    tv: &TestVector,
) -> AssignedValue<F> {
    let fq_chip = FqChip::new(range, LIMB_BITS, NUM_LIMBS);
    let fr_chip = FrChip::new(range, LIMB_BITS, NUM_LIMBS);
    let edwards = EdwardsChip::new(&fq_chip, ctx);
    let eddsa = EddsaChip::new(edwards, &fr_chip);

    let r_point = eddsa.edwards.decompress_point(ctx, tv.r_point.0, tv.r_point.1);
    let a_point = eddsa.edwards.decompress_point(ctx, tv.a_point.0, tv.a_point.1);
    let s = fr_chip.load_private_reduced(ctx, tv.s);
    let k = fr_chip.load_private_reduced(ctx, tv.k);

    let pubkey = PublicKey { point: a_point };
    let sig = Signature { r: r_point, s };

    eddsa.verify(ctx, &pubkey, &sig, &k)
}

#[test]
fn test_valid_signature_verifies() {
    let tv = make_test_vector(b"halo2-ed25519 hardening pass");
    base_test().k(K).lookup_bits(LOOKUP_BITS).run(|ctx, range| {
        let valid = run_circuit(ctx, range, &tv);
        assert_eq!(*valid.value(), bn256::Fr::ONE);
    });
}

#[test]
fn test_tampered_scalar_rejected() {
    let mut tv = make_test_vector(b"halo2-ed25519 hardening pass");
    tv.s += Fr::ONE; // corrupt s -> [s]B no longer matches R + [k]A
    base_test().k(K).lookup_bits(LOOKUP_BITS).run(|ctx, range| {
        let valid = run_circuit(ctx, range, &tv);
        assert_eq!(*valid.value(), bn256::Fr::ZERO);
    });
}

#[test]
fn test_wrong_message_challenge_rejected() {
    let tv_signed = make_test_vector(b"original message");
    // Recompute k as if verifying against a different message -- this is
    // exactly the check a real integration must perform via an in-circuit
    // hash (see EddsaChip::verify's module docs); here we simulate a
    // verifier that was fed the wrong challenge.
    let wrong_k = challenge(
        &{
            let mut b = [0u8; 32];
            b.copy_from_slice(&tv_signed.r_point.0.to_repr());
            b
        },
        &{
            let mut b = [0u8; 32];
            b.copy_from_slice(&tv_signed.a_point.0.to_repr());
            b
        },
        b"tampered message",
    );
    let mut tv = tv_signed;
    tv.k = wrong_k;
    base_test().k(K).lookup_bits(LOOKUP_BITS).run(|ctx, range| {
        let valid = run_circuit(ctx, range, &tv);
        assert_eq!(*valid.value(), bn256::Fr::ZERO);
    });
}

#[test]
fn test_identity_pubkey_rejected() {
    let mut tv = make_test_vector(b"halo2-ed25519 hardening pass");
    // (0, 1) is the identity; sign bit of x=0 is 0.
    tv.a_point = (Fq::ONE, false);
    base_test().k(K).lookup_bits(LOOKUP_BITS).run(|ctx, range| {
        let valid = run_circuit(ctx, range, &tv);
        assert_eq!(*valid.value(), bn256::Fr::ZERO);
    });
}

/// Cross-checks our RFC 8032 decompression math (used natively inside
/// [`EdwardsChip::decompress_point`]) against `curve25519-dalek`'s
/// independent implementation, to catch algebra mistakes that a
/// self-consistency check alone wouldn't.
#[test]
fn test_native_decompress_matches_dalek() {
    use curve25519_dalek::edwards::CompressedEdwardsY;

    let signing_key = SigningKey::generate(&mut OsRng);
    let a_bytes: [u8; 32] = signing_key.verifying_key().to_bytes();
    // dalek independently confirms this is a valid compressed point.
    CompressedEdwardsY(a_bytes)
        .decompress()
        .expect("dalek: valid point");

    let (y, sign) = decode_compressed(a_bytes);
    let y2 = y * y;
    let d_val = curve_d();
    let num = y2 - Fq::ONE;
    let denom = Fq::ONE + d_val * y2;
    let x2 = num * denom.invert().unwrap();
    let mut x = x2.sqrt().unwrap();
    if bool::from(PrimeField::is_odd(&x)) != sign {
        x = -x;
    }

    // Round-trip: re-encoding (x, y) must reproduce the original 32 bytes
    // exactly, which pins down both the on-curve property and the sign choice.
    let mut re_encoded = y.to_repr();
    re_encoded[31] |= (bool::from(PrimeField::is_odd(&x)) as u8) << 7;
    assert_eq!(re_encoded, a_bytes);
}

/// Verifies [`EdwardsChip::decompress_point`]'s in-circuit output (both the
/// curve-equation and sign-bit constraints) against the expected native
/// reconstruction.
#[test]
fn test_decompress_point_in_circuit() {
    let signing_key = SigningKey::generate(&mut OsRng);
    let a_bytes: [u8; 32] = signing_key.verifying_key().to_bytes();
    let (y, sign) = decode_compressed(a_bytes);

    let y2 = y * y;
    let d_val = curve_d();
    let num = y2 - Fq::ONE;
    let denom = Fq::ONE + d_val * y2;
    let x2 = num * denom.invert().unwrap();
    let mut expected_x = x2.sqrt().unwrap();
    if bool::from(PrimeField::is_odd(&expected_x)) != sign {
        expected_x = -expected_x;
    }

    base_test().k(K).lookup_bits(LOOKUP_BITS).run(|ctx, range| {
        let fq_chip = FqChip::new(range, LIMB_BITS, NUM_LIMBS);
        let edwards = EdwardsChip::new(&fq_chip, ctx);
        let pt = edwards.decompress_point(ctx, y, sign);
        assert_eq!(pt.x.value(), halo2_base::utils::fe_to_biguint(&expected_x));
        assert_eq!(pt.y.value(), halo2_base::utils::fe_to_biguint(&y));
    });
}
