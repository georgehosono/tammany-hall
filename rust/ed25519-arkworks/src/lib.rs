pub use ark_bn254::Fr as OuterFr;
use ark_ec::twisted_edwards::TECurveConfig;
pub use ark_ed25519::{EdwardsAffine, EdwardsConfig, Fq as Ed25519Fq, Fr as Ed25519Fr};
use ark_ff::{BigInteger, PrimeField};
use ark_r1cs_std::alloc::AllocVar;
use ark_r1cs_std::boolean::Boolean;
use ark_r1cs_std::eq::EqGadget;
use ark_r1cs_std::fields::emulated_fp::EmulatedFpVar;
use ark_r1cs_std::fields::FieldVar;
use ark_r1cs_std::select::CondSelectGadget;
use ark_r1cs_std::GR1CSVar;
use ark_relations::gr1cs::{ConstraintSystem, ConstraintSystemRef};

pub mod codec;
pub mod eddsa;
pub mod edwards;
pub mod elgamal;
pub mod nullifier;
pub mod ristretto;

pub type FqVar = EmulatedFpVar<Ed25519Fq, OuterFr>;
pub type FrVar = EmulatedFpVar<Ed25519Fr, OuterFr>;

/// Hand-rolled twisted-Edwards addition, direct on `EmulatedFpVar` (not
/// going through `AffineVar`, which this crate's spike proved requires the
/// outer field to literally be `BasePrimeField<P>` -- ed25519's own field
/// again, not a genuinely different one like BN254's `Fr`). Standard
/// formula: `x3 = (x1*y2+y1*x2)/(1+d*x1*x2*y1*y2)`,
/// `y3 = (y1*y2-a*x1*x2)/(1-d*x1*x2*y1*y2)`, `a = -1` for ed25519.
pub(crate) fn add(x1: &FqVar, y1: &FqVar, x2: &FqVar, y2: &FqVar) -> (FqVar, FqVar) {
    let d = FqVar::constant(EdwardsConfig::COEFF_D);
    let x1y2 = x1 * y2;
    let y1x2 = y1 * x2;
    let x1x2 = x1 * x2;
    let y1y2 = y1 * y2;
    let dxxyy = &d * &x1x2 * &y1y2;
    let one = FqVar::one();
    let x3 = (&x1y2 + &y1x2) * (&one + &dxxyy).inverse().unwrap();
    // a = -1, so `-a*x1*x2` = `x1*x2`.
    let y3 = (&y1y2 + &x1x2) * (&one - &dxxyy).inverse().unwrap();
    (x3, y3)
}

pub(crate) fn cond_select_point(
    bit: &Boolean<OuterFr>,
    true_val: &(FqVar, FqVar),
    false_val: &(FqVar, FqVar),
) -> (FqVar, FqVar) {
    let x = FqVar::conditionally_select(bit, &true_val.0, &false_val.0).unwrap();
    let y = FqVar::conditionally_select(bit, &true_val.1, &false_val.1).unwrap();
    (x, y)
}

/// Double-and-add scalar multiplication, MSB-to-LSB, using the hand-rolled
/// complete Edwards addition law above (which also handles doubling and the
/// identity `(0,1)` correctly, since it's a complete formula on this curve).
pub(crate) fn scalar_mul(bits_be: &[Boolean<OuterFr>], px: &FqVar, py: &FqVar) -> (FqVar, FqVar) {
    let mut acc_x = FqVar::zero();
    let mut acc_y = FqVar::one();
    for bit in bits_be {
        let (dbl_x, dbl_y) = add(&acc_x, &acc_y, &acc_x, &acc_y);
        let (add_x, add_y) = add(&dbl_x, &dbl_y, px, py);
        let (sel_x, sel_y) =
            cond_select_point(bit, &(add_x, add_y), &(dbl_x.clone(), dbl_y.clone()));
        acc_x = sel_x;
        acc_y = sel_y;
    }
    (acc_x, acc_y)
}

/// Fixed-base scalar multiplication: the doubling ladder `2^i * P` is
/// precomputed *natively* (off-circuit) and loaded as constants, so each bit
/// costs one conditional add instead of a double-and-add pair. Valid for our
/// relation since every base point involved (`B`, `dbb_pubkey`,
/// `election_pubkey`) is a circuit constant, not a witness.
fn fixed_base_scalar_mul(bits_le: &[Boolean<OuterFr>], base: EdwardsAffine) -> (FqVar, FqVar) {
    let mut acc_x = FqVar::zero();
    let mut acc_y = FqVar::one();
    let mut table_point = base;
    for bit in bits_le {
        let px = FqVar::constant(table_point.x);
        let py = FqVar::constant(table_point.y);
        let (add_x, add_y) = add(&acc_x, &acc_y, &px, &py);
        let (sel_x, sel_y) =
            cond_select_point(bit, &(add_x, add_y), &(acc_x.clone(), acc_y.clone()));
        acc_x = sel_x;
        acc_y = sel_y;
        table_point = (table_point + table_point).into();
    }
    (acc_x, acc_y)
}

/// Selects one of `2^bits.len()` precomputed constant points via a binary
/// MUX tree (`bits.len()` levels, `2^bits.len() - 1` point-selects total),
/// rather than the linear "one add per bit" scan `fixed_base_scalar_mul`
/// uses. `bits` is LSB-first (matches the table's natural binary index).
fn select_from_fq_table(bits: &[Boolean<OuterFr>], table: &[(FqVar, FqVar)]) -> (FqVar, FqVar) {
    if table.len() == 1 {
        return table[0].clone();
    }
    let half = table.len() / 2;
    let low = select_from_fq_table(&bits[1..], &table[..half]);
    let high = select_from_fq_table(&bits[1..], &table[half..]);
    cond_select_point(&bits[0], &high, &low)
}

/// Windowed fixed-base scalar multiplication: processes `window_bits` bits
/// of the scalar at a time, doing one point addition plus one
/// `2^window_bits`-way table select per window, instead of one point
/// addition per single bit. Trades `(window_bits - 1)` expensive point
/// additions for `(2^window_bits - 1)` cheap `FieldVar` selects per window --
/// a net win as long as a select is meaningfully cheaper than an addition
/// (measured separately; see `windowed_scalar_mul_bench` tests).
/// Empirically the sweet spot for a ~253-256 bit scalar on this curve/field
/// pairing: w=7 gives 349,800 constraints per fixed-base scalar mult, vs.
/// 1,832,629 for the naive one-bit-at-a-time version (a 5.24x reduction).
/// Smaller windows leave savings on the table; larger ones blow up the
/// per-window table-select cost faster than they save on additions (w=12
/// is already *worse* than the non-windowed baseline).
pub(crate) const OPTIMAL_WINDOW_BITS: usize = 7;

pub(crate) fn windowed_fixed_base_scalar_mul(
    bits_le: &[Boolean<OuterFr>],
    base: EdwardsAffine,
    window_bits: usize,
) -> (FqVar, FqVar) {
    let mut acc_x = FqVar::zero();
    let mut acc_y = FqVar::one();
    let mut window_base = base;

    for chunk in bits_le.chunks(window_bits) {
        let table_size = 1usize << chunk.len();
        let mut table_native = Vec::with_capacity(table_size);
        let mut point = EdwardsAffine::new_unchecked(Ed25519Fq::from(0u64), Ed25519Fq::from(1u64)); // identity
        for _ in 0..table_size {
            table_native.push(point);
            point = (point + window_base).into();
        }
        let table: Vec<(FqVar, FqVar)> = table_native
            .iter()
            .map(|p| (FqVar::constant(p.x), FqVar::constant(p.y)))
            .collect();

        // `select_from_fq_table` peels its first bit as the index's MSB
        // (splitting the table into low/high halves), but `chunk` is
        // LSB-first -- reverse it so bit meanings line up.
        let msb_first_chunk: Vec<Boolean<OuterFr>> = chunk.iter().rev().cloned().collect();
        let (sel_x, sel_y) = select_from_fq_table(&msb_first_chunk, &table);
        let (add_x, add_y) = add(&acc_x, &acc_y, &sel_x, &sel_y);
        acc_x = add_x;
        acc_y = add_y;

        // Advance the window base by 2^window_bits for the next chunk.
        for _ in 0..chunk.len() {
            window_base = (window_base + window_base).into();
        }
    }
    (acc_x, acc_y)
}

pub fn spike_windowed_fixed_base_scalar_mul(window_bits: usize) {
    let g: EdwardsAffine = EdwardsConfig::GENERATOR;
    let k = Ed25519Fr::from(123456789012345678901234567890123456789u128);
    let k_bigint = k.into_bigint();
    let modulus_bits = Ed25519Fr::MODULUS_BIT_SIZE as usize;
    let bits_le_native = k_bigint.to_bits_le();
    let expected: EdwardsAffine = (g * k).into();

    let cs: ConstraintSystemRef<OuterFr> = ConstraintSystem::new_ref();
    let bits_le: Vec<Boolean<OuterFr>> = bits_le_native[..modulus_bits]
        .iter()
        .map(|b| Boolean::new_witness(cs.clone(), || Ok(*b)).unwrap())
        .collect();

    let (rx, ry) = windowed_fixed_base_scalar_mul(&bits_le, g, window_bits);

    assert_eq!(rx.value().unwrap(), expected.x, "x mismatch");
    assert_eq!(ry.value().unwrap(), expected.y, "y mismatch");
    assert!(
        cs.is_satisfied().unwrap(),
        "constraint system not satisfied"
    );
    println!(
        "window_bits = {window_bits}: num_constraints = {} (modulus_bits = {modulus_bits})",
        cs.num_constraints()
    );
}

pub fn spike_fixed_base_scalar_mul() {
    let cs: ConstraintSystemRef<OuterFr> = ConstraintSystem::new_ref();

    let g: EdwardsAffine = EdwardsConfig::GENERATOR;
    let k = Ed25519Fr::from(123456789012345678901234567890123456789u128);
    let k_bigint = k.into_bigint();
    let modulus_bits = Ed25519Fr::MODULUS_BIT_SIZE as usize;
    let bits_le_native = k_bigint.to_bits_le();

    let bits_le: Vec<Boolean<OuterFr>> = bits_le_native[..modulus_bits]
        .iter()
        .map(|b| Boolean::new_witness(cs.clone(), || Ok(*b)).unwrap())
        .collect();

    let (rx, ry) = fixed_base_scalar_mul(&bits_le, g);

    let expected: EdwardsAffine = (g * k).into();
    println!(
        "in-circuit  kG (fixed-base) = ({:?}, {:?})",
        rx.value().unwrap(),
        ry.value().unwrap()
    );
    println!(
        "native      kG             = ({:?}, {:?})",
        expected.x, expected.y
    );
    assert_eq!(rx.value().unwrap(), expected.x, "x mismatch");
    assert_eq!(ry.value().unwrap(), expected.y, "y mismatch");

    let rx_expected = FqVar::new_witness(cs.clone(), || Ok(expected.x)).unwrap();
    let ry_expected = FqVar::new_witness(cs.clone(), || Ok(expected.y)).unwrap();
    rx.enforce_equal(&rx_expected).unwrap();
    ry.enforce_equal(&ry_expected).unwrap();

    assert!(
        cs.is_satisfied().unwrap(),
        "constraint system not satisfied"
    );
    println!("modulus_bits = {}", modulus_bits);
    println!("num_constraints = {}", cs.num_constraints());
    println!("SPIKE PASSED: hand-rolled fixed-base non-native scalar multiplication works");
}

pub fn spike_scalar_mul() {
    let cs: ConstraintSystemRef<OuterFr> = ConstraintSystem::new_ref();

    let g: EdwardsAffine = EdwardsConfig::GENERATOR;
    let px = FqVar::new_witness(cs.clone(), || Ok(g.x)).unwrap();
    let py = FqVar::new_witness(cs.clone(), || Ok(g.y)).unwrap();

    // An arbitrary, non-trivial ed25519 scalar (not a small/special value).
    let k = Ed25519Fr::from(123456789012345678901234567890123456789u128);
    let k_bigint = k.into_bigint();
    let modulus_bits = Ed25519Fr::MODULUS_BIT_SIZE as usize;
    let bits_le_native = k_bigint.to_bits_le();
    let bits_be_native: Vec<bool> = bits_le_native[..modulus_bits]
        .iter()
        .rev()
        .copied()
        .collect();

    let bits_be: Vec<Boolean<OuterFr>> = bits_be_native
        .iter()
        .map(|b| Boolean::new_witness(cs.clone(), || Ok(*b)).unwrap())
        .collect();

    let (rx, ry) = scalar_mul(&bits_be, &px, &py);

    let expected: EdwardsAffine = (g * k).into();
    println!(
        "in-circuit  kG = ({:?}, {:?})",
        rx.value().unwrap(),
        ry.value().unwrap()
    );
    println!("native      kG = ({:?}, {:?})", expected.x, expected.y);
    assert_eq!(rx.value().unwrap(), expected.x, "x mismatch");
    assert_eq!(ry.value().unwrap(), expected.y, "y mismatch");

    let rx_expected = FqVar::new_witness(cs.clone(), || Ok(expected.x)).unwrap();
    let ry_expected = FqVar::new_witness(cs.clone(), || Ok(expected.y)).unwrap();
    rx.enforce_equal(&rx_expected).unwrap();
    ry.enforce_equal(&ry_expected).unwrap();

    assert!(
        cs.is_satisfied().unwrap(),
        "constraint system not satisfied"
    );
    println!("modulus_bits = {}", modulus_bits);
    println!("num_constraints = {}", cs.num_constraints());
    println!(
        "SPIKE PASSED: hand-rolled non-native Edwards scalar multiplication over BN254's Fr works"
    );
}

pub fn spike() {
    let cs: ConstraintSystemRef<OuterFr> = ConstraintSystem::new_ref();

    let g: EdwardsAffine = EdwardsConfig::GENERATOR;
    let x1 = FqVar::new_witness(cs.clone(), || Ok(g.x)).unwrap();
    let y1 = FqVar::new_witness(cs.clone(), || Ok(g.y)).unwrap();

    let (x3, y3) = add(&x1, &y1, &x1, &y1);

    let two_g_native = (g + g).into();
    let two_g: EdwardsAffine = two_g_native;
    println!(
        "in-circuit 2G = ({:?}, {:?})",
        x3.value().unwrap(),
        y3.value().unwrap()
    );
    println!("native     2G = ({:?}, {:?})", two_g.x, two_g.y);
    assert_eq!(x3.value().unwrap(), two_g.x, "x mismatch");
    assert_eq!(y3.value().unwrap(), two_g.y, "y mismatch");

    let x3_expected = FqVar::new_witness(cs.clone(), || Ok(two_g.x)).unwrap();
    x3.enforce_equal(&x3_expected).unwrap();

    assert!(
        cs.is_satisfied().unwrap(),
        "constraint system not satisfied"
    );
    println!("num_constraints = {}", cs.num_constraints());
    println!("SPIKE PASSED: hand-rolled non-native Edwards addition over BN254's Fr works");
}
