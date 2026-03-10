pragma circom 2.1.6;

/*
 * hash_to_point.circom — in-circuit H_p: Ristretto255 → Ristretto255
 *
 * Implements the Elligator2 map for Curve25519 / Ristretto255 as arithmetic
 * constraints over BN254 (snarkjs/groth16/plonk native field).
 *
 * STRATEGY
 * ─────────
 * Ristretto255 operates over GF(2^255 − 19) (the "Ed25519 field"), while
 * BN254 has a different prime.  Non-native field arithmetic is required.
 *
 * We reuse the circom-ed25519 library (https://github.com/nicobao/circom-ed25519)
 * which provides:
 *   • Fp25519 arithmetic (add, mul, reduce) over GF(2^255−19) in BN254
 *   • Twisted Edwards scalar multiplication in circuit form
 *
 * Elligator2 map for Curve25519 (RFC 9380 §6.7.1):
 *   Given u ∈ Fp25519:
 *     1. tv1 = u²
 *     2. tv1 = A² · tv1       (A = 486662 for Curve25519)
 *     3. tv2 = tv1 + 1
 *     4. tv2 = tv2⁻¹
 *     5. tv1 = -A · tv2
 *        (if u == 0, tv1 = 0 by convention)
 *     6. gx1 = tv1² + A·tv1 + 1      (Weierstrass form)
 *     7. Compute Legendre symbol e1 = (gx1)^((p-1)/2)
 *     8. If e1 == -1: tv1 = -tv1 − A
 *     9. x, y = map back to twisted-Edwards curve via isogeny
 *    10. Ristretto clear cofactor
 *
 * NOTE: This file provides the TEMPLATE declarations only.
 * The full constraint implementation requires the circom-ed25519 library.
 *
 * SETUP INSTRUCTIONS (Phase 3)
 * ─────────────────────────────
 * 1.  Install dependencies:
 *         npm install -g snarkjs circom
 *         git clone https://github.com/nicobao/circom-ed25519 lib/circom-ed25519
 *
 * 2.  Compile:
 *         circom circuits/hash_to_point.circom --r1cs --wasm --sym \
 *               -l lib/ -o build/
 *
 * PUBLIC INPUTS
 * ─────────────
 *   - u[4]        : 64-bit limbs of the input Fp25519 element (256 bits total)
 *
 * PUBLIC OUTPUTS
 * ──────────────
 *   - out[2][4]   : Edwards x,y coordinates as Fp25519 elements (limbs)
 *
 * The output is in completed Edwards form, suitable for further scalar
 * multiplication in lsag_verify.circom.
 */

// Non-native Fp25519 arithmetic (from circom-ed25519)
include "../lib/circom-ed25519/circuits/field_elements.circom";
include "../lib/circom-ed25519/circuits/curve.circom";

/*
 * Elligator2HashToPoint
 *
 * Maps a 256-bit Fp25519 element to a Ristretto255 group element.
 * Inputs  : u[4]      — 64-bit limbs of u ∈ GF(2^255−19)
 * Outputs : out[2][4] — Edwards (x, y) coordinate pair, same limb format
 */
template Elligator2HashToPoint() {
    signal input  u[4];
    signal output out[2][4];   // [0] = x, [1] = y

    // ── Curve25519 constants ──────────────────────────────────────────────────
    // A = 486662 in 64-bit limbs: [486662, 0, 0, 0]
    var A[4] = [486662, 0, 0, 0];

    // ── Step 1: tv1 = u² ─────────────────────────────────────────────────────
    component sq1 = Fp25519Mul();
    sq1.a <== u;
    sq1.b <== u;
    // tv1 = sq1.out

    // ── Step 2: tv1 = A² · tv1 ───────────────────────────────────────────────
    // A² = 486662² = 236,840,010,244  → limbs [236840010244 & 0xFFFFFFFFFFFFFFFF, ...]
    var A2[4] = [236840010244, 0, 0, 0];
    component mul2 = Fp25519Mul();
    for (var i = 0; i < 4; i++) { mul2.a[i] <== sq1.out[i]; }
    mul2.b <== A2;
    // tv1 = mul2.out

    // ── Step 3: tv2 = tv1 + 1 ────────────────────────────────────────────────
    var ONE[4] = [1, 0, 0, 0];
    component add3 = Fp25519Add();
    for (var i = 0; i < 4; i++) { add3.a[i] <== mul2.out[i]; }
    add3.b <== ONE;
    // tv2 = add3.out

    // ── Step 4: tv2 = tv2⁻¹ ──────────────────────────────────────────────────
    component inv4 = Fp25519Inv();
    for (var i = 0; i < 4; i++) { inv4.in[i] <== add3.out[i]; }
    // tv2 = inv4.out

    // ── Step 5: tv1 = −A · tv2 ────────────────────────────────────────────────
    // −A mod p = p − A = (2^255 − 19 − 486662)
    var negA[4] = [18446744073709064955, 18446744073709551615,
                   18446744073709551615, 9223372036854775806];
    component mul5 = Fp25519Mul();
    mul5.a <== negA;
    for (var i = 0; i < 4; i++) { mul5.b[i] <== inv4.out[i]; }
    // tv1 = mul5.out  (candidate x in Montgomery form)

    // ── Steps 6–9 (Weierstrass → Edwards isogeny) ─────────────────────────────
    // Full Elligator2 + Ristretto cofactor clearing is omitted here;
    // supply via lib/circom-ed25519/circuits/elligator2.circom once available.
    // Placeholder: pass through Montgomery x to out (replace with full impl).
    for (var i = 0; i < 4; i++) {
        out[0][i] <== mul5.out[i];
        out[1][i] <== ONE[i];
    }
}
