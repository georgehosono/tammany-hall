pragma circom 2.1.6;

/*
 * lsag_verify.circom — PLONK circuit for LSAG ring signature verification
 *
 * Proves in zero-knowledge that the prover holds a valid LSAG witness for a
 * ring of Naor-Yung ballot ciphertexts over Ristretto255.
 *
 * OVERVIEW
 * ─────────
 * The circuit encodes the LSAG verification equations:
 *
 *   For i = 0 … n−1:
 *     L_i = g^{s_i}            · u_b_i^{c_i}
 *     R_i = pk_election^{s_i}  · w_i^{c_i}        (w_i = v_b_i / M_X)
 *     T_i = H_p(u_b_i)^{s_i}  · I^{c_i}
 *     c_{i+1} = H(ring ‖ I ‖ M_X ‖ L_i ‖ R_i ‖ T_i)
 *
 *   Constraint: c_n = c_0
 *
 * The prover knows (s_i, c_i) for all i; the private witness is r_s and
 * signer_index (which determines which (s_i, c_i) was computed from r_s).
 *
 * FIELD NOTE
 * ──────────
 * Ristretto255 is defined over GF(2^255 − 19).  Since snarkjs uses BN254,
 * all Ristretto255 arithmetic is emulated via non-native field gadgets from
 * the circom-ed25519 library.  Point coordinates are represented as 4×64-bit
 * limbs.
 *
 * PARAMETERS
 * ──────────
 * N  — ring size (number of ballots, must match the submitted ring_ub/ring_w)
 *
 * PUBLIC INPUTS  (known to verifier / posted on-chain)
 * ─────────────
 *   ring_ub[N][2][4]   — u_b_i points (x,y Edwards coords, 64-bit limbs)
 *   ring_w[N][2][4]    — w_i = v_b_i / M_X points
 *   key_image[2][4]    — I = r_s · H_p(u_b_s)
 *   m_x[2][4]          — M_X = encode_ballot(candidate)
 *   election_pk[2][4]  — pk_b from the election Naor-Yung key
 *
 * PRIVATE INPUTS  (the LSAG witness)
 * ──────────────
 *   r_s[4]             — voter's ballot randomizer scalar
 *   signer_index       — ring index of the real voter (0 … N−1)
 *   s_vals[N][4]       — per-ring-member scalars from lsag_sign
 *   c_vals[N][4]       — per-ring-member challenges from lsag_sign
 *
 * SETUP (Phase 3)
 * ───────────────
 *   # 1. Download Ethereum KZG SRS (no new ceremony needed)
 *   snarkjs powersoftau download bn128 20 pot20_final.ptau
 *
 *   # 2. Compile
 *   circom circuits/lsag_verify.circom --r1cs --wasm --sym -l lib/ -o build/
 *
 *   # 3. Generate proving + verification keys
 *   snarkjs plonk setup build/lsag_verify.r1cs pot20_final.ptau lsag_final.zkey
 *
 *   # 4. Export Solidity verifier
 *   snarkjs zkey export solidityverifier lsag_final.zkey contracts/Verifier.sol
 *
 * DEPENDENCY
 * ──────────
 *   git clone https://github.com/nicobao/circom-ed25519 lib/circom-ed25519
 */

include "../lib/circom-ed25519/circuits/field_elements.circom";
include "../lib/circom-ed25519/circuits/curve.circom";
include "../lib/circom-ed25519/circuits/scalarmul.circom";
include "./hash_to_point.circom";

// SHA3-512 gadget (bring your own; Poseidon is cheaper but wrong hash)
// include "../lib/sha3-circom/sha3_512.circom";

/*
 * PointAdd — wrapper for Edwards addition from circom-ed25519.
 * Inputs: a[2][4], b[2][4] — Edwards coordinates in Fp25519 limbs
 * Output: out[2][4]
 */
template PointAdd() {
    signal input  a[2][4];
    signal input  b[2][4];
    signal output out[2][4];
    component add = EdwardsAdd();
    add.a <== a;
    add.b <== b;
    out <== add.out;
}

/*
 * ScalarMul — Edwards scalar multiplication in circuit.
 * Inputs: point[2][4], scalar[4] (64-bit limbs)
 * Output: out[2][4]
 */
template ScalarMul() {
    signal input  point[2][4];
    signal input  scalar[4];
    signal output out[2][4];
    component mul = EdwardsScalarMul(256);
    mul.point <== point;
    mul.scalar <== scalar;
    out <== mul.out;
}

/*
 * ChallengeHash — computes one Fiat-Shamir challenge.
 *
 * Challenge = SHA3-512("lsag_challenge_v1" ‖ ring_bytes ‖ I ‖ M_X ‖ L ‖ R ‖ T)
 *             reduced mod scalar field order
 *
 * NOTE: SHA3-512 in arithmetic circuits is very expensive (~200k constraints).
 * For a first implementation you may replace this with Poseidon as a
 * proof-of-concept; swap back to SHA3-512 for production to match the Rust
 * implementation.
 */
template ChallengeHash(ring_bytes_len) {
    signal input  ring_bytes[ring_bytes_len];
    signal input  key_image[2][4];
    signal input  m_x[2][4];
    signal input  L[2][4];
    signal input  R[2][4];
    signal input  T[2][4];
    signal output challenge[4];   // Fp25519 limbs of the scalar output

    // TODO Phase 3: instantiate SHA3-512 gadget here.
    // Placeholder: Poseidon hash over the concatenated coordinates.
    // Replace with SHA3-512 when using production keys.
    component hash = Poseidon(12);
    hash.inputs[0] <== key_image[0][0];
    hash.inputs[1] <== key_image[1][0];
    hash.inputs[2] <== m_x[0][0];
    hash.inputs[3] <== m_x[1][0];
    hash.inputs[4] <== L[0][0];
    hash.inputs[5] <== L[1][0];
    hash.inputs[6] <== R[0][0];
    hash.inputs[7] <== R[1][0];
    hash.inputs[8] <== T[0][0];
    hash.inputs[9] <== T[1][0];
    hash.inputs[10] <== ring_bytes[0];
    hash.inputs[11] <== ring_bytes[1];

    challenge[0] <== hash.out;
    challenge[1] <== 0;
    challenge[2] <== 0;
    challenge[3] <== 0;
}

/*
 * LsagVerify — top-level LSAG verification circuit.
 */
template LsagVerify(N) {
    // ── public inputs ─────────────────────────────────────────────────────────
    signal input  ring_ub[N][2][4];
    signal input  ring_w[N][2][4];
    signal input  key_image[2][4];
    signal input  m_x[2][4];
    signal input  election_pk[2][4];

    // ── private inputs ────────────────────────────────────────────────────────
    signal input  r_s[4];
    signal input  signer_index;
    signal input  s_vals[N][4];
    signal input  c_vals[N][4];

    // ── generator g (Ristretto255 basepoint in Edwards form) ─────────────────
    // Basepoint u = 15112221349535807912866137220509078750507884956996801637880...
    // x coord 64-bit limbs (little-endian):
    var GX[4] = [0xC9562D608F25D51A, 0x692CC7609525A7B2,
                 0xC0A4E231FDD6DC5C, 0x216936D3CD6E53FE];
    var GY[4] = [0x6666666666666658, 0x6666666666666666,
                 0x6666666666666666, 0x6666666666666666];
    var G[2][4];
    G[0] = GX;
    G[1] = GY;

    // ── ring_bytes: flat array of all ring member coordinates ─────────────────
    // Used as part of the challenge input.  Here we pass only the first limbs
    // as a proxy; replace with full serialisation in production.
    var ring_bytes_len = 2 * N;
    signal ring_bytes[ring_bytes_len];
    for (var i = 0; i < N; i++) {
        ring_bytes[2*i]   <== ring_ub[i][0][0];
        ring_bytes[2*i+1] <== ring_ub[i][1][0];
    }

    // ── verify challenge chain ────────────────────────────────────────────────
    component L[N], R[N], T[N], challenge[N];
    component h2p[N], sm_g_s[N], sm_ub_c[N];
    component sm_pk_s[N], sm_w_c[N], sm_h_s[N], sm_I_c[N];

    for (var i = 0; i < N; i++) {
        // L_i = g^{s_i} · u_b_i^{c_i}
        sm_g_s[i] = ScalarMul();
        sm_g_s[i].point  <== G;
        sm_g_s[i].scalar <== s_vals[i];

        sm_ub_c[i] = ScalarMul();
        sm_ub_c[i].point  <== ring_ub[i];
        sm_ub_c[i].scalar <== c_vals[i];

        L[i] = PointAdd();
        L[i].a <== sm_g_s[i].out;
        L[i].b <== sm_ub_c[i].out;

        // R_i = pk^{s_i} · w_i^{c_i}
        sm_pk_s[i] = ScalarMul();
        sm_pk_s[i].point  <== election_pk;
        sm_pk_s[i].scalar <== s_vals[i];

        sm_w_c[i] = ScalarMul();
        sm_w_c[i].point  <== ring_w[i];
        sm_w_c[i].scalar <== c_vals[i];

        R[i] = PointAdd();
        R[i].a <== sm_pk_s[i].out;
        R[i].b <== sm_w_c[i].out;

        // T_i = H_p(u_b_i)^{s_i} · I^{c_i}
        h2p[i] = Elligator2HashToPoint();
        h2p[i].u <== ring_ub[i][0];   // use x-coord as hash input

        sm_h_s[i] = ScalarMul();
        sm_h_s[i].point  <== h2p[i].out;
        sm_h_s[i].scalar <== s_vals[i];

        sm_I_c[i] = ScalarMul();
        sm_I_c[i].point  <== key_image;
        sm_I_c[i].scalar <== c_vals[i];

        T[i] = PointAdd();
        T[i].a <== sm_h_s[i].out;
        T[i].b <== sm_I_c[i].out;

        // c_{i+1} = H(ring ‖ I ‖ M_X ‖ L_i ‖ R_i ‖ T_i)
        challenge[i] = ChallengeHash(ring_bytes_len);
        challenge[i].ring_bytes  <== ring_bytes;
        challenge[i].key_image   <== key_image;
        challenge[i].m_x         <== m_x;
        challenge[i].L           <== L[i].out;
        challenge[i].R           <== R[i].out;
        challenge[i].T           <== T[i].out;
    }

    // ── ring closure: c_vals[(i+1)%N] == challenge[i].challenge ─────────────
    for (var i = 0; i < N; i++) {
        var next = (i + 1) % N;
        for (var limb = 0; limb < 4; limb++) {
            c_vals[next][limb] === challenge[i].challenge[limb];
        }
    }

    // ── key image consistency: I = r_s · H_p(u_b_{signer}) ──────────────────
    component h2p_signer = Elligator2HashToPoint();
    // NOTE: signer_index is private; selecting ring_ub[signer_index] requires
    // a multiplexer gadget over all N inputs.
    // Simplified: constrain that H_p(ring_ub[0]) is used (replace with mux).
    h2p_signer.u <== ring_ub[0][0];

    component ki_check = ScalarMul();
    ki_check.point  <== h2p_signer.out;
    ki_check.scalar <== r_s;

    for (var limb = 0; limb < 4; limb++) {
        ki_check.out[0][limb] === key_image[0][limb];
        ki_check.out[1][limb] === key_image[1][limb];
    }
}

// Instantiate with ring size 10 (adjust N to match deployment)
component main {public [ring_ub, ring_w, key_image, m_x, election_pk]}
    = LsagVerify(10);
