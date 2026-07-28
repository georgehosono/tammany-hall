//! The Triptych commitment-to-zero proof itself: `prove`/`verify`.
//!
//! This is a single-relation specialization of the reference Python
//! implementation, which natively proves a *pair* of relations at a shared
//! hidden index: `M[l] = r*g` and `P[l] = s*g`, linked via a key image
//! `j = r⁻¹·u` and `k = s·j`. This crate only needs the first, and in an
//! affine form: prove `m_list[l] - message = r*g` for a public `message`
//! shared by the whole list, and get `r`'s key image as a nullifier, with
//! no second list.
//!
//! Fixing `P[i]` to the identity for every `i` - as a public constant, not
//! part of the proof - is what licenses dropping it entirely rather than
//! just being a convenient special case: `g` generates a prime-order group,
//! so `s*g = identity` has exactly one solution, `s = 0`. A prover has no
//! choice but `s = 0`, which makes `k = s·j = identity` and collapses every
//! term that depended on `s`, `k`, or the reference's `mu` (the random
//! linear combination that mixed `M` and `P` together) to either an
//! unconditional no-op or a literal `0`/`identity` that can be dropped from
//! the computation outright. That's every change from the reference below:
//! nothing here is a new derivation, it's the same protocol with the second
//! relation nailed to a trivial, publicly-known value and everything that
//! becomes provably redundant as a result removed.
//!
//! `message` never needs its own point subtraction, on either side. Every
//! place `m_list[i]` appears, it's always as `(scalar) * m_list[i]` summed
//! over `i` - so `sum_i coeff_i*(m_list[i]-message)` is computed as
//! `sum_i coeff_i*m_list[i] - (sum_i coeff_i)*message` instead: the same
//! `m_list[i]` terms as if there were no `message` at all, plus exactly one
//! extra scalar-multiplication of `message` by the *sum* of the
//! coefficients. That keeps `verify` from needing any point arithmetic
//! beyond `MultiscalarMul`, same as everywhere else in this module.
//!
//! `verify` doesn't take an `rng`, and doesn't batch multiple proofs. The
//! reference's `verify` draws four random weights per proof specifically so
//! several *independent* linear checks (see the four blocks in `verify`
//! below) can be combined into one multiscalar-mul instead of several -
//! that's a batching optimization, not something any of those checks needs
//! for its own soundness (each one is already, on its own, a self-contained
//! "does this specific linear combination equal zero" check). Since `verify`
//! here only ever checks one proof and doesn't need to minimize the number
//! of `multiscalar_mul` calls that badly, it just runs the four checks
//! separately and deterministically - which also sidesteps needing *any*
//! randomness source inside `verify`, real or Fiat-Shamir-derived. That
//! matters because the intended verifier for this crate (a Solana program)
//! has no entropy source at all: every validator must compute the identical
//! result, so there's nothing to draw a real `rng` from, and there's no
//! need to reach for a Fiat-Shamir workaround when the weights were never
//! required in the first place.
//!
//! `metadata` binds a proof to a specific claimant (e.g. a Solana account
//! pubkey) by folding it into the Fiat-Shamir challenge, the same purpose
//! the pre-Triptych version of this project's proof format used its own
//! `metadata` field for: without it, a valid proof observed in-flight could
//! be captured and resubmitted by a different claimant before the original
//! submitter's transaction lands.
//!
//! This port also does not attempt to reproduce the reference's exact hash
//! outputs - its Fiat-Shamir hashing goes through an undocumented
//! `hash_to_scalar`/`transcript.Transcript` pair we don't have the source
//! for. Every hash used here goes through this crate's own `Transcript`
//! (see `hash.rs`) instead.
//!
//! This port also drops the reference's optional data-hiding feature
//! (`seed`/`aux1`/`aux2`, which let the prover deterministically re-derive
//! its blinding scalars from a seed so a matching verifier could recover a
//! small embedded payload) - unused here, so it's gone rather than kept
//! as dead surface.
//!
//! `prove`/`verify` index several parallel per-digit/per-index arrays
//! (`f`, `x_pows`, ...) by the same loop variable at once, so this module
//! opts out of clippy's iterator-style suggestions for those loops -
//! rewriting them per-array would obscure, not clarify, that they move in
//! lockstep, and risks introducing a transcription bug in code that's been
//! checked line-for-line against the reference.
#![allow(clippy::needless_range_loop)]

use ff::{Field, FromUniformBytes, PrimeField};
use group::prime::PrimeGroup;
use rand_core_06::RngCore;

use crate::DECOMPOSITION_BASE as N;
use crate::generators::Generators;
use crate::gray::{gray_digits, gray_transitions};
use crate::hash::Transcript;
use crate::msm::MultiscalarMul;

/// A Triptych proof that the prover knows `r` such that
/// `m_list[l] - message = r*g` for some secret index `l`, without revealing
/// `l`. `j` is a key image, deterministic in `r` alone - two proofs built
/// from the same `r` (even against different `m_list`s) always carry the
/// same `j`, which is what lets a verifier detect and reject reuse of the
/// same underlying secret without learning what it is.
///
/// Field names match the reference implementation's `Proof` class
/// (`J,A,B,C,D,X,Y,f,zA,zC,z`; the reference's `K` doesn't exist here - see
/// the module docs) so the two can be read side by side.
///
/// Bound by `MultiscalarMul` rather than `PrimeGroup` - a `Proof` is
/// produced by `prove` (which does need full `PrimeGroup` arithmetic to
/// build one) but only needs to be *held* and passed to `verify`, which
/// doesn't.
#[derive(Clone, Debug, PartialEq)]
pub struct Proof<G: MultiscalarMul> {
    pub j: G,
    pub a: G,
    pub b: G,
    pub c: G,
    pub d: G,
    pub x: Vec<G>,
    pub y: Vec<G>,
    /// `f[row]` holds the reference's `f[row][1..DECOMPOSITION_BASE]` - the
    /// `i=0` entry of each row is always reconstructable during
    /// verification as `challenge_x - sum(f[row])`, so - as in the
    /// reference - it isn't transmitted.
    pub f: Vec<Vec<G::Scalar>>,
    pub z_a: G::Scalar,
    pub z_c: G::Scalar,
    pub z: G::Scalar,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProveError {
    /// `m_list` didn't have exactly `2^m` entries, or `l` was out of range
    /// for it.
    SizeMismatch,
    /// `gens` wasn't built for this proof's dimension `m`.
    GeneratorsMismatch,
    /// `m_list[l] - message != r*g`, or `r` was zero (and so couldn't be
    /// inverted to form the key image).
    BadCommitment,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyError {
    /// `verify`'s decomposition into independent checks requires `m > 1`.
    InvalidDimension,
    /// `m_list` didn't have exactly `2^m` entries, `gens` wasn't built for
    /// this dimension, or the proof's `f`/`x`/`y` had the wrong shape.
    SizeMismatch,
    /// A malformed proof produced a zero coefficient where the verifier's
    /// incremental Gray-code update needs to invert it. An honestly
    /// generated proof does this with overwhelming probability only if the
    /// challenge itself is degenerate; treat it as a rejected proof rather
    /// than let the division fail.
    ZeroCoefficient,
    /// One of the four independent checks (see the module docs) did not
    /// evaluate to the identity.
    VerificationFailed,
}

/// Kronecker delta as a field element: `1` if `x == y`, else `0`.
fn delta<S: PrimeField>(x: i64, y: i64) -> S {
    if x == y { S::ONE } else { S::ZERO }
}

/// The Pedersen matrix commitment `sum_{j,i} Gi[j][i]*v[j][i] + r*H`.
fn commit_matrix<G>(gens: &Generators<G>, v: &[[G::Scalar; N]], r: G::Scalar) -> G
where
    G: PrimeGroup,
    G::Scalar: FromUniformBytes<64>,
{
    let mut c = G::identity();
    for (j, row) in v.iter().enumerate() {
        for (i, &v_ji) in row.iter().enumerate() {
            c += gens.gi(j, i) * v_ji;
        }
    }
    c + gens.h * r
}

/// Convolves polynomial `x` (ascending-degree coefficients) with the
/// degree-one polynomial `y`, returning a polynomial one degree higher.
fn convolve<S: Field>(x: &[S], y: [S; 2]) -> Vec<S> {
    let mut r = vec![S::ZERO; x.len() + 1];
    for (i, &x_i) in x.iter().enumerate() {
        r[i] += x_i * y[0];
        r[i + 1] += x_i * y[1];
    }
    r
}

/// `[x^0, x^1, ..., x^upto]`.
fn powers<S: Field>(x: S, upto: usize) -> Vec<S> {
    let mut out = Vec::with_capacity(upto + 1);
    let mut cur = S::ONE;
    for _ in 0..=upto {
        out.push(cur);
        cur *= x;
    }
    out
}

/// Inverts every element of `values` using a single `Field::invert()` call
/// plus `O(n)` multiplications (Montgomery's batch inversion), via `ff`'s
/// own `BatchInverter` rather than a hand-rolled prefix-product walk.
/// `BatchInverter` silently leaves zero elements as zero instead of
/// erroring - checked for up front instead, since every caller here needs
/// to reject a zero, not silently treat it as its own inverse.
fn batch_invert<G: MultiscalarMul>(values: &[G::Scalar]) -> Option<Vec<G::Scalar>> {
    if values.iter().any(|v| bool::from(v.is_zero())) {
        return None;
    }
    let mut inverses = values.to_vec();
    let mut scratch = vec![G::Scalar::ZERO; values.len()];
    ff::BatchInverter::invert_with_external_scratch(&mut inverses, &mut scratch);
    Some(inverses)
}

/// Proves that `m_list[l] - message = r*gens.g`, for `m_list` of length
/// `2^m` and a public `message` shared by the whole list, without
/// revealing `l`. `metadata` binds the proof to a specific claimant (see
/// the module docs) - it must match what's passed to `verify` exactly.
#[allow(clippy::too_many_arguments)]
pub fn prove<G>(
    gens: &Generators<G>,
    m_list: &[G],
    message: G,
    l: usize,
    r: G::Scalar,
    m: usize,
    metadata: &[u8],
    rng: &mut impl RngCore,
) -> Result<Proof<G>, ProveError>
where
    G: PrimeGroup,
    G::Scalar: FromUniformBytes<64>,
{
    let n_total = 1usize
        .checked_shl(m as u32)
        .ok_or(ProveError::SizeMismatch)?;
    if m_list.len() != n_total || l >= n_total {
        return Err(ProveError::SizeMismatch);
    }
    if gens.dimension() != m {
        return Err(ProveError::GeneratorsMismatch);
    }
    if m_list[l] != gens.g * r + message {
        return Err(ProveError::BadCommitment);
    }

    let r_inv = r.invert().into_option().ok_or(ProveError::BadCommitment)?;
    let j = gens.u * r_inv;

    let r_a = G::Scalar::random(&mut *rng);
    let r_b = G::Scalar::random(&mut *rng);
    let r_c = G::Scalar::random(&mut *rng);
    let r_d = G::Scalar::random(&mut *rng);

    // Commit to zero-row-sum blinders.
    let mut a: Vec<[G::Scalar; N]> = (0..m)
        .map(|_| core::array::from_fn(|_| G::Scalar::random(&mut *rng)))
        .collect();
    for row in a.iter_mut() {
        let mut zeroth = G::Scalar::ZERO;
        for i in 1..N {
            zeroth -= row[i];
        }
        row[0] = zeroth;
    }
    let commit_a = commit_matrix(gens, &a, r_a);

    // Commit to l's digit decomposition, in Gray-code order.
    let decomp_l = gray_digits(N as i64, m, l as u64);
    let sigma: Vec<[G::Scalar; N]> = (0..m)
        .map(|j| core::array::from_fn(|i| delta::<G::Scalar>(decomp_l[j], i as i64)))
        .collect();
    let commit_b = commit_matrix(gens, &sigma, r_b);

    // Commit to the a/sigma relationship.
    let two = G::Scalar::from(2u64);
    let a_sigma: Vec<[G::Scalar; N]> = (0..m)
        .map(|j| core::array::from_fn(|i| a[j][i] * (G::Scalar::ONE - two * sigma[j][i])))
        .collect();
    let commit_c = commit_matrix(gens, &a_sigma, r_c);

    // Commit to squared a-values.
    let a_sq: Vec<[G::Scalar; N]> = (0..m)
        .map(|j| core::array::from_fn(|i| -a[j][i].square()))
        .collect();
    let commit_d = commit_matrix(gens, &a_sq, r_d);

    // p[k](x) = prod_j (a[j][decomp_k[j]] + delta(decomp_l[j], decomp_k[j])*x),
    // for every index k, built incrementally via the same Gray-code walk
    // used for decomp_l - this is what makes the X/Y sums below linear in
    // N rather than needing an O(N log N) recomputation from scratch.
    let mut p: Vec<Vec<G::Scalar>> = Vec::with_capacity(n_total);
    let mut decomp_k = vec![0i64; m];
    for (idx, _old, new) in gray_transitions(N as i64, m) {
        decomp_k[idx] = new;

        let mut poly = vec![a[0][decomp_k[0] as usize], delta(decomp_l[0], decomp_k[0])];
        for j in 1..m {
            poly = convolve(
                &poly,
                [a[j][decomp_k[j] as usize], delta(decomp_l[j], decomp_k[j])],
            );
        }
        p.push(poly);
    }

    let mut x_vec = vec![G::identity(); m];
    let mut y_vec = vec![G::identity(); m];
    let rho: Vec<G::Scalar> = (0..m).map(|_| G::Scalar::random(&mut *rng)).collect();
    for j_idx in 0..m {
        let mut p_col_sum = G::Scalar::ZERO;
        for i in 0..n_total {
            x_vec[j_idx] += m_list[i] * p[i][j_idx];
            y_vec[j_idx] += gens.u * p[i][j_idx];
            p_col_sum += p[i][j_idx];
        }
        // sum_i (m_list[i]-message)*p[i][j_idx], without ever computing
        // m_list[i]-message as its own point (see the module docs).
        x_vec[j_idx] -= message * p_col_sum;
        x_vec[j_idx] += gens.g * rho[j_idx];
        y_vec[j_idx] += j * rho[j_idx];
    }

    let challenge_x = Transcript::new(b"Triptych x")
        .append_points(m_list)
        .append_point(&message)
        .append_point(&j)
        .append_point(&commit_a)
        .append_point(&commit_b)
        .append_point(&commit_c)
        .append_point(&commit_d)
        .append_points(&x_vec)
        .append_points(&y_vec)
        .append_bytes(metadata)
        .challenge::<G::Scalar>();

    let f: Vec<Vec<G::Scalar>> = (0..m)
        .map(|j_idx| {
            (1..N)
                .map(|i| sigma[j_idx][i] * challenge_x + a[j_idx][i])
                .collect()
        })
        .collect();

    let z_a = r_b * challenge_x + r_a;
    let z_c = r_c * challenge_x + r_d;
    let x_pows = powers(challenge_x, m);
    let mut z = r * x_pows[m];
    for j_idx in 0..m {
        z -= rho[j_idx] * x_pows[j_idx];
    }

    Ok(Proof {
        j,
        a: commit_a,
        b: commit_b,
        c: commit_c,
        d: commit_d,
        x: x_vec,
        y: y_vec,
        f,
        z_a,
        z_c,
        z,
    })
}

/// Verifies `proof` against `m_list`/`message` of length `2^m`. `metadata`
/// must match what `proof` was built with (see the module docs).
///
/// Bound only by `MultiscalarMul`, not `PrimeGroup`: every step below is
/// scalar-field arithmetic (Fiat-Shamir hashing, the Gray-code coefficient
/// products, ...) or building up the (scalar, point) pairs for one of the
/// four independent checks (see the module docs for why there are four
/// separate checks rather than one combined one) - `G`'s group operations
/// are never touched directly, only via `G::multiscalar_mul`. That's what
/// lets this run against a backend - like a Solana program wrapping the
/// `solana_curve25519` syscalls - whose only efficient primitive *is* a
/// single batched multiscalar multiplication.
pub fn verify<G: MultiscalarMul>(
    gens: &Generators<G>,
    m_list: &[G],
    message: G,
    proof: &Proof<G>,
    metadata: &[u8],
    m: usize,
) -> Result<(), VerifyError> {
    if m <= 1 {
        return Err(VerifyError::InvalidDimension);
    }
    let n_total = 1usize
        .checked_shl(m as u32)
        .ok_or(VerifyError::SizeMismatch)?;
    if m_list.len() != n_total {
        return Err(VerifyError::SizeMismatch);
    }
    if gens.dimension() != m {
        return Err(VerifyError::SizeMismatch);
    }
    if proof.f.len() != m || proof.f.iter().any(|row| row.len() != N - 1) {
        return Err(VerifyError::SizeMismatch);
    }
    if proof.x.len() != m || proof.y.len() != m {
        return Err(VerifyError::SizeMismatch);
    }

    let challenge_x = Transcript::new(b"Triptych x")
        .append_points(m_list)
        .append_point(&message)
        .append_point(&proof.j)
        .append_point(&proof.a)
        .append_point(&proof.b)
        .append_point(&proof.c)
        .append_point(&proof.d)
        .append_points(&proof.x)
        .append_points(&proof.y)
        .append_bytes(metadata)
        .challenge::<G::Scalar>();

    // Reconstruct the full f matrix: f[j][0] = x - sum(f[j][1..]).
    let mut f_full: Vec<[G::Scalar; N]> = Vec::with_capacity(m);
    for row in &proof.f {
        let mut full_row = [G::Scalar::ZERO; N];
        full_row[1..N].copy_from_slice(row);
        full_row[0] = challenge_x
            - full_row[1..N]
                .iter()
                .fold(G::Scalar::ZERO, |acc, &v| acc + v);
        f_full.push(full_row);
    }

    // Check 1: f is a valid opening of A + x*B under (Gi, H).
    let mut scalars = Vec::with_capacity(m * N + 2);
    let mut points = Vec::with_capacity(m * N + 2);
    for j_idx in 0..m {
        for i in 0..N {
            scalars.push(f_full[j_idx][i]);
            points.push(gens.gi(j_idx, i));
        }
    }
    scalars.push(proof.z_a);
    points.push(gens.h);
    scalars.push(-G::Scalar::ONE);
    points.push(proof.a);
    scalars.push(-challenge_x);
    points.push(proof.b);
    if G::multiscalar_mul(&scalars, &points) != G::identity() {
        return Err(VerifyError::VerificationFailed);
    }

    // Check 2: f*(x-f) is a valid opening of x*C + D under (Gi, H).
    let mut scalars = Vec::with_capacity(m * N + 2);
    let mut points = Vec::with_capacity(m * N + 2);
    for j_idx in 0..m {
        for i in 0..N {
            let f_ji = f_full[j_idx][i];
            scalars.push(f_ji * (challenge_x - f_ji));
            points.push(gens.gi(j_idx, i));
        }
    }
    scalars.push(proof.z_c);
    points.push(gens.h);
    scalars.push(-challenge_x);
    points.push(proof.c);
    scalars.push(-G::Scalar::ONE);
    points.push(proof.d);
    if G::multiscalar_mul(&scalars, &points) != G::identity() {
        return Err(VerifyError::VerificationFailed);
    }

    // Coefficient products t_k, updated one Gray-code digit at a time -
    // shared between checks 3 and 4 below. Each of the `n_total - 1`
    // transitions needs `f_full[idx][old]`'s inverse; rather than calling
    // `invert()` separately for each (by far the most expensive operation
    // here - Fermat exponentiation, ~253 squarings), batch all of them into
    // a single `invert()` call plus O(n_total) multiplications via
    // `batch_invert` (Montgomery's trick).
    let transitions: Vec<(usize, i64, i64)> = gray_transitions(N as i64, m).collect();
    let old_vals: Vec<G::Scalar> = transitions[1..]
        .iter()
        .map(|&(idx, old, _)| f_full[idx][old as usize])
        .collect();
    let inverses = batch_invert::<G>(&old_vals).ok_or(VerifyError::ZeroCoefficient)?;

    let mut t_k = vec![G::Scalar::ZERO; n_total];
    let mut t = f_full.iter().fold(G::Scalar::ONE, |acc, row| acc * row[0]);
    let mut sum_t = t;
    t_k[0] = t;
    for (k_idx, &(idx, _, new)) in transitions[1..].iter().enumerate() {
        let new_val = f_full[idx][new as usize];
        t *= inverses[k_idx] * new_val;
        sum_t += t;
        t_k[k_idx + 1] = t;
    }
    let x_pows = powers(challenge_x, m - 1);

    // Check 3: the M-side reconstruction - sum_k t_k*(m_list[k]-message)
    // equals sum_j x^j*X[j] - z*G. This is the one check whose size scales
    // with N (one term per ciphertext); the message term is split the same
    // way `prove` splits it (see the module docs).
    let mut scalars = Vec::with_capacity(n_total + m + 2);
    let mut points = Vec::with_capacity(n_total + m + 2);
    for k_idx in 0..n_total {
        scalars.push(t_k[k_idx]);
        points.push(m_list[k_idx]);
    }
    scalars.push(-sum_t);
    points.push(message);
    scalars.push(-proof.z);
    points.push(gens.g);
    for j_idx in 0..m {
        scalars.push(-x_pows[j_idx]);
        points.push(proof.x[j_idx]);
    }
    if G::multiscalar_mul(&scalars, &points) != G::identity() {
        return Err(VerifyError::VerificationFailed);
    }

    // Check 4: the U/Y-side reconstruction - sum_t*U equals
    // sum_j x^j*Y[j] + z*J.
    let mut scalars = Vec::with_capacity(m + 2);
    let mut points = Vec::with_capacity(m + 2);
    scalars.push(sum_t);
    points.push(gens.u);
    scalars.push(-proof.z);
    points.push(proof.j);
    for j_idx in 0..m {
        scalars.push(-x_pows[j_idx]);
        points.push(proof.y[j_idx]);
    }
    if G::multiscalar_mul(&scalars, &points) != G::identity() {
        return Err(VerifyError::VerificationFailed);
    }

    Ok(())
}
