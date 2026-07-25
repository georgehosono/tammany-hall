//! On-chain-safe reimplementation of `prover::Proof::verify` - a disjunctive
//! (1-of-n) Sigma protocol proving knowledge of a randomizer `w` and secret
//! index `i` such that `ciphertexts[i] = w*public_key + message` and
//! `nullifier = w*nullifier_base`, without revealing `i`.
//!
//! This module intentionally does not depend on curve25519-dalek: on Solana,
//! point arithmetic goes through `solana_curve25519`'s syscalls (via
//! `PodRistrettoPoint`/`PodScalar`) rather than software curve math, and
//! there is no scalar-addition syscall, so the one place this protocol needs
//! scalar+scalar arithmetic (summing the branch challenges) is hand-rolled
//! the same way `programs/smart-contract` reduces a Fiat-Shamir hash mod the
//! group order.
//!
//! Every point/scalar here is a raw 32-byte Ristretto255/Curve25519
//! compressed encoding - the same wire format `prover::Proof` exports to via
//! [`From<&prover::Proof>`](struct.Proof.html), so a proof produced off-chain
//! deserializes and verifies identically here.

use borsh::{BorshDeserialize, BorshSerialize};
use itertools::izip;
use solana_curve25519::ristretto::{
    PodRistrettoPoint, add_ristretto, multiply_ristretto, subtract_ristretto, validate_ristretto,
};
use solana_curve25519::scalar::PodScalar;
use solana_sha256_hasher::hashv;

#[derive(Clone, Debug, BorshSerialize, BorshDeserialize)]
pub struct PublicParams {
    pub ciphertexts: Vec<[u8; 32]>,
    pub nullifier_base: [u8; 32],
    pub public_key: [u8; 32],
    pub message: [u8; 32],
}

#[derive(Clone, Debug, BorshSerialize, BorshDeserialize)]
pub struct Statement {
    pub nullifier: [u8; 32],
}

#[derive(Clone, Debug, BorshSerialize, BorshDeserialize)]
pub struct Announcement {
    pub ciphertext_announcements: Vec<[u8; 32]>,
    pub nullifier_announcements: Vec<[u8; 32]>,
}

#[derive(Clone, Debug, BorshSerialize, BorshDeserialize)]
pub struct Response {
    pub challenges: Vec<[u8; 32]>,
    pub responses: Vec<[u8; 32]>,
}

#[derive(Clone, Debug, BorshSerialize, BorshDeserialize)]
pub struct Proof {
    pub statement: Statement,
    pub announcement: Announcement,
    pub response: Response,
    pub metadata: Vec<u8>,
}

impl Proof {
    /// `params` comes from the contract's own account state, not from the
    /// submitted proof - it's fixed per-election and trusted, so it isn't
    /// part of the (attacker-supplied) instruction data.
    #[must_use]
    pub fn verify(&self, params: &PublicParams) -> bool {
        let n = params.ciphertexts.len();
        if self.announcement.ciphertext_announcements.len() != n
            || self.announcement.nullifier_announcements.len() != n
            || self.response.challenges.len() != n
            || self.response.responses.len() != n
            || n == 0
        {
            return false;
        }

        let pk = PodRistrettoPoint(params.public_key);
        let null_base = PodRistrettoPoint(params.nullifier_base);
        let message = PodRistrettoPoint(params.message);
        let nullifier = PodRistrettoPoint(self.statement.nullifier);

        if !validate_ristretto(&pk)
            || !validate_ristretto(&null_base)
            || !validate_ristretto(&message)
            || !validate_ristretto(&nullifier)
        {
            return false;
        }

        // Every branch challenge must be canonical before it's safe to sum
        // (multiply_ristretto below would also reject a non-canonical one,
        // but the sum is plain integer arithmetic with no such built-in check).
        for c in &self.response.challenges {
            if !scalar_is_canonical(c) {
                return false;
            }
        }
        let sum = self
            .response
            .challenges
            .iter()
            .fold([0u8; 32], |acc, c| add_scalars_mod_l(acc, *c));

        let chal = reduce_mod_l(challenge(
            params,
            &self.statement,
            &self.announcement,
            &self.metadata,
        ));
        if sum != chal {
            return false;
        }

        let it = izip!(
            params.ciphertexts.iter(),
            self.announcement.ciphertext_announcements.iter(),
            self.announcement.nullifier_announcements.iter(),
            self.response.challenges.iter(),
            self.response.responses.iter()
        );

        for (ct, ct_ann, null_ann, chal, resp) in it {
            let ct = PodRistrettoPoint(*ct);
            let ct_ann = PodRistrettoPoint(*ct_ann);
            let null_ann = PodRistrettoPoint(*null_ann);
            let chal = PodScalar(*chal);
            let resp = PodScalar(*resp);

            if !validate_ristretto(&ct)
                || !validate_ristretto(&ct_ann)
                || !validate_ristretto(&null_ann)
            {
                return false;
            }

            let Some(lhs) = multiply_ristretto(&resp, &pk) else {
                return false;
            };
            let Some(ct_minus_message) = subtract_ristretto(&ct, &message) else {
                return false;
            };
            let Some(chal_times_ctm) = multiply_ristretto(&chal, &ct_minus_message) else {
                return false;
            };
            let Some(rhs) = add_ristretto(&ct_ann, &chal_times_ctm) else {
                return false;
            };
            if lhs != rhs {
                return false;
            }

            let Some(lhs) = multiply_ristretto(&resp, &null_base) else {
                return false;
            };
            let Some(chal_times_null) = multiply_ristretto(&chal, &nullifier) else {
                return false;
            };
            let Some(rhs) = add_ristretto(&null_ann, &chal_times_null) else {
                return false;
            };
            if lhs != rhs {
                return false;
            }
        }

        true
    }
}

fn challenge(
    params: &PublicParams,
    statement: &Statement,
    announcement: &Announcement,
    metadata: &[u8],
) -> [u8; 32] {
    let mut refs: Vec<&[u8]> = Vec::with_capacity(
        params.ciphertexts.len()
            + 1
            + announcement.ciphertext_announcements.len()
            + announcement.nullifier_announcements.len()
            + 1,
    );
    for ct in &params.ciphertexts {
        refs.push(ct);
    }
    refs.push(&statement.nullifier);
    for a in &announcement.ciphertext_announcements {
        refs.push(a);
    }
    for a in &announcement.nullifier_announcements {
        refs.push(a);
    }
    refs.push(metadata);

    *hashv(&refs).as_bytes()
}

/// Order of the Ristretto255/Curve25519 basepoint subgroup, little-endian u64
/// limbs: L = 2^252 + 27742317777372353535851937790883648493.
const L: [u64; 4] = [
    0x5812_631a_5cf5_d3ed,
    0x14de_f9de_a2f7_9cd6,
    0x0000_0000_0000_0000,
    0x1000_0000_0000_0000,
];

fn limbs_from_bytes(bytes: &[u8; 32]) -> [u64; 4] {
    let mut n = [0u64; 4];
    for i in 0..4 {
        n[i] = u64::from_le_bytes(bytes[i * 8..i * 8 + 8].try_into().unwrap());
    }
    n
}

fn limbs_ge(a: &[u64; 4], b: &[u64; 4]) -> bool {
    for i in (0..4).rev() {
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

fn limbs_sub(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let mut out = [0u64; 4];
    let mut borrow = false;
    for i in 0..4 {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow as u64);
        out[i] = d2;
        borrow = b1 || b2;
    }
    out
}

fn limbs_add(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let mut out = [0u64; 4];
    let mut carry = false;
    for i in 0..4 {
        let (s1, c1) = a[i].overflowing_add(b[i]);
        let (s2, c2) = s1.overflowing_add(carry as u64);
        out[i] = s2;
        carry = c1 || c2;
    }
    out
}

fn scalar_is_canonical(bytes: &[u8; 32]) -> bool {
    !limbs_ge(&limbs_from_bytes(bytes), &L)
}

/// Reduces an arbitrary 32-byte value mod the group order L via repeated
/// subtraction. `bytes` is a public Fiat-Shamir hash, so this doesn't need
/// to run in constant time. Self-contained on-chain: no scalar-arithmetic
/// syscall exists, and this avoids linking curve25519-dalek into the BPF
/// build (see the module doc comment and `programs/smart-contract`'s history).
fn reduce_mod_l(bytes: [u8; 32]) -> [u8; 32] {
    let mut n = limbs_from_bytes(&bytes);
    while limbs_ge(&n, &L) {
        n = limbs_sub(&n, &L);
    }
    bytemuck::cast(n)
}

/// Adds two canonical (< L) scalars mod L. Callers must validate canonicity
/// first via [`scalar_is_canonical`] - this assumes it, so the sum is always
/// < 2L and a single conditional subtraction suffices.
fn add_scalars_mod_l(a: [u8; 32], b: [u8; 32]) -> [u8; 32] {
    let sum = limbs_add(&limbs_from_bytes(&a), &limbs_from_bytes(&b));
    let reduced = if limbs_ge(&sum, &L) {
        limbs_sub(&sum, &L)
    } else {
        sum
    };
    bytemuck::cast(reduced)
}

/// Anchor's `#[program]`/`#[derive(Accounts)]` macros require every
/// instruction-arg type to implement `IdlBuild`, but only when the
/// `idl-build` feature is active (Anchor CLI's separate IDL-generation
/// build pass, e.g. via `anchor build`/`anchor test`). It's not otherwise
/// needed to use these types as instruction args - only to describe them
/// in the generated IDL - so the default (no-op) impls are enough: the
/// types just won't get a type definition in the IDL.
#[cfg(feature = "idl-build")]
mod idl_build {
    use anchor_lang::prelude::IdlBuild;

    use super::{Announcement, Proof, PublicParams, Response, Statement};

    impl IdlBuild for PublicParams {}
    impl IdlBuild for Statement {}
    impl IdlBuild for Announcement {}
    impl IdlBuild for Response {}
    impl IdlBuild for Proof {}
}

#[cfg(test)]
mod tests {
    use curve25519_dalek::Scalar;
    use rand_core_06::RngCore;

    use super::*;

    fn rand_bytes() -> [u8; 32] {
        let mut buf = [0u8; 32];
        rand_core_06::OsRng.fill_bytes(&mut buf);
        buf
    }

    #[test]
    fn reduce_mod_l_matches_dalek() {
        for bytes in [[0u8; 32], [0xffu8; 32]]
            .into_iter()
            .chain((0..200).map(|_| rand_bytes()))
        {
            assert_eq!(
                reduce_mod_l(bytes),
                Scalar::from_bytes_mod_order(bytes).to_bytes()
            );
        }
    }

    #[test]
    fn add_scalars_mod_l_matches_dalek() {
        for _ in 0..200 {
            let a = Scalar::from_bytes_mod_order(rand_bytes());
            let b = Scalar::from_bytes_mod_order(rand_bytes());
            assert_eq!(
                add_scalars_mod_l(a.to_bytes(), b.to_bytes()),
                (a + b).to_bytes()
            );
        }
    }
}
