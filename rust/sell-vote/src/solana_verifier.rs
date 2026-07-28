//! On-chain-safe Triptych proof verification: a Borsh wire format for
//! `triptych::Proof`, and the entry point (`Proof::verify`) that
//! reconstructs it against `crate::solana_group::SolanaRistretto`/
//! `crate::solana_scalar::SolanaScalar` and calls `triptych::verify` - see
//! those two modules for why this project needs its own hand-rolled
//! `MultiscalarMul`/scalar-field backend rather than depending on
//! `curve25519-dalek` on-chain.
//!
//! `h`/`u`/`Gi` are fixed, public generators, but `Generators::new`/
//! `with_base` can't be called here - they need `G: PrimeGroup`, which
//! `SolanaRistretto` deliberately doesn't implement (see its own docs).
//! Since these are meant to be fixed constants anyway, they're precomputed
//! once off-chain with `curve25519-dalek`'s `RistrettoPoint` and
//! reconstructed here via `Generators::from_parts`. `M_MAX` bounds the
//! dimension this table supports; `Gi[j][i]`'s hash label doesn't depend on
//! the overall dimension a proof was built for, so any `m <= M_MAX` just
//! uses a prefix of the same table.

use borsh::{BorshDeserialize, BorshSerialize};
use group::GroupEncoding;
use triptych::Generators;

use crate::solana_group::SolanaRistretto;
use crate::solana_scalar::SolanaScalar;

const M_MAX: usize = 16;

const H: [u8; 32] = [
    80, 66, 95, 131, 188, 221, 46, 7, 119, 31, 7, 101, 13, 71, 47, 110, 31, 236, 43, 241, 178, 134,
    226, 49, 183, 205, 154, 53, 133, 224, 157, 31,
];
const U: [u8; 32] = [
    234, 81, 126, 234, 183, 148, 141, 102, 39, 173, 100, 241, 246, 130, 55, 4, 247, 39, 97, 4, 136,
    187, 251, 234, 208, 253, 249, 106, 83, 221, 67, 109,
];
const GI: [[[u8; 32]; 2]; M_MAX] = [
    [
        [
            114, 84, 232, 133, 42, 137, 99, 163, 193, 238, 163, 229, 130, 4, 3, 170, 221, 215, 177,
            32, 233, 192, 0, 160, 3, 177, 52, 74, 8, 3, 56, 70,
        ],
        [
            178, 177, 64, 197, 143, 4, 161, 214, 229, 49, 88, 184, 244, 253, 213, 118, 117, 50,
            180, 43, 200, 155, 254, 82, 159, 240, 208, 66, 112, 49, 228, 29,
        ],
    ],
    [
        [
            120, 237, 173, 186, 194, 110, 189, 169, 127, 125, 56, 115, 188, 57, 1, 127, 40, 238,
            150, 89, 125, 248, 175, 5, 86, 152, 60, 89, 29, 181, 224, 123,
        ],
        [
            174, 23, 166, 121, 32, 109, 83, 234, 31, 10, 75, 123, 153, 197, 158, 181, 112, 12, 158,
            11, 89, 62, 111, 224, 75, 167, 20, 126, 192, 104, 53, 50,
        ],
    ],
    [
        [
            216, 89, 54, 14, 133, 98, 89, 62, 126, 106, 94, 135, 241, 190, 216, 93, 139, 100, 24,
            210, 196, 212, 31, 4, 26, 153, 107, 247, 57, 146, 204, 73,
        ],
        [
            72, 91, 72, 182, 101, 247, 240, 133, 92, 126, 227, 81, 38, 66, 247, 170, 7, 14, 254,
            36, 53, 174, 242, 210, 57, 69, 250, 44, 112, 204, 40, 116,
        ],
    ],
    [
        [
            134, 211, 144, 125, 232, 199, 30, 53, 120, 7, 56, 180, 36, 124, 191, 33, 184, 109, 17,
            65, 254, 74, 193, 105, 34, 38, 138, 9, 194, 72, 84, 13,
        ],
        [
            228, 183, 101, 143, 198, 132, 154, 186, 159, 111, 220, 74, 61, 230, 191, 154, 4, 207,
            71, 225, 64, 42, 24, 201, 179, 164, 32, 46, 145, 2, 30, 17,
        ],
    ],
    [
        [
            142, 92, 36, 91, 241, 246, 121, 6, 8, 144, 112, 71, 42, 84, 25, 125, 92, 198, 157, 67,
            121, 7, 144, 205, 190, 4, 89, 76, 197, 66, 138, 83,
        ],
        [
            134, 12, 27, 11, 193, 110, 191, 9, 106, 166, 134, 6, 93, 74, 53, 119, 35, 207, 105,
            182, 213, 1, 14, 98, 96, 148, 123, 59, 41, 169, 110, 88,
        ],
    ],
    [
        [
            142, 249, 134, 38, 158, 19, 71, 56, 255, 235, 229, 202, 177, 109, 183, 54, 166, 111,
            46, 124, 19, 255, 230, 33, 148, 87, 44, 89, 121, 18, 132, 85,
        ],
        [
            180, 29, 96, 200, 94, 201, 235, 254, 135, 153, 235, 36, 217, 6, 111, 45, 28, 236, 133,
            187, 114, 194, 250, 217, 33, 214, 86, 183, 23, 152, 153, 34,
        ],
    ],
    [
        [
            82, 147, 188, 43, 7, 16, 139, 9, 191, 106, 3, 60, 243, 170, 173, 202, 38, 192, 4, 191,
            7, 1, 189, 240, 42, 28, 136, 126, 198, 190, 172, 36,
        ],
        [
            50, 110, 142, 117, 211, 255, 118, 179, 196, 105, 142, 230, 99, 192, 56, 33, 132, 6, 46,
            37, 68, 157, 242, 54, 27, 252, 156, 192, 136, 232, 234, 87,
        ],
    ],
    [
        [
            250, 25, 61, 13, 165, 32, 218, 148, 120, 17, 156, 44, 182, 2, 9, 167, 129, 56, 118,
            123, 194, 252, 232, 24, 38, 30, 76, 21, 246, 225, 244, 53,
        ],
        [
            110, 88, 14, 68, 123, 23, 251, 21, 233, 146, 172, 177, 94, 144, 235, 2, 53, 159, 166,
            62, 176, 238, 127, 84, 204, 223, 161, 5, 212, 16, 254, 123,
        ],
    ],
    [
        [
            20, 66, 9, 233, 199, 56, 101, 41, 236, 31, 232, 221, 188, 191, 192, 26, 167, 50, 51,
            192, 87, 39, 70, 164, 21, 23, 158, 192, 12, 65, 225, 20,
        ],
        [
            68, 9, 82, 201, 33, 119, 86, 154, 253, 103, 233, 152, 207, 232, 215, 1, 174, 205, 48,
            175, 42, 125, 223, 180, 199, 235, 249, 236, 225, 63, 129, 53,
        ],
    ],
    [
        [
            92, 210, 143, 58, 254, 160, 192, 145, 214, 218, 200, 134, 183, 159, 14, 106, 134, 69,
            132, 194, 207, 253, 40, 48, 194, 74, 192, 173, 89, 132, 189, 89,
        ],
        [
            182, 196, 125, 172, 159, 172, 196, 82, 104, 123, 241, 190, 102, 220, 224, 76, 200, 32,
            57, 128, 128, 83, 54, 68, 39, 16, 138, 199, 234, 215, 142, 83,
        ],
    ],
    [
        [
            244, 105, 85, 71, 111, 127, 207, 150, 237, 25, 108, 141, 69, 118, 9, 62, 96, 102, 94,
            67, 58, 195, 127, 71, 4, 51, 176, 241, 104, 4, 40, 26,
        ],
        [
            154, 24, 57, 217, 35, 85, 170, 206, 47, 116, 150, 194, 136, 73, 167, 182, 29, 112, 235,
            54, 56, 60, 22, 179, 33, 62, 113, 171, 144, 123, 81, 72,
        ],
    ],
    [
        [
            36, 223, 158, 155, 227, 205, 26, 115, 19, 177, 165, 42, 147, 27, 74, 111, 250, 59, 177,
            30, 238, 65, 38, 23, 23, 59, 244, 192, 249, 15, 123, 82,
        ],
        [
            42, 92, 180, 71, 133, 255, 183, 73, 145, 43, 168, 114, 199, 162, 198, 1, 43, 22, 34,
            79, 162, 177, 181, 188, 187, 242, 165, 44, 95, 130, 165, 87,
        ],
    ],
    [
        [
            170, 202, 238, 89, 173, 146, 104, 174, 37, 3, 229, 41, 6, 202, 245, 211, 34, 246, 252,
            143, 142, 247, 2, 106, 200, 83, 8, 217, 98, 142, 205, 60,
        ],
        [
            202, 92, 121, 232, 184, 248, 204, 157, 206, 250, 151, 207, 127, 39, 189, 223, 134, 67,
            100, 92, 10, 182, 205, 150, 103, 127, 49, 107, 34, 34, 18, 102,
        ],
    ],
    [
        [
            88, 34, 227, 213, 218, 236, 20, 190, 120, 112, 95, 55, 164, 60, 193, 241, 170, 23, 86,
            236, 45, 60, 147, 132, 15, 26, 153, 143, 141, 14, 101, 63,
        ],
        [
            80, 129, 148, 173, 250, 240, 172, 198, 25, 145, 243, 183, 216, 254, 36, 46, 111, 255,
            224, 129, 137, 70, 130, 8, 198, 0, 80, 146, 126, 105, 89, 81,
        ],
    ],
    [
        [
            36, 218, 164, 156, 62, 2, 134, 71, 142, 251, 124, 195, 170, 22, 0, 166, 70, 150, 212,
            73, 246, 77, 130, 50, 115, 190, 200, 208, 26, 223, 71, 65,
        ],
        [
            0, 250, 174, 37, 79, 93, 196, 34, 193, 137, 196, 138, 236, 57, 205, 202, 195, 119, 161,
            74, 231, 87, 135, 117, 190, 119, 185, 9, 63, 175, 10, 59,
        ],
    ],
    [
        [
            236, 98, 127, 140, 26, 171, 203, 7, 200, 199, 82, 61, 125, 42, 245, 224, 136, 249, 225,
            119, 224, 26, 140, 222, 138, 212, 168, 229, 238, 43, 191, 77,
        ],
        [
            82, 56, 79, 245, 7, 234, 112, 103, 4, 38, 116, 19, 149, 112, 183, 240, 133, 176, 34,
            123, 218, 42, 86, 83, 223, 241, 43, 137, 130, 93, 229, 69,
        ],
    ],
];

#[derive(Clone, Debug, BorshSerialize, BorshDeserialize)]
pub struct Proof {
    pub j: [u8; 32],
    pub a: [u8; 32],
    pub b: [u8; 32],
    pub c: [u8; 32],
    pub d: [u8; 32],
    pub x: Vec<[u8; 32]>,
    pub y: Vec<[u8; 32]>,
    pub f: Vec<Vec<[u8; 32]>>,
    pub z_a: [u8; 32],
    pub z_c: [u8; 32],
    pub z: [u8; 32],
}

#[derive(Clone, Debug, BorshSerialize, BorshDeserialize)]
pub struct PublicParams {
    pub ciphertexts: Vec<[u8; 32]>,
    pub public_key: [u8; 32],
    pub message: [u8; 32],
}

impl Proof {
    /// `params` comes from the contract's own account state, not from the
    /// submitted proof - it's fixed per-sale and trusted, so it isn't part
    /// of the (attacker-supplied) instruction data. `metadata` must match
    /// what the proof was built with (e.g. the claiming seller account's
    /// pubkey - see `triptych::prove`'s docs for why).
    #[must_use]
    pub fn verify(&self, params: &PublicParams, metadata: &[u8]) -> bool {
        let n = params.ciphertexts.len();
        if n == 0 || !n.is_power_of_two() {
            return false;
        }
        let m = n.trailing_zeros() as usize;
        if m <= 1 || m > M_MAX {
            return false;
        }

        let Some(gens) = generators(params.public_key, m) else {
            return false;
        };
        let Some(m_list) = params
            .ciphertexts
            .iter()
            .map(|&c| point(c))
            .collect::<Option<Vec<_>>>()
        else {
            return false;
        };
        let Some(message) = point(params.message) else {
            return false;
        };
        let Some(proof) = self.to_triptych() else {
            return false;
        };

        triptych::verify(&gens, &m_list, message, &proof, metadata, m).is_ok()
    }

    /// The key image - this proof's nullifier, once `verify` has confirmed
    /// the proof is valid. Must not be trusted before that.
    pub fn nullifier(&self) -> [u8; 32] {
        self.j
    }

    fn to_triptych(&self) -> Option<triptych::Proof<SolanaRistretto>> {
        let f = self
            .f
            .iter()
            .map(|row| row.iter().map(|&s| scalar(s)).collect::<Option<Vec<_>>>())
            .collect::<Option<Vec<_>>>()?;

        Some(triptych::Proof {
            j: point(self.j)?,
            a: point(self.a)?,
            b: point(self.b)?,
            c: point(self.c)?,
            d: point(self.d)?,
            x: self
                .x
                .iter()
                .map(|&p| point(p))
                .collect::<Option<Vec<_>>>()?,
            y: self
                .y
                .iter()
                .map(|&p| point(p))
                .collect::<Option<Vec<_>>>()?,
            f,
            z_a: scalar(self.z_a)?,
            z_c: scalar(self.z_c)?,
            z: scalar(self.z)?,
        })
    }
}

#[cfg(not(target_os = "solana"))]
impl From<&triptych::Proof<curve25519_dalek::RistrettoPoint>> for Proof {
    fn from(p: &triptych::Proof<curve25519_dalek::RistrettoPoint>) -> Self {
        Self {
            j: p.j.compress().to_bytes(),
            a: p.a.compress().to_bytes(),
            b: p.b.compress().to_bytes(),
            c: p.c.compress().to_bytes(),
            d: p.d.compress().to_bytes(),
            x: p.x.iter().map(|e| e.compress().to_bytes()).collect(),
            y: p.y.iter().map(|e| e.compress().to_bytes()).collect(),
            f: p.f
                .iter()
                .map(|row| row.iter().map(curve25519_dalek::Scalar::to_bytes).collect())
                .collect(),
            z_a: p.z_a.to_bytes(),
            z_c: p.z_c.to_bytes(),
            z: p.z.to_bytes(),
        }
    }
}

#[cfg(not(target_os = "solana"))]
impl From<&crate::prover::PublicParams> for PublicParams {
    fn from(p: &crate::prover::PublicParams) -> Self {
        Self {
            ciphertexts: p
                .ciphertexts
                .iter()
                .map(|e| e.compress().to_bytes())
                .collect(),
            public_key: p.public_key.compress().to_bytes(),
            message: p.message.compress().to_bytes(),
        }
    }
}

fn point(bytes: [u8; 32]) -> Option<SolanaRistretto> {
    Option::from(SolanaRistretto::from_bytes(&bytes))
}

fn scalar(bytes: [u8; 32]) -> Option<SolanaScalar> {
    SolanaScalar::from_canonical_bytes(bytes)
}

fn generators(public_key: [u8; 32], m: usize) -> Option<Generators<SolanaRistretto>> {
    let g = point(public_key)?;
    let h = point(H)?;
    let u = point(U)?;
    let gi = GI[..m]
        .iter()
        .map(|&[a, b]| Some([point(a)?, point(b)?]))
        .collect::<Option<Vec<_>>>()?;
    Some(Generators::from_parts(g, h, u, gi))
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

    use super::{Proof, PublicParams};

    impl IdlBuild for Proof {}
    impl IdlBuild for PublicParams {}
}

#[cfg(test)]
mod tests {
    use curve25519_dalek::{RistrettoPoint, Scalar};
    use rand_core_06::{OsRng, RngCore};

    use super::*;
    use crate::prover;

    #[test]
    fn proof_verifies_after_export_to_solana_wire_format() {
        let n = 8;
        let public_key = RistrettoPoint::random(&mut OsRng);
        let message = RistrettoPoint::random(&mut OsRng);
        let index = (OsRng.next_u32() as usize) % n;
        let witness_scalar = Scalar::random(&mut OsRng);
        let mut ciphertexts: Vec<RistrettoPoint> =
            (0..n).map(|_| RistrettoPoint::random(&mut OsRng)).collect();
        ciphertexts[index] = (witness_scalar * public_key) + message;

        let params = prover::PublicParams {
            ciphertexts,
            public_key,
            message,
        };
        let witness = prover::Witness {
            witness: witness_scalar,
            index,
            params: params.clone(),
        };
        let mut metadata = [0u8; 32];
        OsRng.fill_bytes(&mut metadata);

        let proof = prover::prove(&witness, &metadata).expect("prove should succeed");
        assert!(
            prover::verify(&params, &proof, &metadata).is_ok(),
            "sanity: the dalek-based proof itself must verify"
        );

        let wire_proof: Proof = (&proof).into();
        let bytes = borsh::to_vec(&wire_proof).expect("borsh serialization should succeed");
        let round_tripped: Proof =
            borsh::from_slice(&bytes).expect("borsh deserialization should succeed");

        let onchain_params: PublicParams = (&params).into();
        assert!(round_tripped.verify(&onchain_params, &metadata));
        assert_eq!(round_tripped.nullifier(), proof.j.compress().to_bytes());
    }

    #[test]
    fn exported_proof_with_tampered_metadata_is_rejected_on_chain() {
        let n = 8;
        let public_key = RistrettoPoint::random(&mut OsRng);
        let message = RistrettoPoint::random(&mut OsRng);
        let index = (OsRng.next_u32() as usize) % n;
        let witness_scalar = Scalar::random(&mut OsRng);
        let mut ciphertexts: Vec<RistrettoPoint> =
            (0..n).map(|_| RistrettoPoint::random(&mut OsRng)).collect();
        ciphertexts[index] = (witness_scalar * public_key) + message;

        let params = prover::PublicParams {
            ciphertexts,
            public_key,
            message,
        };
        let witness = prover::Witness {
            witness: witness_scalar,
            index,
            params: params.clone(),
        };
        let metadata = b"original claimant";

        let proof = prover::prove(&witness, metadata).expect("prove should succeed");
        let wire_proof: Proof = (&proof).into();
        let onchain_params: PublicParams = (&params).into();

        assert!(!wire_proof.verify(&onchain_params, b"a different claimant"));
    }

    #[test]
    fn garbage_proof_is_rejected() {
        let params = PublicParams {
            ciphertexts: vec![[0x11; 32]; 8],
            public_key: [0x22; 32],
            message: [0x33; 32],
        };
        let proof = Proof {
            j: [0x44; 32],
            a: [0x55; 32],
            b: [0x55; 32],
            c: [0x55; 32],
            d: [0x55; 32],
            x: vec![[0x66; 32]; 3],
            y: vec![[0x66; 32]; 3],
            f: vec![vec![[0x77; 32]]; 3],
            z_a: [0x88; 32],
            z_c: [0x88; 32],
            z: [0x88; 32],
        };

        assert!(!proof.verify(&params, b"metadata"));
    }
}
