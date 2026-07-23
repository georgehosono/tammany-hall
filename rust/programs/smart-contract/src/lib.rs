use anchor_lang::prelude::*;
use solana_curve25519::ristretto::{
    PodRistrettoPoint, add_ristretto, multiply_ristretto, validate_ristretto,
};
use solana_curve25519::scalar::PodScalar;
use solana_sha256_hasher::hashv;

declare_id!("73vPom7DZ6n1QLLcsDNJyJUwFzgp5BbvVTCho2f69q1D");

// Compressed encoding of the standard Ristretto255 basepoint G.
const RISTRETTO_BASEPOINT: PodRistrettoPoint = PodRistrettoPoint([
    0xe2, 0xf2, 0xae, 0x0a, 0x6a, 0xbc, 0x4e, 0x71, 0xa8, 0x84, 0xa9, 0x61, 0xc5, 0x00, 0x51, 0x5f,
    0x58, 0xe3, 0x0b, 0x6a, 0xa5, 0x82, 0xdd, 0x8d, 0xb6, 0xa6, 0x59, 0x45, 0xe0, 0x8d, 0x2d, 0x76,
]);

/// Order of the Ristretto255/Curve25519 basepoint subgroup, little-endian u64
/// limbs: L = 2^252 + 27742317777372353535851937790883648493.
const L: [u64; 4] = [
    0x5812_631a_5cf5_d3ed,
    0x14de_f9de_a2f7_9cd6,
    0x0000_0000_0000_0000,
    0x1000_0000_0000_0000,
];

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

/// Reduces an arbitrary 32-byte value mod the group order L via repeated
/// subtraction. `bytes` is a public Fiat-Shamir hash, so this doesn't need
/// to run in constant time. multiply_ristretto requires a canonical (< L)
/// scalar, so raw hash output must be reduced before use. Self-contained -
/// doesn't rely on the sol_big_mod_exp syscall, which isn't active on
/// mainnet-beta yet (enable_big_mod_exp_syscall feature is still inactive).
fn reduce_mod_l(bytes: &[u8; 32]) -> [u8; 32] {
    let mut n = [0u64; 4];
    for i in 0..4 {
        n[i] = u64::from_le_bytes(bytes[i * 8..i * 8 + 8].try_into().unwrap());
    }
    while limbs_ge(&n, &L) {
        n = limbs_sub(&n, &L);
    }

    // Safe only because this crate only ever compiles for sbpf-solana-solana,
    // which is little-endian - the in-memory layout of [u64; 4] is then
    // exactly its four limbs' to_le_bytes() concatenated.
    bytemuck::cast(n)
}

#[error_code]
pub enum Error {
    #[msg("target is not a valid Ristretto point")]
    InvalidStatement,
    #[msg("proof commitment is not a valid Ristretto point")]
    InvalidCommitment,
    #[msg("proof does not verify against the target")]
    InvalidProof,
}

/// Seeded with target = x*G. Whoever proves knowledge of x via a Schnorr
/// proof of discrete log can claim the reward and close the account.
#[account]
#[derive(InitSpace, Debug)]
pub struct DiscreteLogPuzzle {
    pub statement: [u8; 32],
}

#[derive(Accounts, Debug)]
pub struct Initialize<'info> {
    #[account(mut)]
    payer: Signer<'info>,
    #[account(
        init,
        payer = payer,
        space = 8 + DiscreteLogPuzzle::INIT_SPACE,
    )]
    puzzle: Account<'info, DiscreteLogPuzzle>,
    system_program: Program<'info, System>,
}

#[derive(Accounts, Debug)]
pub struct Claim<'info> {
    #[account(mut, close = claimant)]
    puzzle: Account<'info, DiscreteLogPuzzle>,
    #[account(mut)]
    claimant: Signer<'info>,
}

#[program]
pub mod smart_contract {
    use super::*;

    pub fn initialize(
        ctx: Context<Initialize>,
        statement: [u8; 32],
        reward_lamports: u64,
    ) -> Result<()> {
        require!(
            validate_ristretto(&PodRistrettoPoint(statement)),
            Error::InvalidStatement
        );

        ctx.accounts.puzzle.statement = statement;

        let cpi_accounts = anchor_lang::system_program::Transfer {
            from: ctx.accounts.payer.to_account_info(),
            to: ctx.accounts.puzzle.to_account_info(),
        };
        let cpi_ctx = CpiContext::new(anchor_lang::system_program::ID, cpi_accounts);
        anchor_lang::system_program::transfer(cpi_ctx, reward_lamports)?;

        Ok(())
    }

    /// Schnorr proof of knowledge of x such that puzzle.target = x*G.
    /// commitment = r*G, response = r + e*x, where e = H(commitment || target || claimant)
    /// binds the proof to the claiming account so it can't be front-run by
    /// copying (commitment, response) out of the mempool.
    /// Verifies response*G == commitment + e*target.
    pub fn claim(ctx: Context<Claim>, commitment: [u8; 32], response: [u8; 32]) -> Result<()> {
        let statement = PodRistrettoPoint(ctx.accounts.puzzle.statement);
        let commitment = PodRistrettoPoint(commitment);
        require!(validate_ristretto(&commitment), Error::InvalidCommitment);

        let challenge = hashv(&[
            &commitment.0,
            &statement.0,
            ctx.accounts.claimant.key().as_ref(),
        ]);

        let e = PodScalar(reduce_mod_l(challenge.as_bytes()));

        let lhs = multiply_ristretto(&PodScalar(response), &RISTRETTO_BASEPOINT)
            .ok_or(Error::InvalidProof)?;
        let e_target = multiply_ristretto(&e, &statement).ok_or(Error::InvalidProof)?;
        let rhs = add_ristretto(&commitment, &e_target).ok_or(Error::InvalidProof)?;

        require!(lhs == rhs, Error::InvalidProof);

        Ok(())
    }
}
