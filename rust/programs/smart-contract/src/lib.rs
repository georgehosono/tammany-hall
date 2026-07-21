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

/// Clears the top 4 bits of a 32-byte little-endian value so it's < 2^252.
/// The group order L = 2^252 + small_delta, so any value < 2^252 is
/// automatically a canonical (< L) scalar - no comparison or subtraction
/// needed. multiply_ristretto requires a canonical scalar, so raw Fiat-Shamir
/// hash output must be brought into range before use; a hash is a public
/// value, so losing 4 bits of challenge space (2^252 remaining) has no
/// effect on soundness.
fn truncate_scalar(mut bytes: [u8; 32]) -> [u8; 32] {
    bytes[31] &= 0x0f;
    bytes
}

#[error_code]
pub enum Error {
    #[msg("target is not a valid Ristretto point")]
    InvalidTarget,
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
    pub target: [u8; 32],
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
        target: [u8; 32],
        reward_lamports: u64,
    ) -> Result<()> {
        require!(
            validate_ristretto(&PodRistrettoPoint(target)),
            Error::InvalidTarget
        );

        ctx.accounts.puzzle.target = target;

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
        let target = PodRistrettoPoint(ctx.accounts.puzzle.target);
        let commitment = PodRistrettoPoint(commitment);
        require!(validate_ristretto(&commitment), Error::InvalidCommitment);

        let challenge = hashv(&[
            &commitment.0,
            &target.0,
            ctx.accounts.claimant.key().as_ref(),
        ]);
        let e = PodScalar(truncate_scalar(challenge.to_bytes()));

        let lhs = multiply_ristretto(&PodScalar(response), &RISTRETTO_BASEPOINT)
            .ok_or(Error::InvalidProof)?;
        let e_target = multiply_ristretto(&e, &target).ok_or(Error::InvalidProof)?;
        let rhs = add_ristretto(&commitment, &e_target).ok_or(Error::InvalidProof)?;

        require!(lhs == rhs, Error::InvalidProof);

        Ok(())
    }
}
