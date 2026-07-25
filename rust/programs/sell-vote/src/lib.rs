use anchor_lang::prelude::*;
use sell_vote::solana_verifier::{self, PublicParams};
use solana_curve25519::ristretto::{PodRistrettoPoint, validate_ristretto};

declare_id!("CJxg1ezJjGjKGaowwxP1cSeMYiqBKhQBQZGMdzNxTuUk");

#[error_code]
pub enum Error {
    #[msg("nullifier base is not a valid Ristretto point")]
    InvalidNullifierBase,
    #[msg("public key is not a valid Ristretto point")]
    InvalidPublicKey,
    #[msg("message is not a valid Ristretto point")]
    InvalidMessage,
    #[msg("proof metadata does not commit to the claiming account")]
    ProofNotBoundToSeller,
    #[msg("proof does not verify against this sale's public params")]
    InvalidProof,
    #[msg("sale's escrowed balance can't cover this reward and stay rent-exempt")]
    InsufficientEscrow,
}

/// A standing, reusable offer to buy proof of a vote: `reward_lamports` (paid
/// out of this account's escrowed balance) for each disjunctive
/// Sigma-protocol proof that one of the fixed `ciphertexts` below is
/// `w*public_key + message` for some `w`, without revealing which one.
/// `ciphertexts`, `nullifier_base`, and `public_key` are the sale's fixed
/// group elements, set once at `initialize` time; `message` is the vote
/// content the buyer is paying to see proved. The account is never closed,
/// so its escrow can be topped up with an ordinary lamport transfer at any
/// time to fund further payouts.
#[account]
#[derive(Debug)]
pub struct VoteSale {
    pub nullifier_base: [u8; 32],
    pub public_key: [u8; 32],
    pub message: [u8; 32],
    pub reward_lamports: u64,
    pub ciphertexts: Vec<[u8; 32]>,
}

impl VoteSale {
    fn params(&self) -> PublicParams {
        PublicParams {
            ciphertexts: self.ciphertexts.clone(),
            nullifier_base: self.nullifier_base,
            public_key: self.public_key,
            message: self.message,
        }
    }

    /// discriminator + nullifier_base + public_key + message + reward_lamports
    /// + a Borsh `Vec<[u8; 32]>` (4-byte length prefix, then 32 bytes each).
    fn space(num_ciphertexts: usize) -> usize {
        8 + 32 + 32 + 32 + 8 + 4 + num_ciphertexts * 32
    }
}

/// Marker account whose existence records that `nullifier` has already been
/// paid out for a given `sale`. Seeded off `(sale, nullifier)`, so a second
/// `sell` call reusing the same nullifier fails at account-`init` time - the
/// PDA already exists - rather than needing an unbounded on-chain list of
/// spent nullifiers.
#[account]
#[derive(InitSpace, Debug)]
pub struct SpentNullifier {
    pub nullifier: [u8; 32],
}

#[derive(Accounts, Debug)]
#[instruction(
    nullifier_base: [u8; 32],
    public_key: [u8; 32],
    message: [u8; 32],
    ciphertexts: Vec<[u8; 32]>,
)]
pub struct Initialize<'info> {
    #[account(mut)]
    payer: Signer<'info>,
    #[account(
        init,
        payer = payer,
        space = VoteSale::space(ciphertexts.len()),
    )]
    sale: Account<'info, VoteSale>,
    system_program: Program<'info, System>,
}

#[derive(Accounts, Debug)]
#[instruction(proof: solana_verifier::Proof)]
pub struct Sell<'info> {
    #[account(mut)]
    sale: Account<'info, VoteSale>,
    #[account(
        init,
        payer = seller,
        space = 8 + SpentNullifier::INIT_SPACE,
        seeds = [b"nullifier", sale.key().as_ref(), proof.statement.nullifier.as_ref()],
        bump,
    )]
    spent_nullifier: Account<'info, SpentNullifier>,
    #[account(mut)]
    seller: Signer<'info>,
    system_program: Program<'info, System>,
}

#[program]
pub mod sell_vote_contract {
    use super::*;

    pub fn initialize(
        ctx: Context<Initialize>,
        nullifier_base: [u8; 32],
        public_key: [u8; 32],
        message: [u8; 32],
        ciphertexts: Vec<[u8; 32]>,
        reward_lamports: u64,
        escrow_lamports: u64,
    ) -> Result<()> {
        require!(
            validate_ristretto(&PodRistrettoPoint(nullifier_base)),
            Error::InvalidNullifierBase
        );
        require!(
            validate_ristretto(&PodRistrettoPoint(public_key)),
            Error::InvalidPublicKey
        );
        require!(
            validate_ristretto(&PodRistrettoPoint(message)),
            Error::InvalidMessage
        );

        ctx.accounts.sale.nullifier_base = nullifier_base;
        ctx.accounts.sale.public_key = public_key;
        ctx.accounts.sale.message = message;
        ctx.accounts.sale.reward_lamports = reward_lamports;
        ctx.accounts.sale.ciphertexts = ciphertexts;

        let cpi_accounts = anchor_lang::system_program::Transfer {
            from: ctx.accounts.payer.to_account_info(),
            to: ctx.accounts.sale.to_account_info(),
        };
        let cpi_ctx = CpiContext::new(anchor_lang::system_program::ID, cpi_accounts);
        anchor_lang::system_program::transfer(cpi_ctx, escrow_lamports)?;

        Ok(())
    }

    /// Pays `sale.reward_lamports` out of the sale's escrow by proving
    /// knowledge of a randomizer `w` and secret index `i` such that
    /// `sale.ciphertexts[i] = w*public_key + message` and
    /// `proof.statement.nullifier = w*nullifier_base`, against this sale's
    /// fixed public params, without revealing `i`. The sale account stays
    /// open afterward so further sellers can be paid out of the same
    /// escrow.
    ///
    /// `proof.metadata` must equal the seller account's pubkey: it's hashed
    /// into the proof's Fiat-Shamir challenge, so a proof built for one
    /// seller can't be captured out of the mempool and replayed by a
    /// different claimant. `proof.statement.nullifier` must not have been
    /// paid out before - enforced by `spent_nullifier` being a fresh PDA -
    /// so the same underlying vote can only ever be sold once.
    pub fn sell(ctx: Context<Sell>, proof: solana_verifier::Proof) -> Result<()> {
        require!(
            proof.metadata.as_slice() == ctx.accounts.seller.key().to_bytes().as_slice(),
            Error::ProofNotBoundToSeller
        );
        require!(
            proof.verify(&ctx.accounts.sale.params()),
            Error::InvalidProof
        );

        ctx.accounts.spent_nullifier.nullifier = proof.statement.nullifier;

        let reward = ctx.accounts.sale.reward_lamports;
        let sale_info = ctx.accounts.sale.to_account_info();
        let rent_exempt_minimum = Rent::get()?.minimum_balance(sale_info.data_len());
        let required = reward
            .checked_add(rent_exempt_minimum)
            .ok_or(Error::InsufficientEscrow)?;
        require!(sale_info.lamports() >= required, Error::InsufficientEscrow);

        **sale_info.try_borrow_mut_lamports()? -= reward;
        **ctx
            .accounts
            .seller
            .to_account_info()
            .try_borrow_mut_lamports()? += reward;

        Ok(())
    }
}
