use anchor_lang::prelude::*;
use sell_vote::solana_verifier::{self, PublicParams};
use solana_curve25519::ristretto::{PodRistrettoPoint, validate_ristretto};

declare_id!("CJxg1ezJjGjKGaowwxP1cSeMYiqBKhQBQZGMdzNxTuUk");

/// Solana's enforced ceiling for a requested BPF heap frame. Callers that
/// need more heap than the 32KB default (see `ALLOCATOR` below) must
/// include a `ComputeBudgetInstruction::request_heap_frame(MAX_HEAP_FRAME_BYTES)`
/// instruction in the same transaction.
pub const MAX_HEAP_FRAME_BYTES: u32 = 256 * 1024;

/// Anchor's default on-chain allocator hardcodes a 32KB heap
/// (`solana_program::entrypoint::HEAP_LENGTH`) no matter how much heap a
/// caller requests via `ComputeBudgetInstruction::request_heap_frame` - that
/// instruction only enlarges the memory region the runtime hands the
/// program, not what the program's own allocator believes it owns. The
/// `custom-heap` feature (see Cargo.toml) opts out of that default so this
/// allocator - matching the runtime's actual max grantable heap - is used
/// instead.
#[cfg(all(feature = "custom-heap", target_os = "solana"))]
#[global_allocator]
static ALLOCATOR: anchor_lang::solana_program::entrypoint::BumpAllocator = unsafe {
    anchor_lang::solana_program::entrypoint::BumpAllocator::with_fixed_address_range(
        anchor_lang::solana_program::entrypoint::HEAP_START_ADDRESS as usize,
        MAX_HEAP_FRAME_BYTES as usize,
    )
};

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
    pub fn space(num_ciphertexts: usize) -> usize {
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
pub struct Initialize<'info> {
    #[account(mut)]
    payer: Signer<'info>,
    #[account(
        init,
        payer = payer,
        space = VoteSale::space(0),
    )]
    sale: Account<'info, VoteSale>,
    system_program: Program<'info, System>,
}

/// A transaction can only carry ~1232 bytes total, and `ciphertexts` is
/// embedded directly in instruction data (Borsh: 4-byte length prefix + 32
/// bytes each) - so a large ciphertext list can't be passed to `initialize`
/// in one call. Instead it's built up by repeated `add_ciphertexts` calls,
/// each growing the account via `realloc` and appending its batch. This is
/// the same create-then-append shape Anchor's own IDL account uses for the
/// same reason.
///
/// Once `sale` has grown past a few KB, callers must also include a
/// `ComputeBudgetInstruction::request_heap_frame` instruction in the same
/// transaction (up to the 256KB max). `Account<'info, VoteSale>` deserializes
/// the whole existing `ciphertexts` Vec on entry, `extend` reallocates it
/// again on top of that, and the exit hook reserializes the whole thing back
/// out - several full-size copies of `sale`'s data coexist in the BPF heap
/// at once, well before `sale` itself approaches the default 32KB heap size.
#[derive(Accounts, Debug)]
#[instruction(ciphertexts: Vec<[u8; 32]>)]
pub struct AddCiphertexts<'info> {
    #[account(mut)]
    payer: Signer<'info>,
    #[account(
        mut,
        realloc = sale.to_account_info().data_len() + ciphertexts.len() * 32,
        realloc::payer = payer,
        realloc::zero = false,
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

        let cpi_accounts = anchor_lang::system_program::Transfer {
            from: ctx.accounts.payer.to_account_info(),
            to: ctx.accounts.sale.to_account_info(),
        };
        let cpi_ctx = CpiContext::new(anchor_lang::system_program::ID, cpi_accounts);
        anchor_lang::system_program::transfer(cpi_ctx, escrow_lamports)?;

        Ok(())
    }

    /// Appends `ciphertexts` to `sale`'s fixed ciphertext list. Called
    /// however many times it takes (each call sized to fit in one
    /// transaction, see `AddCiphertexts`) to build up a large list before
    /// any `sell` is expected against it. Every existing ciphertext keeps
    /// its index, so this never invalidates a proof built against an
    /// earlier prefix of the list.
    pub fn add_ciphertexts(ctx: Context<AddCiphertexts>, ciphertexts: Vec<[u8; 32]>) -> Result<()> {
        ctx.accounts.sale.ciphertexts.extend(ciphertexts);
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
