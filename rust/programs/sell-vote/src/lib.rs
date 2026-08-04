//! MUST be built with:
//! ```sh
//! anchor build -p sell_vote_contract --no-idl -- --arch v2
//! cp target/sbpfv2-solana-solana/release/sell_vote_contract.so target/deploy/sell_vote_contract.so
//! ```
//! (or a later `--arch`) - **not** the default `anchor build -p sell_vote_contract`.
//! `sell_vote::solana_scalar::SolanaScalar`'s `ff`-derived field arithmetic
//! (`invert`/`sqrt`, both compiled from `ff_derive`'s addition-chain
//! exponentiation codegen - see that module's docs) produces functions
//! whose estimated stack frames run to ~8KB, double the classic SBFv0/v1
//! per-function limit of 4096 bytes (confirmed via the build's own
//! diagnostics: `Stack offset ... exceeded max offset of 4096 ... Estimated
//! function frame size: 8000 bytes` for `invert`). Under the default arch
//! that's silent undefined behavior at *runtime*, not a build failure -
//! `verify` (which calls `invert` through `triptych`'s batched inversion)
//! corrupts an adjacent stack frame and crashes with
//! `Access violation in stack frame N`. `--arch v2` targets Solana's newer
//! SBF ABI (dynamic/relaxed stack frames instead of the static per-function
//! budget), which has no such ceiling - not something tunable from this
//! crate's own `Cargo.toml`/`Anchor.toml` (`Anchor.toml`'s `[build]` table
//! isn't read by this Anchor CLI version; confirmed by observing the same
//! stack-offset warnings persist with an `arch` key added there). `--no-idl`
//! is required alongside it only because this Anchor CLI version forwards
//! `-- --arch v2` to its separate IDL-generation build too, which doesn't
//! accept `--arch` and would otherwise fail the whole command (harmless to
//! skip here - nothing in this workspace consumes the generated IDL).
//!
//! The `cp` step is not optional: `anchor build`'s own copy into
//! `target/deploy/` (what `tests/sell.rs` actually loads via
//! `include_bytes!`) is not `--arch`-aware - it copies from
//! `target/sbpf-solana-solana/release/` (the default v0 build output)
//! regardless of which arch was actually requested via `-- --arch v2`,
//! silently leaving a v0 binary in `target/deploy/` even on a build that
//! otherwise reports success. Confirmed with `readelf -h
//! target/deploy/sell_vote_contract.so | grep Flags`: a correct v2 build
//! shows `Flags: 0x2`; the (wrong) default-copy result shows `Flags: 0x0`
//! even right after passing `--arch v2`.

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
    #[msg("public key is not a valid Ristretto point")]
    InvalidPublicKey,
    #[msg("message is not a valid Ristretto point")]
    InvalidMessage,
    #[msg("proof does not verify against this sale's public params")]
    InvalidProof,
    #[msg("sale's escrowed balance can't cover this reward and stay rent-exempt")]
    InsufficientEscrow,
}

/// A standing, reusable offer to buy proof of a vote: `reward_lamports`
/// (paid out of this account's escrowed balance) for each Triptych proof
/// that one of the sale's fixed ciphertexts (see `ciphertexts_of` - they're
/// not a field of this struct, see below) is `w*public_key + message` for
/// some `w`, without revealing which one - see the `triptych` and
/// `sell_vote::solana_verifier` crates/modules for the proof system itself.
/// The ciphertext list and `public_key` are the sale's fixed group
/// elements, set once at `initialize` time (and grown via
/// `add_ciphertexts`); `message` is the vote content the buyer is paying to
/// see proved. There's no per-sale nullifier base - `sell_vote::solana_verifier`
/// uses a single fixed one for every sale, by design (a seller's nullifier
/// is the same no matter which sale they redeem against). The ciphertext
/// count must be an exact power of two by the time `sell` is called against
/// it (checked by `solana_verifier::Proof::verify`, not here) - the same
/// client responsibility `add_ciphertexts` batching already is.
///
/// The account is never closed, so its escrow can be topped up with an
/// ordinary lamport transfer at any time to fund further payouts.
///
/// This is a `zero_copy` account with **no `ciphertexts` field** - only the
/// fixed header above. The ciphertext list itself lives in the account's
/// raw bytes past `HEADER_LEN`, managed directly (see `ciphertexts_of`,
/// `AddCiphertexts`) instead of through Anchor's usual Borsh
/// (de)serialization. That split exists because Anchor's normal `Account<T>`
/// wrapper (what this used to be) deserializes and reserializes a `T`'s
/// *entire* contents on every single instruction that touches it,
/// regardless of how much of `T` that instruction actually needs to
/// change - for `AddCiphertexts`, called repeatedly to grow a list that
/// itself keeps getting larger, that made each call's cost scale with the
/// list's *current* total size, not the size of the batch being added: an
/// O(n) cost paid n times over building up to n entries is O(n^2) overall.
/// Concretely, that capped a real list at only ~2,000 entries before a
/// single `add_ciphertexts` call alone exceeded Solana's default per-tx
/// compute budget - and even the maximum obtainable per-tx budget
/// (1.4M CU) would only have pushed that ceiling to roughly \~14,500 entries,
/// nowhere near enough for lists in the tens of thousands. `AccountLoader`
/// doesn't have this problem: `load()`/`load_init()` cast a pointer over
/// just `size_of::<VoteSale>()` bytes at the *start* of the account - O(1),
/// regardless of how many bytes of raw ciphertexts follow - and there's no
/// reserialize-on-exit at all, since a zero-copy account's fields are
/// already written in place through the loaded reference. `AddCiphertexts`
/// writes new ciphertexts directly into the newly-`realloc`'d tail of the
/// account's bytes, so its cost is O(batch size) only, making the total
/// cost of building up to n entries O(n) instead of O(n^2).
#[account(zero_copy)]
#[repr(C)]
#[derive(Debug)]
pub struct VoteSale {
    pub public_key: [u8; 32],
    pub message: [u8; 32],
    pub reward_lamports: u64,
}

/// discriminator + `public_key` + `message` + `reward_lamports` - every
/// byte of a `VoteSale` account from `HEADER_LEN` onward is raw ciphertext
/// data (`[u8; 32]` entries, none of them Anchor/Borsh-framed), not part of
/// the `VoteSale` struct itself.
const HEADER_LEN: usize = 8 + 32 + 32 + 8;

impl VoteSale {
    pub fn space(num_ciphertexts: usize) -> usize {
        HEADER_LEN + num_ciphertexts * 32
    }
}

/// Reads every ciphertext trailing `sale`'s fixed header directly off the
/// account's raw bytes - seeing all of them is unavoidably O(n) (matching
/// `triptych::verify`'s own O(n) reconstruction check, the one part of
/// verification that's inherent to the list's size), but doing it via a
/// direct byte-slice read costs nothing beyond that: no intermediate Borsh
/// decoding, no second full-list copy the way reading `Account<VoteSale>`'s
/// old `ciphertexts: Vec<[u8; 32]>` field followed by `.clone()`-ing it into
/// a `PublicParams` would have.
fn ciphertexts_of(sale_info: &AccountInfo) -> Result<Vec<[u8; 32]>> {
    let data = sale_info.try_borrow_data()?;
    Ok(data[HEADER_LEN..]
        .chunks_exact(32)
        .map(|chunk| chunk.try_into().unwrap())
        .collect())
}

fn params(sale: &VoteSale, sale_info: &AccountInfo) -> Result<PublicParams> {
    Ok(PublicParams {
        ciphertexts: ciphertexts_of(sale_info)?,
        public_key: sale.public_key,
        message: sale.message,
    })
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
    sale: AccountLoader<'info, VoteSale>,
    system_program: Program<'info, System>,
}

/// A transaction can only carry ~1232 bytes total, and ciphertexts are
/// embedded directly in instruction data (Borsh: 4-byte length prefix + 32
/// bytes each) - so a large ciphertext list can't be passed to `initialize`
/// in one call. Instead it's built up by repeated `add_ciphertexts` calls,
/// each growing the account via `realloc` and appending its batch. This is
/// the same create-then-append shape Anchor's own IDL account uses for the
/// same reason.
///
/// Once `sale` has grown past a few KB, callers must also include a
/// `ComputeBudgetInstruction::request_heap_frame` instruction in the same
/// transaction (up to the 256KB max) - `add_ciphertexts`'s own cost no
/// longer scales with the account's current size (see `VoteSale`'s docs),
/// but its heap use as a raw byte buffer still does.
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
    sale: AccountLoader<'info, VoteSale>,
    system_program: Program<'info, System>,
}

#[derive(Accounts, Debug)]
#[instruction(proof: solana_verifier::Proof)]
pub struct Sell<'info> {
    #[account(mut)]
    sale: AccountLoader<'info, VoteSale>,
    #[account(
        init,
        payer = seller,
        space = 8 + SpentNullifier::INIT_SPACE,
        seeds = [b"nullifier", sale.key().as_ref(), proof.nullifier().as_ref()],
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
        public_key: [u8; 32],
        message: [u8; 32],
        reward_lamports: u64,
        escrow_lamports: u64,
    ) -> Result<()> {
        require!(
            validate_ristretto(&PodRistrettoPoint(public_key)),
            Error::InvalidPublicKey
        );
        require!(
            validate_ristretto(&PodRistrettoPoint(message)),
            Error::InvalidMessage
        );

        {
            let mut sale = ctx.accounts.sale.load_init()?;
            sale.public_key = public_key;
            sale.message = message;
            sale.reward_lamports = reward_lamports;
        }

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
    ///
    /// Writes straight into the tail of `sale`'s raw bytes that `realloc`
    /// (see `AddCiphertexts`) just grew by exactly `ciphertexts.len() * 32`
    /// - no read of, or write to, any byte that existed before this call
    /// (see `VoteSale`'s docs for why that distinction is the whole point).
    pub fn add_ciphertexts(ctx: Context<AddCiphertexts>, ciphertexts: Vec<[u8; 32]>) -> Result<()> {
        let sale_info = ctx.accounts.sale.to_account_info();
        let mut data = sale_info.try_borrow_mut_data()?;
        let write_start = data.len() - ciphertexts.len() * 32;
        for (i, ciphertext) in ciphertexts.iter().enumerate() {
            let offset = write_start + i * 32;
            data[offset..offset + 32].copy_from_slice(ciphertext);
        }
        Ok(())
    }

    /// Pays `sale.reward_lamports` out of the sale's escrow by proving
    /// knowledge of a randomizer `w` and secret index `i` such that
    /// `sale.ciphertexts[i] = w*public_key + message`, against this sale's
    /// fixed public params, without revealing `i`. The sale account stays
    /// open afterward so further sellers can be paid out of the same
    /// escrow.
    ///
    /// The seller account's pubkey is passed as `proof`'s binding metadata:
    /// it's hashed into the proof's Fiat-Shamir challenge, so a proof built
    /// for one seller can't be captured out of the mempool and replayed by
    /// a different claimant - a mismatch here just makes `verify` fail,
    /// same as any other tampering would. The resulting key image
    /// (`proof.nullifier()`) must not have been paid out before - enforced
    /// by `spent_nullifier` being a fresh PDA - so the same underlying vote
    /// can only ever be sold once.
    pub fn sell(ctx: Context<Sell>, proof: solana_verifier::Proof) -> Result<()> {
        let metadata = ctx.accounts.seller.key().to_bytes();
        let sale_info = ctx.accounts.sale.to_account_info();
        let (sale_params, reward) = {
            let sale = ctx.accounts.sale.load()?;
            (params(&sale, &sale_info)?, sale.reward_lamports)
        };
        require!(proof.verify(&sale_params, &metadata), Error::InvalidProof);

        ctx.accounts.spent_nullifier.nullifier = proof.nullifier();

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
