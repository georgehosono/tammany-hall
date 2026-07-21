use anchor_lang::solana_program::{instruction::Instruction, system_program};
use anchor_lang::{InstructionData, ToAccountMetas};
use curve25519_dalek::{constants::RISTRETTO_BASEPOINT_POINT, scalar::Scalar};
use litesvm::LiteSVM;
use rand_core::OsRng;
use solana_keypair::Keypair;
use solana_message::Message;
use solana_pubkey::Pubkey;
use solana_signer::Signer;
use solana_transaction::Transaction;

const PROGRAM_BYTES: &[u8] = include_bytes!("../../../target/deploy/smart_contract.so");

/// Mirrors the on-chain `truncate_scalar` in lib.rs: clears the top 4 bits so
/// the value is < 2^252 < L, guaranteeing a canonical scalar without a full
/// modular reduction.
fn truncate_scalar(mut bytes: [u8; 32]) -> [u8; 32] {
    bytes[31] &= 0x0f;
    bytes
}

fn setup() -> (LiteSVM, Keypair) {
    let mut svm = LiteSVM::new();
    svm.add_program(
        Pubkey::new_from_array(smart_contract::ID.to_bytes()),
        PROGRAM_BYTES,
    )
    .expect("program should load");

    let payer = Keypair::new();
    svm.airdrop(&payer.pubkey(), 10_000_000_000).unwrap();

    (svm, payer)
}

/// Off-chain proof generation: honest prover knows `x`, computes a Schnorr
/// commitment/response bound to `claimant`, matching the on-chain challenge
/// derivation in `claim`.
fn prove(x: Scalar, target: [u8; 32], claimant: &Pubkey) -> ([u8; 32], [u8; 32]) {
    let r = Scalar::random(&mut OsRng);
    let commitment = (RISTRETTO_BASEPOINT_POINT * r).compress().to_bytes();

    let challenge = solana_sha256_hasher::hashv(&[&commitment, &target, claimant.as_ref()]);
    let e: Scalar = Option::from(Scalar::from_canonical_bytes(truncate_scalar(
        challenge.to_bytes(),
    )))
    .expect("truncated bytes are canonical");
    let response = (r + e * x).to_bytes();

    (commitment, response)
}

fn initialize(
    svm: &mut LiteSVM,
    payer: &Keypair,
    target: [u8; 32],
    reward_lamports: u64,
) -> Keypair {
    let puzzle = Keypair::new();

    let ix = Instruction {
        program_id: smart_contract::ID,
        accounts: smart_contract::accounts::Initialize {
            payer: payer.pubkey(),
            puzzle: puzzle.pubkey(),
            system_program: system_program::ID,
        }
        .to_account_metas(None),
        data: smart_contract::instruction::Initialize {
            target,
            reward_lamports,
        }
        .data(),
    };

    let msg = Message::new(&[ix], Some(&payer.pubkey()));
    let tx = Transaction::new(&[payer, &puzzle], msg, svm.latest_blockhash());
    svm.send_transaction(tx).expect("initialize should succeed");

    puzzle
}

#[allow(clippy::result_large_err)]
fn claim(
    svm: &mut LiteSVM,
    puzzle: &Pubkey,
    claimant: &Keypair,
    commitment: [u8; 32],
    response: [u8; 32],
) -> Result<litesvm::types::TransactionMetadata, litesvm::types::FailedTransactionMetadata> {
    let ix = Instruction {
        program_id: smart_contract::ID,
        accounts: smart_contract::accounts::Claim {
            puzzle: *puzzle,
            claimant: claimant.pubkey(),
        }
        .to_account_metas(None),
        data: smart_contract::instruction::Claim {
            commitment,
            response,
        }
        .data(),
    };

    let msg = Message::new(&[ix], Some(&claimant.pubkey()));
    let tx = Transaction::new(&[claimant], msg, svm.latest_blockhash());
    svm.send_transaction(tx)
}

#[test]
fn valid_proof_claims_reward_and_closes_puzzle() {
    let (mut svm, payer) = setup();

    let x = Scalar::random(&mut OsRng);
    let target = (RISTRETTO_BASEPOINT_POINT * x).compress().to_bytes();
    let reward_lamports = 1_000_000_000;

    let puzzle = initialize(&mut svm, &payer, target, reward_lamports);

    let claimant = Keypair::new();
    svm.airdrop(&claimant.pubkey(), 1_000_000_000).unwrap();
    let balance_before = svm.get_balance(&claimant.pubkey()).unwrap();

    let (commitment, response) = prove(x, target, &claimant.pubkey());
    claim(&mut svm, &puzzle.pubkey(), &claimant, commitment, response)
        .expect("valid proof should be accepted");

    let balance_after = svm.get_balance(&claimant.pubkey()).unwrap();
    assert!(balance_after > balance_before + reward_lamports - 10_000);
    assert!(svm.get_account(&puzzle.pubkey()).is_none());
}

#[test]
fn proof_for_a_different_claimant_is_rejected() {
    let (mut svm, payer) = setup();

    let x = Scalar::random(&mut OsRng);
    let target = (RISTRETTO_BASEPOINT_POINT * x).compress().to_bytes();
    let puzzle = initialize(&mut svm, &payer, target, 1_000_000_000);

    let intended_claimant = Keypair::new();
    let attacker = Keypair::new();
    svm.airdrop(&attacker.pubkey(), 1_000_000_000).unwrap();

    // Proof generated for `intended_claimant`...
    let (commitment, response) = prove(x, target, &intended_claimant.pubkey());
    // ...but the attacker tries to claim it for themselves.
    let result = claim(&mut svm, &puzzle.pubkey(), &attacker, commitment, response);

    assert!(result.is_err());
}

/// Not a correctness check - prints what it actually costs to call this
/// program, run with `cargo test -p smart-contract --test claim report_costs
/// -- --nocapture`.
#[test]
fn report_costs() {
    let (mut svm, payer) = setup();
    let puzzle_kp = Keypair::new();

    let x = Scalar::random(&mut OsRng);
    let target = (RISTRETTO_BASEPOINT_POINT * x).compress().to_bytes();
    let reward_lamports = 1_000_000_000;

    let init_ix = Instruction {
        program_id: smart_contract::ID,
        accounts: smart_contract::accounts::Initialize {
            payer: payer.pubkey(),
            puzzle: puzzle_kp.pubkey(),
            system_program: system_program::ID,
        }
        .to_account_metas(None),
        data: smart_contract::instruction::Initialize {
            target,
            reward_lamports,
        }
        .data(),
    };
    let msg = Message::new(&[init_ix], Some(&payer.pubkey()));
    let tx = Transaction::new(&[&payer, &puzzle_kp], msg, svm.latest_blockhash());
    let init_meta = svm.send_transaction(tx).expect("initialize should succeed");

    let puzzle_account_len = svm.get_account(&puzzle_kp.pubkey()).unwrap().data.len();
    let rent_exempt_lamports = svm.minimum_balance_for_rent_exemption(puzzle_account_len);

    let claimant = Keypair::new();
    svm.airdrop(&claimant.pubkey(), 1_000_000_000).unwrap();
    let (commitment, response) = prove(x, target, &claimant.pubkey());
    let claim_meta = claim(
        &mut svm,
        &puzzle_kp.pubkey(),
        &claimant,
        commitment,
        response,
    )
    .expect("valid proof should be accepted");

    eprintln!("account size (puzzle): {puzzle_account_len} bytes");
    eprintln!("rent-exempt minimum for that size: {rent_exempt_lamports} lamports");
    eprintln!(
        "initialize: {} CU, {} lamports tx fee",
        init_meta.compute_units_consumed, init_meta.fee
    );
    eprintln!(
        "claim:      {} CU, {} lamports tx fee",
        claim_meta.compute_units_consumed, claim_meta.fee
    );
}

#[test]
fn garbage_proof_is_rejected() {
    let (mut svm, payer) = setup();

    let x = Scalar::random(&mut OsRng);
    let target = (RISTRETTO_BASEPOINT_POINT * x).compress().to_bytes();
    let puzzle = initialize(&mut svm, &payer, target, 1_000_000_000);

    let claimant = Keypair::new();
    svm.airdrop(&claimant.pubkey(), 1_000_000_000).unwrap();

    let result = claim(&mut svm, &puzzle.pubkey(), &claimant, [1; 32], [2; 32]);

    assert!(result.is_err());
}
