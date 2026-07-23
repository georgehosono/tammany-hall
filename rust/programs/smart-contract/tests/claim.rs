use anchor_lang::solana_program::{instruction::Instruction, system_program};
use anchor_lang::{InstructionData, ToAccountMetas};
use common::puzzle::*;
use litesvm::LiteSVM;
use rand;
use solana_big_mod_exp::big_mod_exp;
use solana_keypair::Keypair;
use solana_message::Message;
use solana_pubkey::Pubkey;
use solana_signer::Signer;
use solana_transaction::Transaction;

const PROGRAM_BYTES: &[u8] = include_bytes!("../../../target/deploy/smart_contract.so");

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

fn initialize(
    svm: &mut LiteSVM,
    payer: &Keypair,
    statement: Element,
    reward_lamports: u64,
) -> Keypair {
    let puzzle = Keypair::new();
    let statement = statement.compress().to_bytes();

    let ix = Instruction {
        program_id: smart_contract::ID,
        accounts: smart_contract::accounts::Initialize {
            payer: payer.pubkey(),
            puzzle: puzzle.pubkey(),
            system_program: system_program::ID,
        }
        .to_account_metas(None),
        data: smart_contract::instruction::Initialize {
            statement,
            reward_lamports,
        }
        .data(),
    };

    let msg = Message::new(&[ix], Some(&payer.pubkey()));
    let tx = Transaction::new(&[payer, &puzzle], msg, svm.latest_blockhash());
    svm.send_transaction(tx).expect("initialize should succeed");

    puzzle
}

fn claim(
    svm: &mut LiteSVM,
    puzzle: &Pubkey,
    claimant: &Keypair,
    commitment: Element,
    response: Scalar,
) -> Result<litesvm::types::TransactionMetadata, litesvm::types::FailedTransactionMetadata> {
    let commitment = commitment.compress().to_bytes();
    let response = response.to_bytes();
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

    let DLog {
        x: witness,
        h: statement,
    } = DLog::rand_dlog();
    let reward_lamports = 1_000_000_000;

    let puzzle = initialize(&mut svm, &payer, statement, reward_lamports);

    let claimant = Keypair::new();
    svm.airdrop(&claimant.pubkey(), 1_000_000_000).unwrap();
    let balance_before = svm.get_balance(&claimant.pubkey()).unwrap();

    let Proof {
        commitment,
        response,
        ..
    } = Proof::prove(&witness, &statement, &claimant.pubkey().to_bytes());
    claim(&mut svm, &puzzle.pubkey(), &claimant, commitment, response)
        .expect("valid proof should be accepted");

    let balance_after = svm.get_balance(&claimant.pubkey()).unwrap();
    assert!(balance_after > balance_before + reward_lamports - 10_000);
    assert!(svm.get_account(&puzzle.pubkey()).is_none());
}

#[test]
fn proof_for_a_different_claimant_is_rejected() {
    let (mut svm, payer) = setup();

    let DLog {
        x: witness,
        h: statement,
    } = DLog::rand_dlog();
    let reward_lamports = 1_000_000_000;

    let puzzle = initialize(&mut svm, &payer, statement, reward_lamports);

    let intended_claimant = Keypair::new();
    let attacker = Keypair::new();
    svm.airdrop(&attacker.pubkey(), 1_000_000_000).unwrap();

    let Proof {
        commitment,
        response,
        ..
    } = Proof::prove(&witness, &statement, &intended_claimant.pubkey().to_bytes());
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

    let DLog {
        x: witness,
        h: statement,
    } = DLog::rand_dlog();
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
            statement: statement.compress().to_bytes(),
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
    let Proof {
        commitment,
        response,
        ..
    } = Proof::prove(&witness, &statement, &claimant.pubkey().to_bytes());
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

    let DLog { h: statement, .. } = DLog::rand_dlog();
    let puzzle = initialize(&mut svm, &payer, statement, 1_000_000_000);

    let claimant = Keypair::new();
    svm.airdrop(&claimant.pubkey(), 1_000_000_000).unwrap();

    let result = claim(
        &mut svm,
        &puzzle.pubkey(),
        &claimant,
        Element::from_uniform_bytes(&[0x44; 64]),
        Scalar::from_bytes_mod_order_wide(&[0x55; 64]),
    );

    assert!(result.is_err());
}

#[test]
fn reduce_mod() {
    // The order of the Ristretto base point
    let L: &[u8] = &[
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];

    let big_num: [u8; 32] = rand::random();
    let dalek = Scalar::from_bytes_mod_order(big_num);
    let solana: &[u8] = &big_mod_exp(&big_num, &[1], L).unwrap();

    assert_eq!(dalek.as_bytes(), solana);
}
