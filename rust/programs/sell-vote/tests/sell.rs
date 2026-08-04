use anchor_lang::solana_program::{instruction::Instruction, system_program};
use anchor_lang::{InstructionData, ToAccountMetas};
use curve25519_dalek::{RistrettoPoint as Element, Scalar};
use litesvm::LiteSVM;
use rand_core_06::{OsRng, RngCore};
use sell_vote::prover::{PublicParams, Witness, prove};
use sell_vote::solana_verifier;
use sell_vote_contract::{MAX_HEAP_FRAME_BYTES, VoteSale};
use solana_compute_budget_interface::ComputeBudgetInstruction;
use solana_keypair::Keypair;
use solana_message::Message;
use solana_pubkey::Pubkey;
use solana_signer::Signer;
use solana_transaction::Transaction;

/// Solana's over-the-wire transaction size limit
/// (`solana_packet::PACKET_DATA_SIZE`) - 1280 (IPv6 minimum MTU) minus 40
/// (IPv6 header) minus 8 (fragment header).
const PACKET_DATA_SIZE: usize = 1232;

/// `sell`'s hand-rolled `SolanaScalar` field arithmetic (see
/// `sell_vote::solana_scalar` - correctness-over-speed, since nothing faster
/// exists for a BPF program) pushes `sell` well past Solana's default
/// 200,000 CU per-instruction budget. The real cap is 1,400,000 CU per
/// transaction; ask for the max so `sell` isn't limited by an
/// under-provisioned budget rather than its real cost.
const MAX_COMPUTE_UNIT_LIMIT: u32 = 1_400_000;

fn rand_index(n: usize) -> usize {
    (OsRng.next_u32() as usize) % n
}

/// Builds a `PublicParams` with `n` ciphertexts (a power of two,
/// `n.trailing_zeros() > 1`), `real_indices.len()` of which are real:
/// `ciphertexts[index] = w*public_key + message` for a distinct random `w`
/// per index, with the rest random decoys. Returns one `Witness` per entry
/// in `real_indices`, in order - each valid against the *same* fixed
/// ciphertext list, so multiple sellers can independently prove their own
/// slot against one sale.
fn rand_witnesses(n: usize, real_indices: &[usize]) -> (PublicParams, Vec<Witness>) {
    let public_key = Element::random(&mut OsRng);
    let message = Element::random(&mut OsRng);

    let mut ciphertexts: Vec<Element> = (0..n).map(|_| Element::random(&mut OsRng)).collect();
    let real_witnesses: Vec<(usize, Scalar)> = real_indices
        .iter()
        .map(|&index| {
            let witness_scalar = Scalar::random(&mut OsRng);
            ciphertexts[index] = (witness_scalar * public_key) + message;
            (index, witness_scalar)
        })
        .collect();

    let params = PublicParams {
        ciphertexts,
        public_key,
        message,
    };

    let witnesses = real_witnesses
        .into_iter()
        .map(|(index, witness)| Witness {
            witness,
            index,
            params: params.clone(),
        })
        .collect();

    (params, witnesses)
}

/// Builds a `PublicParams` together with a single `Witness` that's actually
/// valid against it, for a random index into `n` ciphertexts.
fn rand_witness(n: usize) -> (PublicParams, Witness) {
    let (params, mut witnesses) = rand_witnesses(n, &[rand_index(n)]);
    (params, witnesses.pop().unwrap())
}

fn setup() -> (LiteSVM, Keypair) {
    let mut svm = LiteSVM::new();
    svm.add_program_from_file(
        sell_vote_contract::ID,
        "../../target/deploy/sell_vote_contract.so",
    )
    .expect("program should load");

    let payer = Keypair::new();
    svm.airdrop(&payer.pubkey(), 100_000_000_000).unwrap();

    (svm, payer)
}

/// A transaction can only carry ~1232 bytes, so `ciphertexts` can't just be
/// passed to `initialize` in one call once the list gets large - each batch
/// here is sized to comfortably fit in one `add_ciphertexts` transaction
/// (see the doc comment on `AddCiphertexts` in the program for the byte
/// accounting this is based on).
const CIPHERTEXTS_PER_TX: usize = 20;

fn add_ciphertexts(svm: &mut LiteSVM, payer: &Keypair, sale: &Pubkey, ciphertexts: &[[u8; 32]]) {
    let mut call_idx = 0;
    for batch in ciphertexts.chunks(CIPHERTEXTS_PER_TX) {
        let heap_ix = ComputeBudgetInstruction::request_heap_frame(MAX_HEAP_FRAME_BYTES);
        let ix = Instruction {
            program_id: sell_vote_contract::ID,
            accounts: sell_vote_contract::accounts::AddCiphertexts {
                payer: payer.pubkey(),
                sale: *sale,
                system_program: system_program::ID,
            }
            .to_account_metas(None),
            data: sell_vote_contract::instruction::AddCiphertexts {
                ciphertexts: batch.to_vec(),
            }
            .data(),
        };

        let msg = Message::new(&[heap_ix, ix], Some(&payer.pubkey()));
        let tx = Transaction::new(&[payer], msg, svm.latest_blockhash());
        let account_len_before = svm.get_account(sale).map(|a| a.data.len()).unwrap_or(0);
        match svm.send_transaction(tx) {
            Ok(meta) => eprintln!(
                "add_ciphertexts call {call_idx}: account was {account_len_before} bytes before, {} CU",
                meta.compute_units_consumed
            ),
            Err(e) => {
                eprintln!(
                    "add_ciphertexts call {call_idx}: account was {account_len_before} bytes before, FAILED at {} CU",
                    e.meta.compute_units_consumed
                );
                panic!("add_ciphertexts failed!\n{}", e.meta.pretty_logs());
            }
        }
        call_idx += 1;
    }
}

fn initialize(
    svm: &mut LiteSVM,
    payer: &Keypair,
    params: &PublicParams,
    reward_lamports: u64,
    escrow_lamports: u64,
) -> Keypair {
    let sale = Keypair::new();
    let onchain_params: solana_verifier::PublicParams = params.into();

    let ix = Instruction {
        program_id: sell_vote_contract::ID,
        accounts: sell_vote_contract::accounts::Initialize {
            payer: payer.pubkey(),
            sale: sale.pubkey(),
            system_program: system_program::ID,
        }
        .to_account_metas(None),
        data: sell_vote_contract::instruction::Initialize {
            public_key: onchain_params.public_key,
            message: onchain_params.message,
            reward_lamports,
            escrow_lamports,
        }
        .data(),
    };

    let heap_ix = ComputeBudgetInstruction::request_heap_frame(MAX_HEAP_FRAME_BYTES);
    let msg = Message::new(&[heap_ix, ix], Some(&payer.pubkey()));
    let tx = Transaction::new(&[payer, &sale], msg, svm.latest_blockhash());
    svm.send_transaction(tx).expect("initialize should succeed");

    add_ciphertexts(svm, payer, &sale.pubkey(), &onchain_params.ciphertexts);

    sale
}

fn spent_nullifier_pda(sale: &Pubkey, nullifier: &[u8; 32]) -> Pubkey {
    Pubkey::find_program_address(
        &[b"nullifier", sale.as_ref(), nullifier.as_ref()],
        &sell_vote_contract::ID,
    )
    .0
}

fn sell(
    svm: &mut LiteSVM,
    sale: &Pubkey,
    seller: &Keypair,
    proof: solana_verifier::Proof,
) -> Result<litesvm::types::TransactionMetadata, litesvm::types::FailedTransactionMetadata> {
    let spent_nullifier = spent_nullifier_pda(sale, &proof.nullifier());

    let ix = Instruction {
        program_id: sell_vote_contract::ID,
        accounts: sell_vote_contract::accounts::Sell {
            sale: *sale,
            spent_nullifier,
            seller: seller.pubkey(),
            system_program: system_program::ID,
        }
        .to_account_metas(None),
        data: sell_vote_contract::instruction::Sell { proof }.data(),
    };

    let heap_ix = ComputeBudgetInstruction::request_heap_frame(MAX_HEAP_FRAME_BYTES);
    let cu_ix = ComputeBudgetInstruction::set_compute_unit_limit(MAX_COMPUTE_UNIT_LIMIT);
    let msg = Message::new(&[heap_ix, cu_ix, ix], Some(&seller.pubkey()));
    let tx = Transaction::new(&[seller], msg, svm.latest_blockhash());
    svm.send_transaction(tx)
}

#[test]
fn valid_proof_pays_reward_and_keeps_sale_open() {
    let (mut svm, payer) = setup();

    let (params, witness) = rand_witness(8);
    let reward_lamports = 1_000_000_000;
    let sale = initialize(
        &mut svm,
        &payer,
        &params,
        reward_lamports,
        10 * reward_lamports,
    );

    let seller = Keypair::new();
    svm.airdrop(&seller.pubkey(), 1_000_000_000).unwrap();
    let balance_before = svm.get_balance(&seller.pubkey()).unwrap();

    let proof = prove(&witness, &seller.pubkey().to_bytes()).expect("prove should succeed");
    let res = sell(&mut svm, &sale.pubkey(), &seller, (&proof).into());

    if let Err(meta) = &res {
        dbg!(meta);
        println!("{}", meta.meta.pretty_logs());
    }
    res.expect("sell should succeed");

    // The seller pays for their own `spent_nullifier` PDA's rent exemption
    // plus the tx fee, so their net gain is `reward_lamports` minus that.
    let spent_nullifier_rent = svm.minimum_balance_for_rent_exemption(8 + 32);
    let balance_after = svm.get_balance(&seller.pubkey()).unwrap();
    assert!(balance_after > balance_before + reward_lamports - spent_nullifier_rent - 10_000);
    assert!(svm.get_account(&sale.pubkey()).is_some());
}

#[test]
fn two_different_sellers_both_get_paid_from_the_same_sale() {
    let (mut svm, payer) = setup();

    // Two real slots (indices 0 and 1) among 8 ciphertexts, each provable by
    // a different seller, against the same fixed on-chain ciphertext list.
    let (params, witnesses) = rand_witnesses(8, &[0, 1]);
    let reward_lamports = 1_000_000_000;
    let sale = initialize(
        &mut svm,
        &payer,
        &params,
        reward_lamports,
        10 * reward_lamports,
    );

    for witness in witnesses {
        let seller = Keypair::new();
        svm.airdrop(&seller.pubkey(), 1_000_000_000).unwrap();
        let balance_before = svm.get_balance(&seller.pubkey()).unwrap();

        let proof = prove(&witness, &seller.pubkey().to_bytes()).expect("prove should succeed");
        sell(&mut svm, &sale.pubkey(), &seller, (&proof).into()).expect("sell should succeed");

        let spent_nullifier_rent = svm.minimum_balance_for_rent_exemption(8 + 32);
        let balance_after = svm.get_balance(&seller.pubkey()).unwrap();
        assert!(balance_after > balance_before + reward_lamports - spent_nullifier_rent - 10_000);
    }
}

#[test]
fn same_nullifier_cannot_be_paid_out_twice() {
    let (mut svm, payer) = setup();

    let (params, witness) = rand_witness(8);
    let reward_lamports = 1_000_000_000;
    let sale = initialize(
        &mut svm,
        &payer,
        &params,
        reward_lamports,
        10 * reward_lamports,
    );

    let seller = Keypair::new();
    svm.airdrop(&seller.pubkey(), 1_000_000_000).unwrap();
    let proof = prove(&witness, &seller.pubkey().to_bytes()).expect("prove should succeed");
    sell(&mut svm, &sale.pubkey(), &seller, (&proof).into()).expect("first sell should succeed");

    // Same witness (and therefore the same nullifier - the key image
    // r^-1*u), re-proved for a second seller. Even though the metadata and
    // the rest of the proof differ, the nullifier PDA already exists, so
    // this must be rejected.
    let other_seller = Keypair::new();
    svm.airdrop(&other_seller.pubkey(), 1_000_000_000).unwrap();
    let replay_proof =
        prove(&witness, &other_seller.pubkey().to_bytes()).expect("prove should succeed");
    let result = sell(
        &mut svm,
        &sale.pubkey(),
        &other_seller,
        (&replay_proof).into(),
    );

    assert!(result.is_err());
}

#[test]
fn proof_for_a_different_seller_is_rejected() {
    let (mut svm, payer) = setup();

    let (params, witness) = rand_witness(8);
    let sale = initialize(&mut svm, &payer, &params, 1_000_000_000, 1_000_000_000);

    let intended_seller = Keypair::new();
    let attacker = Keypair::new();
    svm.airdrop(&attacker.pubkey(), 1_000_000_000).unwrap();

    let proof =
        prove(&witness, &intended_seller.pubkey().to_bytes()).expect("prove should succeed");
    let result = sell(&mut svm, &sale.pubkey(), &attacker, (&proof).into());

    assert!(result.is_err());
}

#[test]
fn proof_against_the_wrong_sale_is_rejected() {
    let (mut svm, payer) = setup();

    let (params, _witness) = rand_witness(8);
    let (_other_params, other_witness) = rand_witness(8);
    let sale = initialize(&mut svm, &payer, &params, 1_000_000_000, 1_000_000_000);

    let seller = Keypair::new();
    svm.airdrop(&seller.pubkey(), 1_000_000_000).unwrap();

    // Proof is valid for `other_witness`'s params, not the params this sale
    // was initialized with.
    let proof = prove(&other_witness, &seller.pubkey().to_bytes()).expect("prove should succeed");
    let result = sell(&mut svm, &sale.pubkey(), &seller, (&proof).into());

    assert!(result.is_err());
}

#[test]
fn depleted_escrow_is_rejected() {
    let (mut svm, payer) = setup();

    let (params, witness) = rand_witness(8);
    let reward_lamports = 1_000_000_000;
    // Fund with less than one reward's worth.
    let sale = initialize(&mut svm, &payer, &params, reward_lamports, 1_000);

    let seller = Keypair::new();
    svm.airdrop(&seller.pubkey(), 1_000_000_000).unwrap();

    let proof = prove(&witness, &seller.pubkey().to_bytes()).expect("prove should succeed");
    let result = sell(&mut svm, &sale.pubkey(), &seller, (&proof).into());

    assert!(result.is_err());
}

#[test]
fn garbage_proof_is_rejected() {
    let (mut svm, payer) = setup();

    let (params, _witness) = rand_witness(8);
    let sale = initialize(&mut svm, &payer, &params, 1_000_000_000, 1_000_000_000);

    let seller = Keypair::new();
    svm.airdrop(&seller.pubkey(), 1_000_000_000).unwrap();

    let garbage = solana_verifier::Proof {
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

    let result = sell(&mut svm, &sale.pubkey(), &seller, garbage);

    assert!(result.is_err());
}

/// 1024 ciphertexts is far past what fits in a single `initialize`
/// transaction (~1232 bytes total caps that around 25) - this only works
/// because `initialize` no longer takes `ciphertexts` at all, and `sale`
/// helper builds the list up via `add_ciphertexts` in `CIPHERTEXTS_PER_TX`-
/// sized batches instead.
///
/// This only exercises pool-building, not `sell`. Triptych's proof is
/// O(log N) in `sale.ciphertexts.len()`, not O(N) like the old disjunctive
/// Sigma-protocol proof - but it's not *free* per digit: `X`/`Y` each hold
/// one full group element per digit, so proof size is still `~100 bytes *
/// log2(N)` plus a small constant. At `N = 1024` (`m = 10`) that's already
/// enough to blow the ~1232-byte transaction limit on its own. See
/// `sell_succeeds_well_past_the_old_disjunctive_proof_ceiling` for `sell`
/// actually succeeding at an `N` this proof format *can* fit, and
/// `report_costs` for the real byte/CU numbers behind this tradeoff.
#[test]
fn large_ciphertext_list_is_built_up_across_multiple_transactions() {
    let (mut svm, payer) = setup();

    let n = 1024;
    let (params, _witness) = rand_witness(n);
    assert!(
        n > CIPHERTEXTS_PER_TX,
        "test only proves something if this doesn't fit in one tx"
    );

    let sale = initialize(&mut svm, &payer, &params, 1_000_000_000, 1_000_000_000);

    assert_eq!(
        svm.get_account(&sale.pubkey()).unwrap().data.len(),
        VoteSale::space(n)
    );
}

/// The actual payoff of the Triptych port: a proof this small (`N = 32`,
/// `m = 5`) was never possible before - the old disjunctive Sigma-protocol
/// proof was O(N) and capped out around `N = 7-8` in a single transaction.
/// Checks the real Borsh-serialized instruction size against Solana's
/// wire limit directly, rather than just trusting that `litesvm` accepted
/// it (it doesn't enforce that limit the way a real cluster does).
#[test]
fn sell_succeeds_well_past_the_old_disjunctive_proof_ceiling() {
    let (mut svm, payer) = setup();

    let (params, witness) = rand_witness(32);
    let sale = initialize(&mut svm, &payer, &params, 1_000_000_000, 10_000_000_000);

    let seller = Keypair::new();
    svm.airdrop(&seller.pubkey(), 1_000_000_000).unwrap();
    let proof = prove(&witness, &seller.pubkey().to_bytes()).expect("prove should succeed");
    let onchain_proof: solana_verifier::Proof = (&proof).into();

    let ix_data = sell_vote_contract::instruction::Sell {
        proof: onchain_proof.clone(),
    }
    .data();
    // Leaves generous headroom for the rest of the transaction (account
    // keys, signature, message header, the heap-frame instruction) rather
    // than trying to account for every byte precisely.
    assert!(
        ix_data.len() + 300 <= PACKET_DATA_SIZE,
        "sell instruction data alone is {} bytes - too close to the {PACKET_DATA_SIZE}-byte limit \
         to leave room for the rest of the transaction",
        ix_data.len()
    );

    sell(&mut svm, &sale.pubkey(), &seller, onchain_proof).expect("sell should succeed");
}

/// Not a correctness check - prints what it actually costs to call this
/// program, run with
/// `cargo test -p sell-vote-contract --test sell report_costs -- --nocapture`.
#[test]
fn report_costs() {
    let (mut svm, payer) = setup();

    let (params, _witness) = rand_witness(1024);
    let reward_lamports = 1_000_000_000;

    let sale_kp = Keypair::new();
    let onchain_params: solana_verifier::PublicParams = (&params).into();
    let init_ix = Instruction {
        program_id: sell_vote_contract::ID,
        accounts: sell_vote_contract::accounts::Initialize {
            payer: payer.pubkey(),
            sale: sale_kp.pubkey(),
            system_program: system_program::ID,
        }
        .to_account_metas(None),
        data: sell_vote_contract::instruction::Initialize {
            public_key: onchain_params.public_key,
            message: onchain_params.message,
            reward_lamports,
            escrow_lamports: 10 * reward_lamports,
        }
        .data(),
    };
    let heap_ix = ComputeBudgetInstruction::request_heap_frame(MAX_HEAP_FRAME_BYTES);
    let msg = Message::new(&[heap_ix, init_ix], Some(&payer.pubkey()));
    let tx = Transaction::new(&[&payer, &sale_kp], msg, svm.latest_blockhash());
    let init_meta = svm
        .send_transaction(tx)
        .inspect_err(|err| eprintln!("{}", err.meta.pretty_logs()))
        .expect("initialize should succeed");

    let mut add_ciphertexts_cu = 0;
    let mut add_ciphertexts_calls = 0;
    for batch in onchain_params.ciphertexts.chunks(CIPHERTEXTS_PER_TX) {
        let heap_ix = ComputeBudgetInstruction::request_heap_frame(MAX_HEAP_FRAME_BYTES);
        let ix = Instruction {
            program_id: sell_vote_contract::ID,
            accounts: sell_vote_contract::accounts::AddCiphertexts {
                payer: payer.pubkey(),
                sale: sale_kp.pubkey(),
                system_program: system_program::ID,
            }
            .to_account_metas(None),
            data: sell_vote_contract::instruction::AddCiphertexts {
                ciphertexts: batch.to_vec(),
            }
            .data(),
        };
        let msg = Message::new(&[heap_ix, ix], Some(&payer.pubkey()));
        let tx = Transaction::new(&[&payer], msg, svm.latest_blockhash());
        let meta = svm
            .send_transaction(tx)
            .expect("add_ciphertexts should succeed");
        add_ciphertexts_cu += meta.compute_units_consumed;
        add_ciphertexts_calls += 1;
    }

    let sale_account_len = svm.get_account(&sale_kp.pubkey()).unwrap().data.len();
    let rent_exempt_lamports = svm.minimum_balance_for_rent_exemption(sale_account_len);

    // Report `sell`'s cost at a few dimensions, each against its own
    // freshly-initialized sale, to see how CU/byte cost actually grows
    // with N (m = log2(N)).
    eprintln!("account size (sale, N=1024): {sale_account_len} bytes");
    eprintln!("rent-exempt minimum for that size: {rent_exempt_lamports} lamports");
    eprintln!(
        "initialize:      {} CU, {} lamports tx fee",
        init_meta.compute_units_consumed, init_meta.fee
    );
    eprintln!("add_ciphertexts: {add_ciphertexts_calls} calls, {add_ciphertexts_cu} CU total");

    for n in [131_072] {
        let (small_params, witness) = rand_witness(n);
        let small_sale = initialize(
            &mut svm,
            &payer,
            &small_params,
            reward_lamports,
            10 * reward_lamports,
        );
        let seller = Keypair::new();
        svm.airdrop(&seller.pubkey(), 1_000_000_000).unwrap();
        let proof = prove(&witness, &seller.pubkey().to_bytes()).expect("prove should succeed");
        let onchain_proof: solana_verifier::Proof = (&proof).into();
        let ix_data_len = sell_vote_contract::instruction::Sell {
            proof: onchain_proof.clone(),
        }
        .data()
        .len();

        eprintln!("n: {}; size: {}", n, ix_data_len);

        match sell(&mut svm, &small_sale.pubkey(), &seller, onchain_proof) {
            Ok(sell_meta) => eprintln!(
                "sell (N={n}, m={}): {} CU, {} lamports tx fee, {ix_data_len} bytes of instruction data ({} of the {PACKET_DATA_SIZE}-byte packet limit)",
                n.trailing_zeros(),
                sell_meta.compute_units_consumed,
                sell_meta.fee,
                if ix_data_len <= PACKET_DATA_SIZE {
                    "within"
                } else {
                    "OVER"
                },
            ),
            Err(err) => eprintln!(
                "sell (N={n}, m={}): FAILED - {ix_data_len} bytes of instruction data ({} of the {PACKET_DATA_SIZE}-byte packet limit): {}",
                n.trailing_zeros(),
                if ix_data_len <= PACKET_DATA_SIZE {
                    "within"
                } else {
                    "OVER"
                },
                err.meta.pretty_logs(),
            ),
        }
    }
}
