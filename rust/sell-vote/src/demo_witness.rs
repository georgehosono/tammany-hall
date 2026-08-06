//! A synthetic-but-real ballot-cast bundle: real ed25519 signatures and a
//! real ElGamal encryption end to end, standing in for "one real ballot
//! cast from the live system" -- this demo has no live bulletin board to
//! pull an actual one from. Shared by the test suite (`MockProver` runs)
//! and `crate::prove` (which needs a real witness to produce a real
//! proof).

use vs_cryptography::traits::groups::{CryptographicGroup, GroupScalar};
use votesecure::bulletins::BallotCastBulletinData;
use votesecure::cryptography::{
    generate_signature_keypair, sign_data, BallotCryptogram, Context, CryptographyContext,
    ElectionKey, VSerializable,
};
use votesecure::elections::string_to_election_hash;
use votesecure::messages::{CastReqMsg, CastReqMsgData, SignedBallotMsg, SignedBallotMsgData};

pub fn hex_hash(tag: u8) -> String {
    hex::encode([tag; 32])
}

/// Fixed, non-secret demo election parameters: the DBB's signing key and the
/// message/election-key group elements that `sell_vote::deploy`
/// bakes as circuit *constants* (not witnesses). Fixed rather than randomly
/// generated per run specifically so `bin/gen_verifier` and
/// `bin/gen_calldata` -- separate processes, no shared state -- agree on the
/// same constants without any file-based handoff: `gen_verifier` bakes
/// these into the verifier contract, and a proof `gen_calldata` produces
/// only verifies against that contract if it signed/encrypted against these
/// exact same values.
#[derive(Clone)]
pub struct ElectionParams {
    /// Only the public key -- a real election's DBB signing key never
    /// leaves the real DBB service, so this stays verify-only to generalize
    /// beyond the demo bundle (which separately reconstructs the matching
    /// private key itself, see [`demo_dbb_signing_key`]).
    pub dbb_verifying_key: ed25519_dalek::VerifyingKey,
    pub message: <CryptographyContext as Context>::Element,
    pub election_pubkey: <CryptographyContext as Context>::Element,
}

impl ElectionParams {
    pub fn dbb_verifying_key_bytes(&self) -> [u8; 32] {
        self.dbb_verifying_key.to_bytes()
    }

    pub fn message_bytes(&self) -> [u8; 32] {
        self.message.ser().try_into().unwrap()
    }

    pub fn election_pubkey_bytes(&self) -> [u8; 32] {
        self.election_pubkey.ser().try_into().unwrap()
    }
}

/// The demo's fixed, non-secret DBB signing key. [`build_demo_bundle`] needs
/// the private half itself (to actually produce a signature), and so does
/// `services/src/main.rs`, which bootstraps its own (equally fixed, demo
/// non-secret) real DBB actor with this exact key -- everything else only
/// needs the public [`ElectionParams::dbb_verifying_key`], which
/// [`demo_election_params`] derives from this same fixed key so both stay
/// consistent without a shared struct field.
pub fn demo_dbb_signing_key() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[0x42; 32])
}

/// Not a real key-management story -- this demo has none -- just fixed
/// values so every run (and both binaries) agree. `g_exp` keeps the
/// message/election-key derivation inside `votesecure`'s own group
/// abstraction rather than round-tripping through a hand-rolled encoding
/// that would need to exactly match `Element`'s own `ser`/`deser` format.
pub fn demo_election_params() -> ElectionParams {
    type Scalar = <CryptographyContext as Context>::Scalar;
    ElectionParams {
        dbb_verifying_key: demo_dbb_signing_key().verifying_key(),
        message: <CryptographyContext as Context>::G::g_exp(&Scalar::from(2u32)),
        election_pubkey: <CryptographyContext as Context>::G::g_exp(&Scalar::from(3u32)),
    }
}

pub struct DemoBundle {
    pub blob: [u8; crate::cast_blob::BLOB_LEN],
    pub dbb_signature: ed25519_dalek::Signature,
    pub dbb_verifying_key: ed25519_dalek::VerifyingKey,
    pub message_bytes: [u8; 32],
    pub election_pubkey_bytes: [u8; 32],
    pub w_bytes: [u8; 32],
}

pub fn build_demo_bundle(election: &ElectionParams) -> DemoBundle {
    let election_hash = string_to_election_hash("verify-test-election");
    let pseudonym = format!("session_{}", uuid::Uuid::new_v4());

    // `pk_a` only matters for the Naor-Yung well-formedness proof and `u_a`,
    // neither of which this circuit checks (see cast_blob.rs's module docs
    // on why only `v_b` matters) -- reusing `election_pubkey` there too
    // avoids needing a second, separately-meaningless throwaway value.
    let election_pkey = ElectionKey { pk_b: election.election_pubkey, pk_a: election.election_pubkey };
    let message = [election.message];
    let w = <<CryptographyContext as Context>::Scalar as GroupScalar>::random(
        &mut <CryptographyContext as Context>::get_rng(),
    );
    let ciphertext = election_pkey
        .encrypt_with_r(&message, &[w], b"verify-test-encryption-context")
        .unwrap();
    let ballot_cryptogram = BallotCryptogram { ballot_style: 1, ciphertext };

    let (voter_sk, voter_vk) = generate_signature_keypair();
    let signed_ballot_data = SignedBallotMsgData {
        election_hash,
        voter_pseudonym: pseudonym.clone(),
        voter_verifying_key: voter_vk,
        ballot_style: 1,
        ballot_cryptogram,
    };
    let ballot = SignedBallotMsg {
        signature: sign_data(&signed_ballot_data.ser(), &voter_sk),
        data: signed_ballot_data,
    };

    let cast_intent_data = CastReqMsgData {
        election_hash,
        voter_pseudonym: pseudonym,
        voter_verifying_key: voter_vk,
        ballot_tracker: hex_hash(0x11),
    };
    let cast_intent = CastReqMsg {
        signature: sign_data(&cast_intent_data.ser(), &voter_sk),
        data: cast_intent_data,
    };

    let cast_data = BallotCastBulletinData {
        election_hash,
        timestamp: 1_700_000_000u64,
        ballot,
        cast_intent,
        previous_bb_msg_hash: hex_hash(0x22),
    };
    let blob_vec = cast_data.ser();
    assert_eq!(blob_vec.len(), crate::cast_blob::BLOB_LEN);
    let blob: [u8; crate::cast_blob::BLOB_LEN] = blob_vec.try_into().unwrap();

    let dbb_signing_key = demo_dbb_signing_key();
    assert_eq!(
        dbb_signing_key.verifying_key(),
        election.dbb_verifying_key,
        "build_demo_bundle only works with demo_election_params() -- it needs the matching private key"
    );
    let dbb_signature = sign_data(&blob, &dbb_signing_key);

    DemoBundle {
        blob,
        dbb_signature,
        dbb_verifying_key: election.dbb_verifying_key,
        message_bytes: election.message_bytes(),
        election_pubkey_bytes: election.election_pubkey_bytes(),
        w_bytes: w.ser().try_into().unwrap(),
    }
}

/// A `BallotCastWitness` whose baked-*constant* fields (verifying key,
/// message, election key) are the real, shared `ElectionParams` -- these
/// determine the verifying key and so must match whatever produced a
/// proof exactly -- and whose truly-*witnessed* fields (signature, blob,
/// randomizer) are inert filler: keygen only runs the circuit's
/// witness-generation code to learn its shape, it never checks constraint
/// satisfaction (that only happens at proving time), so these values are
/// irrelevant to the resulting verifying key. They still have to be bytes
/// the circuit's Rust-level decoding won't panic on, though (e.g. a
/// signature's `r` component must decode as a valid curve point) --
/// reusing already-valid points from `election` sidesteps needing to
/// construct new ones just for this.
pub fn keygen_only_witness(election: &ElectionParams) -> crate::arkworks_circuit::BallotCastWitness {
    let mut dbb_signature_bytes = [0u8; 64];
    dbb_signature_bytes[..32].copy_from_slice(&election.dbb_verifying_key_bytes());
    dbb_signature_bytes[32] = 1; // s = 1, a trivially valid scalar

    let mut blob = [0u8; crate::cast_blob::BLOB_LEN];
    blob[crate::cast_blob::V_B_OFFSET..crate::cast_blob::V_B_OFFSET + 32]
        .copy_from_slice(&election.election_pubkey_bytes());

    let mut w_bytes = [0u8; 32];
    w_bytes[0] = 1;

    crate::arkworks_circuit::BallotCastWitness {
        dbb_verifying_key_bytes: election.dbb_verifying_key_bytes(),
        dbb_signature_bytes,
        message_bytes: election.message_bytes(),
        election_pubkey_bytes: election.election_pubkey_bytes(),
        blob,
        w_bytes,
    }
}
