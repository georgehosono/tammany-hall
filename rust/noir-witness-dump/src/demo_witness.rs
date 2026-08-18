//! A synthetic-but-real ballot-cast bundle: real ed25519 signatures and a
//! real ElGamal encryption end to end, standing in for "one real ballot
//! cast from the live system" -- there's no live bulletin board to pull an
//! actual one from at circuit-build time. Ported from `sell-vote`'s module
//! of the same name (see `git log` -- that crate, and the arkworks/Groth16
//! path it implemented, were removed once the Noir path covered the same
//! ground) -- this tool needs only the demo bundle itself, not
//! `keygen_only_witness` (that was purely for Groth16's proving-key
//! generation, meaningless for a transparent-setup proof system).

use votesecure::bulletins::{BallotCastContents, BulletinData};
use votesecure::cryptography::{
    BallotCryptogram, Context, CryptographyContext, ElectionKey, VSerializable,
    generate_signature_keypair, sign_data,
};
use votesecure::elections::{
    VoterAuthorization, VoterAuthorizationTimestamp, string_to_election_hash,
};
use votesecure::messages::{CastReqMsg, CastReqMsgData, SignedBallotMsg, SignedBallotMsgData};
use vs_cryptography::traits::groups::{CryptographicGroup, GroupScalar};

/// Total length of a real `BulletinData::ser()` blob (built from a
/// `BallotCastContents`) with production-format fields, per Stage 0
/// (`sell-vote/tests/stage0_offsets.rs`, before that crate's removal) --
/// matches `circuits/ballot_cast/src/main.nr`'s own `BLOB_LEN` global
/// exactly. Re-measured for VoteSecure v1.4's bulletin format (type-name
/// prefix + `VoterAuthorization`-wrapped ballot data) -- see that file's
/// `BLOB_LEN`/`V_B_OFFSET` globals, which must track this.
const BLOB_LEN: usize = 1320;

fn hex_hash(tag: u8) -> String {
    hex::encode([tag; 32])
}

/// Fixed, non-secret demo election parameters: the DBB's signing key and the
/// message/election-key group elements the Noir circuit bakes in as
/// compile-time constants (`election_pubkey`) or, for `message`, always
/// regenerates against (see `constants.nr`'s docs). Fixed rather than
/// randomly generated per run so every invocation of this tool agrees on
/// the same values.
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
/// values so every run agrees. `g_exp` keeps the message/election-key
/// derivation inside `votesecure`'s own group abstraction rather than
/// round-tripping through a hand-rolled encoding that would need to
/// exactly match `Element`'s own `ser`/`deser` format.
pub fn demo_election_params() -> ElectionParams {
    type Scalar = <CryptographyContext as Context>::Scalar;
    ElectionParams {
        dbb_verifying_key: demo_dbb_signing_key().verifying_key(),
        message: <CryptographyContext as Context>::G::g_exp(&Scalar::from(2u32)),
        election_pubkey: <CryptographyContext as Context>::G::g_exp(&Scalar::from(3u32)),
    }
}

pub struct DemoBundle {
    pub blob: [u8; BLOB_LEN],
    pub dbb_signature: ed25519_dalek::Signature,
    pub message_bytes: [u8; 32],
    pub election_pubkey_bytes: [u8; 32],
    pub w_bytes: [u8; 32],
}

pub fn build_demo_bundle(election: &ElectionParams) -> DemoBundle {
    let election_hash = string_to_election_hash("verify-test-election");
    let pseudonym = format!("session_{}", uuid::Uuid::new_v4());

    // `pk_a` only matters for the Naor-Yung well-formedness proof and `u_a`,
    // neither of which this circuit checks -- reusing `election_pubkey`
    // there too avoids needing a second, separately-meaningless throwaway
    // value.
    let election_pkey = ElectionKey {
        pk_b: election.election_pubkey,
        pk_a: election.election_pubkey,
    };
    let message = [election.message];
    let w = <<CryptographyContext as Context>::Scalar as GroupScalar>::random(
        &mut <CryptographyContext as Context>::get_rng(),
    );
    let ciphertext = election_pkey
        .encrypt_with_r(&message, &[w], b"verify-test-encryption-context")
        .unwrap();
    let ballot_cryptogram = BallotCryptogram {
        ballot_style: 1,
        ciphertext,
    };

    let (voter_sk, voter_vk) = generate_signature_keypair();

    // The EAS's signing key over the VoterAuthorization token is not
    // otherwise meaningful here -- like the ballot/cast-intent signing key,
    // it's freshly generated and thrown away; only the DBB's signature over
    // the final bulletin blob matters for the circuit.
    let (eas_signing_key, _eas_verifying_key) = generate_signature_keypair();
    let voter_authorization = VoterAuthorization::new(
        election_hash,
        pseudonym,
        1,
        voter_vk,
        &eas_signing_key,
        VoterAuthorizationTimestamp::Fixed(1_700_000_000u64),
    );

    let signed_ballot_data = SignedBallotMsgData {
        voter_authorization: voter_authorization.clone(),
        ballot_cryptogram,
    };
    let ballot = SignedBallotMsg {
        signature: sign_data(&signed_ballot_data.ser(), &voter_sk),
        data: signed_ballot_data,
    };

    let cast_intent_data = CastReqMsgData {
        election_hash,
        voter_authorization,
        ballot_tracker: hex_hash(0x11),
    };
    let cast_intent = CastReqMsg {
        signature: sign_data(&cast_intent_data.ser(), &voter_sk),
        data: cast_intent_data,
    };

    let cast_data = BulletinData {
        election_hash,
        contents: Box::new(BallotCastContents {
            ballot,
            cast_intent,
        }),
        timestamp: 1_700_000_000u64,
        previous_bb_msg_hash: hex_hash(0x22),
    };
    let blob_vec = cast_data.ser();
    assert_eq!(blob_vec.len(), BLOB_LEN);
    let blob: [u8; BLOB_LEN] = blob_vec.try_into().unwrap();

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
        message_bytes: election.message_bytes(),
        election_pubkey_bytes: election.election_pubkey_bytes(),
        w_bytes: w.ser().try_into().unwrap(),
    }
}
