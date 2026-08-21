//! Exports the real VoteSecure library primitives needed to assemble a
//! synthetic-but-real ballot-cast bundle (real ed25519 signatures, a real
//! Ristretto ElGamal ciphertext) -- standing in for "one real ballot cast
//! from the live system," since there's no live bulletin board to pull an
//! actual one from at circuit-build time.
//!
//! Deliberately *not* one function that builds "the demo bundle": every
//! function here wraps exactly one real `votesecure`/`cryptography` library
//! call (keygen, encryption, signing, struct construction + its real
//! `.ser()`), returned as an opaque handle where the next step needs the
//! live value rather than bytes. Which values to use and what order to call
//! these in is a test-fixture decision, not a library one -- that decision
//! lives in `noir-prover/src/bin/gen_witness.ts`, the TypeScript caller of
//! this module (formerly `rust/noir-witness-dump`, a native Rust binary
//! duplicating this same `votesecure` dependency in its own crate; see
//! `git log` on this repo for that crate's removal).
//!
//! No live network/services dependency: like the code this replaces, this
//! only ever constructs values in-process, it never talks to `rust/services`.

use ark_ed25519::EdwardsAffine;
use votesecure::bulletins::{BallotCastContents, BulletinData};
use votesecure::cryptography::{
    BallotCheckKey, BallotCryptogram, Context, CryptographyContext, ElectionKey, ElectionKeyPair,
    SigningKey, VDeserializable, VSerializable, VerifyingKey, encode_ballot, encrypt_ballot,
    generate_signature_keypair, pk_context, sign_data,
};
use votesecure::elections::{
    Ballot, ElectionHash, VoterAuthorization, VoterAuthorizationTimestamp, string_to_election_hash,
};
use votesecure::messages::{CastReqMsg, CastReqMsgData, SignedBallotMsg, SignedBallotMsgData};
use vs_cryptography::traits::groups::CryptographicGroup;
use wasm_bindgen::prelude::*;

use crate::candidate_message::ristretto_decode;
use crate::noir_bridge::{edwards_decode, fq_limbs, limbs_120, scalar_hex};

fn bytes32(bytes: &[u8], what: &str) -> Result<[u8; 32], JsError> {
    bytes.try_into().map_err(|_| {
        JsError::new(&format!(
            "{what} must be exactly 32 bytes, got {}",
            bytes.len()
        ))
    })
}

// ---- Election hash -------------------------------------------------------

/// Opaque handle around a real [`ElectionHash`] -- avoids every call site
/// below having to parse raw bytes back into the hash's actual (crate-
/// internal) representation.
#[wasm_bindgen]
pub struct ElectionHashHandle(pub(crate) ElectionHash);

/// Wraps `votesecure`'s own `string_to_election_hash` -- the same function
/// real election configuration uses to derive an `ElectionHash` from its
/// human-readable name.
#[wasm_bindgen]
pub fn election_hash_from_string(name: &str) -> ElectionHashHandle {
    ElectionHashHandle(string_to_election_hash(name))
}

// ---- Ed25519 signing keys ------------------------------------------------

#[wasm_bindgen]
pub struct SigningKeypairHandle {
    pub(crate) signing_key: SigningKey,
    verifying_key: VerifyingKey,
}

#[wasm_bindgen]
impl SigningKeypairHandle {
    #[wasm_bindgen(getter)]
    pub fn verifying_key_bytes(&self) -> Vec<u8> {
        self.verifying_key.to_bytes().to_vec()
    }
}

/// Wraps `votesecure::cryptography::generate_signature_keypair` -- a fresh,
/// randomly generated keypair.
#[wasm_bindgen]
pub fn generate_signing_keypair() -> SigningKeypairHandle {
    let (signing_key, verifying_key) = generate_signature_keypair();
    SigningKeypairHandle {
        signing_key,
        verifying_key,
    }
}

/// Rebuilds a keypair from a fixed 32-byte seed -- only for reproducing a
/// *known* key (e.g. matching `rust/services`' configured
/// `dbb_signing_key_hex`), never for anything meant to stay secret.
/// `votesecure::cryptography::SigningKey` is `ed25519_dalek::SigningKey`
/// exactly (see that type alias's definition), so its own `from_bytes`
/// constructor is what this calls.
#[wasm_bindgen]
pub fn signing_keypair_from_seed(seed: &[u8]) -> Result<SigningKeypairHandle, JsError> {
    let signing_key = SigningKey::from_bytes(&bytes32(seed, "seed")?);
    let verifying_key = signing_key.verifying_key();
    Ok(SigningKeypairHandle {
        signing_key,
        verifying_key,
    })
}

/// Wraps `votesecure::cryptography::sign_data`.
#[wasm_bindgen]
pub fn sign(data: &[u8], signing_key: &SigningKeypairHandle) -> Vec<u8> {
    sign_data(data, &signing_key.signing_key)
        .to_bytes()
        .to_vec()
}

// ---- Election (ElGamal/Naor-Yung) encryption key -------------------------

#[wasm_bindgen]
pub struct ElectionPublicKeyHandle(pub(crate) ElectionKey);

#[wasm_bindgen]
impl ElectionPublicKeyHandle {
    /// `pk_b` -- the half of this Naor-Yung key the `ballot_cast` circuit's
    /// simple ElGamal relation actually checks (`v_b = message * pk_b^r`,
    /// read out of the blob at `V_B_OFFSET`; see `main.nr`). `pk_a` only
    /// matters for the Naor-Yung well-formedness proof, which the circuit
    /// doesn't check, so it never needs to leave this handle.
    #[wasm_bindgen(getter)]
    pub fn pk_b_bytes(&self) -> Vec<u8> {
        self.0.pk_b.ser()
    }
}

/// Replicates `rust/services/src/config.rs::load()`'s derivation of the
/// election's public encryption key from its configured Naor-Yung secret
/// scalar (`sk_b`, `election_secret_scalar_hex` in
/// `rust/services/config/election.json`) -- **not** a fresh random keypair.
/// Matching the live `rust/services` deployment's key here isn't strictly
/// required anymore (`election_pubkey` is a `main.nr` public input, not a
/// compile-time circuit constant -- see `relation.nr`'s docs, and
/// `BallotPayoutHonk.sol`'s for the on-chain check that replaced it), but
/// doing so anyway keeps this demo bundle representative of a ballot the
/// live app would actually produce.
#[wasm_bindgen]
pub fn derive_election_public_key(
    secret_scalar: &[u8],
    election_hash: &ElectionHashHandle,
) -> Result<ElectionPublicKeyHandle, JsError> {
    let sk_b = <CryptographyContext as Context>::Scalar::deser(secret_scalar)
        .map_err(|e| JsError::new(&format!("secret_scalar: {e:?}")))?;
    let pk_b = <CryptographyContext as Context>::G::g_exp(&sk_b);
    let eg_keypair = BallotCheckKey::new(sk_b, pk_b);
    let pkey = ElectionKeyPair::augment(&eg_keypair, &pk_context(&election_hash.0))
        .map_err(|e| JsError::new(&format!("deriving election pk_a: {e:?}")))?
        .pkey;
    Ok(ElectionPublicKeyHandle(pkey))
}

// ---- Ballots and ballot encryption ---------------------------------------

#[wasm_bindgen]
pub struct BallotHandle(pub(crate) Ballot);

/// Wraps `votesecure::elections::Ballot::test_ballot` -- the library's own
/// deterministic (same seed -> same ballot) test-ballot constructor.
#[wasm_bindgen]
pub fn test_ballot(seed: u64) -> BallotHandle {
    BallotHandle(Ballot::test_ballot(seed))
}

/// The plaintext `message` group element a ballot encodes to, before
/// encryption -- the Noir circuit's `message_x`/`message_y` public input.
/// Wraps `votesecure::cryptography::encode_ballot`, the same function
/// `candidate_message.rs`'s `candidate_message_point` calls for real
/// candidate selections.
#[wasm_bindgen]
pub fn encode_ballot_message(ballot: &BallotHandle) -> Result<Vec<u8>, JsError> {
    let elements = encode_ballot(&ballot.0).map_err(|e| JsError::new(&e))?;
    Ok(elements[0].ser())
}

#[wasm_bindgen]
pub struct EncryptedBallotHandle {
    pub(crate) ballot_cryptogram: BallotCryptogram,
    randomizer_bytes: Vec<u8>,
}

#[wasm_bindgen]
impl EncryptedBallotHandle {
    /// The ballot randomizer ElGamal encryption used -- the one genuinely
    /// secret value in the `ballot_cast` relation, and the Noir circuit's
    /// `w` witness input.
    #[wasm_bindgen(getter)]
    pub fn randomizer_bytes(&self) -> Vec<u8> {
        self.randomizer_bytes.clone()
    }
}

/// Wraps `votesecure::cryptography::encrypt_ballot` -- real ElGamal
/// encryption under a real keypair, with a real freshly generated
/// randomizer (returned via `EncryptedBallotHandle::randomizer_bytes`).
#[wasm_bindgen]
pub fn encrypt_ballot_js(
    ballot: &BallotHandle,
    election_public_key: &ElectionPublicKeyHandle,
    election_hash: &ElectionHashHandle,
    voter_pseudonym: &str,
) -> Result<EncryptedBallotHandle, JsError> {
    let (ballot_cryptogram, randomizers) = encrypt_ballot(
        ballot.0.clone(),
        &election_public_key.0,
        &election_hash.0,
        &voter_pseudonym.to_string(),
    )
    .map_err(|e| JsError::new(&e))?;
    let randomizer_bytes = randomizers.randomizers[0].ser();
    Ok(EncryptedBallotHandle {
        ballot_cryptogram,
        randomizer_bytes,
    })
}

// ---- Voter authorization, ballot signing, and the final bulletin blob ----

#[wasm_bindgen]
pub struct VoterAuthorizationHandle(pub(crate) VoterAuthorization);

/// Wraps `votesecure::elections::VoterAuthorization::new` -- constructs and
/// signs (with `eas_signing_key`) a real `VoterAuthorization`.
#[wasm_bindgen]
pub fn build_voter_authorization(
    election_hash: &ElectionHashHandle,
    voter_pseudonym: &str,
    ballot_style: u16,
    voter_verifying_key: &[u8],
    eas_signing_key: &SigningKeypairHandle,
    timestamp: u64,
) -> Result<VoterAuthorizationHandle, JsError> {
    let voter_verifying_key =
        VerifyingKey::from_bytes(&bytes32(voter_verifying_key, "voter_verifying_key")?)
            .map_err(|e| JsError::new(&e.to_string()))?;
    Ok(VoterAuthorizationHandle(VoterAuthorization::new(
        election_hash.0,
        voter_pseudonym.to_string(),
        ballot_style,
        voter_verifying_key,
        &eas_signing_key.signing_key,
        VoterAuthorizationTimestamp::Fixed(timestamp),
    )))
}

#[wasm_bindgen]
pub struct SignedBallotHandle(pub(crate) SignedBallotMsg);

/// Builds and signs a real `SignedBallotMsg` -- `sign_data` over the real
/// `SignedBallotMsgData::ser()`, exactly as the voting application does when
/// submitting a ballot.
#[wasm_bindgen]
pub fn sign_signed_ballot(
    voter_authorization: &VoterAuthorizationHandle,
    encrypted_ballot: &EncryptedBallotHandle,
    voter_signing_key: &SigningKeypairHandle,
) -> SignedBallotHandle {
    let data = SignedBallotMsgData {
        voter_authorization: voter_authorization.0.clone(),
        ballot_cryptogram: encrypted_ballot.ballot_cryptogram.clone(),
    };
    let signature = sign_data(&data.ser(), &voter_signing_key.signing_key);
    SignedBallotHandle(SignedBallotMsg { data, signature })
}

#[wasm_bindgen]
pub struct CastReqHandle(pub(crate) CastReqMsg);

/// Builds and signs a real `CastReqMsg`.
#[wasm_bindgen]
pub fn sign_cast_req(
    election_hash: &ElectionHashHandle,
    voter_authorization: &VoterAuthorizationHandle,
    ballot_tracker: &str,
    voter_signing_key: &SigningKeypairHandle,
) -> CastReqHandle {
    let data = CastReqMsgData {
        election_hash: election_hash.0,
        voter_authorization: voter_authorization.0.clone(),
        ballot_tracker: ballot_tracker.to_string(),
    };
    let signature = sign_data(&data.ser(), &voter_signing_key.signing_key);
    CastReqHandle(CastReqMsg { data, signature })
}

/// Builds the real `BulletinData::ser()` bytes for a `BallotCast` bulletin
/// -- the exact blob the DBB signs, and the Noir circuit's `blob` witness
/// input. Signing it (with the DBB's key) is a separate `sign` call: the DBB
/// signature is over these bytes, not part of them.
#[wasm_bindgen]
pub fn build_ballot_cast_blob(
    election_hash: &ElectionHashHandle,
    signed_ballot: &SignedBallotHandle,
    cast_intent: &CastReqHandle,
    timestamp: u64,
    previous_bb_msg_hash: &str,
) -> Vec<u8> {
    let data = BulletinData {
        election_hash: election_hash.0,
        contents: Box::new(BallotCastContents {
            ballot: signed_ballot.0.clone(),
            cast_intent: cast_intent.0.clone(),
        }),
        timestamp,
        previous_bb_msg_hash: previous_bb_msg_hash.to_string(),
    };
    data.ser()
}

// ---- Noir-shaped point/scalar formatting ---------------------------------
//
// Thin exports of the same decode/limb helpers `noir_bridge.rs` and
// `candidate_message.rs` already use for real cast ballots -- reused here
// rather than duplicated (`rust/noir-witness-dump/src/decode.rs`, deleted
// alongside that crate, used to carry a second, ark-based copy of exactly
// this Edwards/Ristretto decode math).

/// The Noir circuit's 3x120-bit `noir-bignum` limb pair for one curve point.
#[wasm_bindgen]
pub struct PointLimbs {
    x: Vec<String>,
    y: Vec<String>,
}

#[wasm_bindgen]
impl PointLimbs {
    #[wasm_bindgen(getter)]
    pub fn x(&self) -> Vec<String> {
        self.x.clone()
    }
    #[wasm_bindgen(getter)]
    pub fn y(&self) -> Vec<String> {
        self.y.clone()
    }
}

fn point_limbs(point: EdwardsAffine) -> PointLimbs {
    let EdwardsAffine { x, y } = point;
    PointLimbs {
        x: fq_limbs(x).to_vec(),
        y: fq_limbs(y).to_vec(),
    }
}

/// RFC 8032 Edwards point decode, formatted as Noir limbs.
#[wasm_bindgen]
pub fn edwards_point_limbs(bytes: &[u8]) -> Result<PointLimbs, JsError> {
    Ok(point_limbs(edwards_decode(bytes32(bytes, "point")?)))
}

/// Ristretto255 point decode, formatted as Noir limbs.
#[wasm_bindgen]
pub fn ristretto_point_limbs(bytes: &[u8]) -> Result<PointLimbs, JsError> {
    Ok(point_limbs(ristretto_decode(bytes32(bytes, "point")?)))
}

/// RFC 8032's little-endian scalar encoding, as the big-endian `0x`-hex
/// string Noir's `Field` literals expect (an ed25519 signature's `s`, e.g.).
#[wasm_bindgen]
pub fn scalar_field_hex(bytes: &[u8]) -> Result<String, JsError> {
    Ok(scalar_hex(&bytes32(bytes, "scalar")?))
}

/// `noir-bignum`'s 3x120-bit limb layout for an arbitrary little-endian
/// byte string (a ballot randomizer scalar, e.g. -- unlike
/// `edwards_point_limbs`/`ristretto_point_limbs`, not a curve point decode).
#[wasm_bindgen]
pub fn scalar_limbs_120(bytes: &[u8]) -> Vec<String> {
    limbs_120(bytes).to_vec()
}
