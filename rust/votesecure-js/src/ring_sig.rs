//! LSAG (Linkable Spontaneous Anonymous Group) ring signatures over Ristretto255.
//!
//! Implements Phases 1–2 of the ring-proof plan: sign and verify entirely in
//! the voter's browser via WASM.  The ballot randomizer `r_s` never leaves
//! the browser.
//!
//! # Ring equations (one pass per member i)
//!
//! ```text
//! L_i = g^{s_i}            · u_b_i^{c_i}   // DL of u_b_s w.r.t. g
//! R_i = pk_election^{s_i}  · w_i^{c_i}     // ballot decrypts to M_X
//! T_i = H_p(u_b_i)^{s_i}  · I^{c_i}       // I = r_s · H_p(u_b_s)
//! c_{i+1} = H(ring ‖ I ‖ M_X ‖ L_i ‖ R_i ‖ T_i)
//! ```
//!
//! Signing sets `s_s = k − r_s · c_s` so the chain closes: `c_0 = c_n`.

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use common::election::Election;
use cryptography::traits::groups::{GroupElement, GroupScalar};
use curve25519_dalek::{Scalar as DalekScalar, ristretto::RistrettoPoint};
use sha3::{Digest, Sha3_512};
use votesecure::cryptography::{
    BallotCryptogram, Context, CryptographyContext, Randomizer, SelectionElement, VDeserializable,
    VSerializable, encode_ballot,
};
use wasm_bindgen::{JsError, prelude::wasm_bindgen};

// ── byte-level codec ──────────────────────────────────────────────────────────

fn el_from_b64(s: &str) -> Result<SelectionElement, JsError> {
    let bytes = B64.decode(s).map_err(|e| JsError::new(&e.to_string()))?;
    SelectionElement::deser(&bytes).map_err(|e| JsError::new(&e.to_string()))
}

fn sc_from_b64(s: &str) -> Result<Randomizer, JsError> {
    let bytes = B64.decode(s).map_err(|e| JsError::new(&e.to_string()))?;
    Randomizer::deser(&bytes).map_err(|e| JsError::new(&e.to_string()))
}

fn el_to_b64(el: &SelectionElement) -> String {
    B64.encode(el.ser())
}

fn sc_to_b64(sc: &Randomizer) -> String {
    B64.encode(sc.ser())
}

// ── cryptographic helpers ─────────────────────────────────────────────────────

/// H_p(u) — hash a Ristretto point to another point using SHA3-512 +
/// Elligator (Ristretto's `from_hash`).  Domain tag: `"lsag_h2p_v1"`.
fn hash_to_point(u: &SelectionElement) -> Result<SelectionElement, JsError> {
    let mut hasher = Sha3_512::new();
    Digest::update(&mut hasher, b"lsag_h2p_v1");
    Digest::update(&mut hasher, u.ser());
    let point = RistrettoPoint::from_hash(hasher);
    let bytes = point.compress().to_bytes();
    SelectionElement::deser(&bytes).map_err(|e| JsError::new(&e.to_string()))
}

/// Compute one Fiat-Shamir challenge:
///   `c = H("lsag_challenge_v1" ‖ ring_bytes ‖ I ‖ M_X ‖ L ‖ R ‖ T)`
fn ring_challenge(
    ring_bytes: &[u8],
    key_image: &SelectionElement,
    m_x: &SelectionElement,
    l: &SelectionElement,
    r: &SelectionElement,
    t: &SelectionElement,
) -> Result<Randomizer, JsError> {
    let mut hasher = Sha3_512::new();
    Digest::update(&mut hasher, b"lsag_challenge_v1");
    Digest::update(&mut hasher, ring_bytes);
    Digest::update(&mut hasher, key_image.ser());
    Digest::update(&mut hasher, m_x.ser());
    Digest::update(&mut hasher, l.ser());
    Digest::update(&mut hasher, r.ser());
    Digest::update(&mut hasher, t.ser());
    let scalar = DalekScalar::from_hash(hasher);
    Randomizer::deser(&scalar.to_bytes()).map_err(|e| JsError::new(&e.to_string()))
}

// ── proof JSON ────────────────────────────────────────────────────────────────

#[derive(serde::Serialize, serde::Deserialize)]
struct LsagProofJson {
    /// c_0: base64-encoded Randomizer (32 bytes)
    c0: String,
    /// s_i values (one per ring member), base64-encoded Randomizers
    s: Vec<String>,
    /// Key image I = r_s · H_p(u_b_s), base64-encoded SelectionElement
    key_image: String,
}

// ── WASM: election helpers ────────────────────────────────────────────────────

/// Deserialise the JSON response from `/authority/election` into a WASM
/// `Election` object that can be passed to the other ring-sig helpers.
#[wasm_bindgen]
pub fn parse_election_from_json(json: &str) -> Result<Election, JsError> {
    serde_json::from_str(json).map_err(|e| JsError::new(&e.to_string()))
}

// ── WASM: ballot helpers ──────────────────────────────────────────────────────

/// Parse a base64-serialised `BallotCryptogram` and return a JSON object
/// `{"u_b":"<b64>","v_b":"<b64>"}` with the ElGamal components.
#[wasm_bindgen]
pub fn parse_ballot_ciphertext_components(ciphertext_b64: &str) -> Result<String, JsError> {
    let bytes = B64
        .decode(ciphertext_b64)
        .map_err(|e| JsError::new(&e.to_string()))?;
    let cryptogram = BallotCryptogram::deser(&bytes).map_err(|e| JsError::new(&e.to_string()))?;
    // BALLOT_CIPHERTEXT_WIDTH == 1
    let u_b = el_to_b64(&cryptogram.ciphertext.u_b[0]);
    let v_b = el_to_b64(&cryptogram.ciphertext.v_b[0]);
    serde_json::to_string(&serde_json::json!({ "u_b": u_b, "v_b": v_b }))
        .map_err(|e| JsError::new(&e.to_string()))
}

/// Encode the ballot for `candidate_id` into the group element `M_X`.
///
/// Returns base64-encoded `SelectionElement` (32 bytes compressed point).
#[wasm_bindgen]
pub fn compute_candidate_element(
    election: &Election,
    candidate_id: &str,
) -> Result<String, JsError> {
    let ballot = election
        .candidate_id_to_ballot(candidate_id)
        .map_err(|e| JsError::new(&e))?;
    let elements = encode_ballot(&ballot).map_err(|e| JsError::new(&e))?;
    Ok(el_to_b64(&elements[0]))
}

/// Compute `w_i = v_b_i · M_X⁻¹` — strips the claimed message from the
/// ciphertext so the ring equations are message-independent.
///
/// Both inputs and the return value are base64-encoded `SelectionElement`s.
#[wasm_bindgen]
pub fn compute_ring_w(v_b_b64: &str, m_x_b64: &str) -> Result<String, JsError> {
    let v_b = el_from_b64(v_b_b64)?;
    let m_x = el_from_b64(m_x_b64)?;
    Ok(el_to_b64(&v_b.mul(&m_x.inv())))
}

/// Compute the key image `I = r_s · H_p(u_b_s)`.
///
/// * `randomizer_b64` — 32-byte little-endian scalar (voter's ElGamal
///   randomizer `r_s`), base64-encoded.
/// * `u_b_s_b64`      — compressed Ristretto point, base64-encoded.
///
/// Returns base64-encoded `SelectionElement`.
#[wasm_bindgen]
pub fn compute_key_image(randomizer_b64: &str, u_b_s_b64: &str) -> Result<String, JsError> {
    let r_s = sc_from_b64(randomizer_b64)?;
    let u_b_s = el_from_b64(u_b_s_b64)?;
    let h = hash_to_point(&u_b_s)?;
    Ok(el_to_b64(&h.exp(&r_s)))
}

/// Return the ElGamal primary public key `pk_b` from the election key as
/// base64 — this is the `election_pk` used in the ring equations.
#[wasm_bindgen]
pub fn get_election_pk(election: &Election) -> String {
    el_to_b64(&election.election_public_key.pk_b)
}

// ── LSAG sign ─────────────────────────────────────────────────────────────────

/// Produce an LSAG ring signature.
///
/// * `randomizer_b64`  — voter's scalar `r_s` (base64, 32 bytes LE)
/// * `signer_index`    — 0-based index of the real voter in the ring
/// * `ring_ub_json`    — JSON array of base64 `u_b_i` points
/// * `ring_w_json`     — JSON array of base64 `w_i` points
/// * `key_image_b64`   — precomputed `I` (base64, 32 bytes)
/// * `election_pk_b64` — `pk_b` from the election key (base64, 32 bytes)
/// * `m_x_b64`         — encoded candidate element `M_X` (base64, 32 bytes)
///
/// Returns a JSON string representing the `LsagProofJson`.
#[wasm_bindgen]
pub fn lsag_sign(
    randomizer_b64: &str,
    signer_index: usize,
    ring_ub_json: &str,
    ring_w_json: &str,
    key_image_b64: &str,
    election_pk_b64: &str,
    m_x_b64: &str,
) -> Result<String, JsError> {
    let r_s = sc_from_b64(randomizer_b64)?;
    let ring_ub: Vec<String> =
        serde_json::from_str(ring_ub_json).map_err(|e| JsError::new(&e.to_string()))?;
    let ring_w: Vec<String> =
        serde_json::from_str(ring_w_json).map_err(|e| JsError::new(&e.to_string()))?;
    let n = ring_ub.len();
    if n != ring_w.len() {
        return Err(JsError::new("ring_ub and ring_w must have the same length"));
    }
    if n == 0 {
        return Err(JsError::new("ring must be non-empty"));
    }
    if signer_index >= n {
        return Err(JsError::new("signer_index out of range"));
    }

    let key_image = el_from_b64(key_image_b64)?;
    let election_pk = el_from_b64(election_pk_b64)?;
    let m_x = el_from_b64(m_x_b64)?;
    let g = <CryptographyContext as Context>::generator();

    let ring_u: Vec<SelectionElement> = ring_ub
        .iter()
        .map(|s| el_from_b64(s))
        .collect::<Result<_, _>>()?;
    let ring_w_els: Vec<SelectionElement> = ring_w
        .iter()
        .map(|s| el_from_b64(s))
        .collect::<Result<_, _>>()?;

    // Build ring_bytes — committed to in every challenge hash.
    let mut ring_bytes = Vec::new();
    for i in 0..n {
        ring_bytes.extend_from_slice(&ring_u[i].ser());
        ring_bytes.extend_from_slice(&ring_w_els[i].ser());
    }

    // Random scalars for non-signers; the signer slot is overwritten below.
    let mut s_vals: Vec<Randomizer> = (0..n)
        .map(|_| <CryptographyContext as Context>::random_scalar())
        .collect();

    // Signer's nonce k.
    let k = <CryptographyContext as Context>::random_scalar();

    // Signer's L_s, R_s, T_s computed from nonce.
    let h_s = hash_to_point(&ring_u[signer_index])?;
    let l_s = g.exp(&k);
    let r_s_pt = election_pk.exp(&k);
    let t_s = h_s.exp(&k);

    // Start challenge chain at (signer_index + 1) % n.
    let mut challenges = vec![Randomizer::zero(); n];
    let next_idx = (signer_index + 1) % n;
    challenges[next_idx] = ring_challenge(&ring_bytes, &key_image, &m_x, &l_s, &r_s_pt, &t_s)?;

    // Propagate around the ring until we reach signer_index again.
    let mut idx = next_idx;
    while idx != signer_index {
        let u_i = &ring_u[idx];
        let w_i = &ring_w_els[idx];
        let h_i = hash_to_point(u_i)?;
        let c_i = challenges[idx];

        let l_i = g.exp(&s_vals[idx]).mul(&u_i.exp(&c_i));
        let r_i = election_pk.exp(&s_vals[idx]).mul(&w_i.exp(&c_i));
        let t_i = h_i.exp(&s_vals[idx]).mul(&key_image.exp(&c_i));

        let next = (idx + 1) % n;
        challenges[next] = ring_challenge(&ring_bytes, &key_image, &m_x, &l_i, &r_i, &t_i)?;
        idx = next;
    }

    // Close the ring: s_s = k − r_s · c_s  (mod q).
    s_vals[signer_index] = k.sub(&r_s.mul(&challenges[signer_index]));

    let proof = LsagProofJson {
        c0: sc_to_b64(&challenges[0]),
        s: s_vals.iter().map(sc_to_b64).collect(),
        key_image: el_to_b64(&key_image),
    };
    serde_json::to_string(&proof).map_err(|e| JsError::new(&e.to_string()))
}

// ── LSAG verify ───────────────────────────────────────────────────────────────

/// Verify an LSAG ring signature.
///
/// Returns `true` iff the proof is valid (challenge chain closes: `c_n = c_0`).
#[wasm_bindgen]
pub fn lsag_verify(
    proof_json: &str,
    ring_ub_json: &str,
    ring_w_json: &str,
    election_pk_b64: &str,
    m_x_b64: &str,
) -> Result<bool, JsError> {
    let proof: LsagProofJson =
        serde_json::from_str(proof_json).map_err(|e| JsError::new(&e.to_string()))?;
    let ring_ub: Vec<String> =
        serde_json::from_str(ring_ub_json).map_err(|e| JsError::new(&e.to_string()))?;
    let ring_w: Vec<String> =
        serde_json::from_str(ring_w_json).map_err(|e| JsError::new(&e.to_string()))?;
    let n = ring_ub.len();
    if n == 0 || n != ring_w.len() || n != proof.s.len() {
        return Ok(false);
    }

    let election_pk = el_from_b64(election_pk_b64)?;
    let m_x = el_from_b64(m_x_b64)?;
    let key_image = el_from_b64(&proof.key_image)?;
    let g = <CryptographyContext as Context>::generator();

    let ring_u: Vec<SelectionElement> = ring_ub
        .iter()
        .map(|s| el_from_b64(s))
        .collect::<Result<_, _>>()?;
    let ring_w_els: Vec<SelectionElement> = ring_w
        .iter()
        .map(|s| el_from_b64(s))
        .collect::<Result<_, _>>()?;
    let s_vals: Vec<Randomizer> = proof
        .s
        .iter()
        .map(|s| sc_from_b64(s))
        .collect::<Result<_, _>>()?;

    let mut ring_bytes = Vec::new();
    for i in 0..n {
        ring_bytes.extend_from_slice(&ring_u[i].ser());
        ring_bytes.extend_from_slice(&ring_w_els[i].ser());
    }

    let mut c = sc_from_b64(&proof.c0)?;
    for i in 0..n {
        let h_i = hash_to_point(&ring_u[i])?;
        let s_i = s_vals[i];
        let l_i = g.exp(&s_i).mul(&ring_u[i].exp(&c));
        let r_i = election_pk.exp(&s_i).mul(&ring_w_els[i].exp(&c));
        let t_i = h_i.exp(&s_i).mul(&key_image.exp(&c));
        c = ring_challenge(&ring_bytes, &key_image, &m_x, &l_i, &r_i, &t_i)?;
    }

    Ok(c.equals(&sc_from_b64(&proof.c0)?))
}

// ── tests ─────────────────────────────────────────────────────────────────────
#[cfg(test)]
mod tests {
    use super::*;

    // Minimal smoke test: sign then verify with a ring of 3 members.
    // Because we are not in a browser, RistrettoCtx::random_scalar() works fine.
    #[test]
    fn sign_verify_round_trip() {
        use cryptography::traits::groups::GroupElement;
        use votesecure::cryptography::{Context, CryptographyContext};

        let n = 3usize;
        let election_pk = <CryptographyContext as Context>::random_element();
        let m_x = <CryptographyContext as Context>::random_element();

        // Generate n fake ring members (all with the same structure)
        let randomizers: Vec<_> = (0..n)
            .map(|_| <CryptographyContext as Context>::random_scalar())
            .collect();
        let g = <CryptographyContext as Context>::generator();

        let u_bs: Vec<_> = randomizers.iter().map(|r| g.exp(r)).collect();
        let v_bs: Vec<_> = randomizers
            .iter()
            .map(|r| election_pk.exp(r).mul(&m_x))
            .collect();
        let w_is: Vec<_> = v_bs.iter().map(|v| v.mul(&m_x.inv())).collect();

        let signer = 1usize;
        let r_s = &randomizers[signer];
        let u_b_s = &u_bs[signer];

        let key_image = hash_to_point(u_b_s).expect("hash_to_point").exp(r_s);

        let ring_ub_json =
            serde_json::to_string(&u_bs.iter().map(|e| el_to_b64(e)).collect::<Vec<_>>()).unwrap();
        let ring_w_json =
            serde_json::to_string(&w_is.iter().map(|e| el_to_b64(e)).collect::<Vec<_>>()).unwrap();
        let key_image_b64 = el_to_b64(&key_image);
        let election_pk_b64 = el_to_b64(&election_pk);
        let m_x_b64 = el_to_b64(&m_x);
        let randomizer_b64 = sc_to_b64(r_s);

        let proof_json = lsag_sign(
            &randomizer_b64,
            signer,
            &ring_ub_json,
            &ring_w_json,
            &key_image_b64,
            &election_pk_b64,
            &m_x_b64,
        )
        .expect("lsag_sign");

        let valid = lsag_verify(
            &proof_json,
            &ring_ub_json,
            &ring_w_json,
            &election_pk_b64,
            &m_x_b64,
        )
        .expect("lsag_verify");

        assert!(valid, "ring signature should be valid");
    }
}
