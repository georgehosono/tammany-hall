//! Validates `real_witness::fetch_real_ballot_witness` against a real,
//! DBB-signed ballot (built the same way `demo_witness::build_demo_bundle`
//! always has) served from a mock HTTP endpoint shaped exactly like
//! `services`' real `GET /ballotbox/bulletin/{tracker}` -- without needing
//! to drive the full VA/EAS/DBB protocol actors or a live `services`
//! process, this still exercises the real wire format: base64, the
//! `BulletinResponse`-shaped JSON tag, `VSerializable`/`VDeserializable`
//! round-tripping, and hex-encoded signature bytes.

use axum::{Json, Router, routing::get};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use sell_vote::demo_witness::{build_demo_bundle, demo_election_params};
use sell_vote::real_witness::fetch_real_ballot_witness;
use votesecure::bulletins::{BallotCastBulletin, BallotCastBulletinData};
use votesecure::cryptography::{VDeserializable, VSerializable};

#[tokio::test]
async fn fetches_and_decodes_a_real_cast_bulletin() {
    let election = demo_election_params();
    let bundle = build_demo_bundle(&election);

    // Reconstruct the typed `BallotCastBulletinData` from the real signed
    // blob (round-trip through `deser`), then wrap it exactly like
    // `casting.rs::publish_ballot_cast` does, to build the same wire
    // response `/ballotbox/bulletin/{tracker}` would produce for a real
    // cast ballot.
    let data: BallotCastBulletinData = VDeserializable::deser(&bundle.blob).unwrap();
    let bc = BallotCastBulletin { data, signature: hex::encode(bundle.dbb_signature.to_bytes()) };
    let bc_b64 = B64.encode(bc.ser());

    let tracker = "test-tracker-abc123".to_string();
    let route = format!("/ballotbox/bulletin/{tracker}");
    let app = Router::new().route(
        &route,
        get(move || {
            let bc_b64 = bc_b64.clone();
            async move { Json(serde_json::json!({ "BallotCast": bc_b64 })) }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let services_url = format!("http://{addr}");
    let randomizer_b64 = B64.encode(bundle.w_bytes);

    let witness = fetch_real_ballot_witness(&services_url, &tracker, &randomizer_b64, &election)
        .await
        .expect("should fetch and decode the real bulletin");

    assert_eq!(witness.blob, bundle.blob);
    assert_eq!(witness.dbb_signature_bytes, bundle.dbb_signature.to_bytes());
    assert_eq!(witness.w_bytes, bundle.w_bytes);
    assert_eq!(witness.message_bytes, election.message_bytes());
    assert_eq!(witness.election_pubkey_bytes, election.election_pubkey_bytes());
    assert_eq!(witness.dbb_verifying_key_bytes, election.dbb_verifying_key_bytes());
}

/// Closes the loop completely: fetches a real witness the same way the
/// server endpoint does, then actually runs it through the real Groth16
/// pipeline (setup + prove + verify), rather than just checking field
/// equality against the source bundle.
#[tokio::test]
async fn real_fetched_witness_produces_a_verifiable_proof() {
    use ark_snark::SNARK;
    use sell_vote::arkworks_circuit::BallotCastCircuit;

    let election = demo_election_params();
    let bundle = build_demo_bundle(&election);
    let data: BallotCastBulletinData = VDeserializable::deser(&bundle.blob).unwrap();
    let bc = BallotCastBulletin { data, signature: hex::encode(bundle.dbb_signature.to_bytes()) };
    let bc_b64 = B64.encode(bc.ser());

    let tracker = "test-tracker-prove".to_string();
    let route = format!("/ballotbox/bulletin/{tracker}");
    let app = Router::new().route(
        &route,
        get(move || {
            let bc_b64 = bc_b64.clone();
            async move { Json(serde_json::json!({ "BallotCast": bc_b64 })) }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let services_url = format!("http://{addr}");
    let randomizer_b64 = B64.encode(bundle.w_bytes);
    let witness = fetch_real_ballot_witness(&services_url, &tracker, &randomizer_b64, &election)
        .await
        .unwrap();

    let nullifier = sell_vote::arkworks_circuit::expected_nullifier(&witness);
    let mut rng = rand::rngs::OsRng;
    let circuit = BallotCastCircuit { witness };
    let (pk, vk) = ark_groth16::Groth16::<ark_bn254::Bn254>::circuit_specific_setup(circuit.clone(), &mut rng).unwrap();
    let proof = ark_groth16::Groth16::<ark_bn254::Bn254>::prove(&pk, circuit, &mut rng).unwrap();
    let valid = ark_groth16::Groth16::<ark_bn254::Bn254>::verify(&vk, &[nullifier], &proof).unwrap();
    assert!(valid, "a real, bulletin-board-fetched witness should produce a verifying proof");
}

#[tokio::test]
async fn errors_on_unknown_tracker() {
    let election = demo_election_params();
    let app = Router::new().route(
        "/ballotbox/bulletin/{tracker}",
        get(|| async { (axum::http::StatusCode::NOT_FOUND, "not found") }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let services_url = format!("http://{addr}");
    let result = fetch_real_ballot_witness(&services_url, "nonexistent", "AAAA", &election).await;
    assert!(result.is_err(), "an unknown tracker must be a real error, not silently fabricated data");
}

/// The Noir/browser-proving path's public-fields fetch (`fetch_real_bulletin`
/// + `noir_bridge::public_fields`) must see exactly the same blob and
/// signature as the arkworks path's `fetch_real_ballot_witness` -- neither
/// needs the randomizer to get there, confirming the split in
/// `real_witness.rs` didn't change what's fetched/decoded, only what's
/// exposed.
#[tokio::test]
async fn noir_public_fields_match_the_real_bulletin() {
    use ed25519_arkworks::edwards;
    use sell_vote::noir_bridge::{fq_limbs, public_fields, scalar_hex};
    use sell_vote::real_witness::fetch_real_bulletin;

    let election = demo_election_params();
    let bundle = build_demo_bundle(&election);

    let data: BallotCastBulletinData = VDeserializable::deser(&bundle.blob).unwrap();
    let bc = BallotCastBulletin { data, signature: hex::encode(bundle.dbb_signature.to_bytes()) };
    let bc_b64 = B64.encode(bc.ser());

    let tracker = "test-tracker-noir".to_string();
    let route = format!("/ballotbox/bulletin/{tracker}");
    let app = Router::new().route(
        &route,
        get(move || {
            let bc_b64 = bc_b64.clone();
            async move { Json(serde_json::json!({ "BallotCast": bc_b64 })) }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let services_url = format!("http://{addr}");
    let bulletin = fetch_real_bulletin(&services_url, &tracker).await.expect("should fetch and decode");
    assert_eq!(bulletin.blob, bundle.blob);
    assert_eq!(bulletin.dbb_signature_bytes, bundle.dbb_signature.to_bytes());

    let fields = public_fields(&bulletin);
    assert_eq!(fields.blob, bundle.blob.to_vec());

    let sig_bytes = bundle.dbb_signature.to_bytes();
    let r_bytes: [u8; 32] = sig_bytes[..32].try_into().unwrap();
    let s_bytes: [u8; 32] = sig_bytes[32..].try_into().unwrap();
    let expected_sig_point = edwards::native_decode(r_bytes);
    assert_eq!(fields.sig_point_x, fq_limbs(expected_sig_point.0));
    assert_eq!(fields.sig_point_y, fq_limbs(expected_sig_point.1));
    assert_eq!(fields.sig_scalar, scalar_hex(&s_bytes));
}
