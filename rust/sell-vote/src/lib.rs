//! In-circuit verification that a `BallotCastBulletin` (as produced by
//! `votesecure-protocol-library`'s `CastingActor::publish_ballot_cast`) is
//! validly signed by the election authority (DBB) and encrypts a known
//! message under a known public key with a witnessed randomizer -- see
//! the plan this crate implements for full context. Proving backend:
//! arkworks/Groth16 (`arkworks_circuit`/`arkworks_prove`); an earlier
//! halo2-based implementation (`verify`/`deploy`/`prove`) was removed once
//! this one was validated end to end.

pub mod arkworks_circuit;
pub mod arkworks_prove;
pub mod cast_blob;
pub mod demo_witness;
pub mod election_params;
pub mod noir_bridge;
pub mod real_witness;
