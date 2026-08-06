//! In-circuit verification that a `BallotCastBulletin` (as produced by
//! `votesecure-protocol-library`'s `CastingActor::publish_ballot_cast`) is
//! validly signed by the election authority (DBB) and encrypts a known
//! message under a known public key with a witnessed randomizer -- see
//! the plan this crate implements for full context.

pub mod arkworks_circuit;
pub mod arkworks_prove;
pub mod cast_blob;
pub mod demo_witness;
pub mod deploy;
pub mod prove;
pub mod verify;
