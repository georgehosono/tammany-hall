//! Traits and combinators for Sigma Protocols
//! Based on https://github.com/LLFourn/secp256kfun/tree/master/sigma_fun

pub mod and;
pub mod chaum_pedersen;
pub mod or;
pub mod schnorr;

use votesecure::cryptography::{Context, CryptographyContext as Ctx};
use vs_cryptography::traits::groups::{GroupElement, GroupScalar};
type Scalar = <Ctx as Context>::Scalar;
type Element = <Ctx as Context>::Element;

pub trait Sigma {
    type Witness;
    type Statement;
    type Announcement;
    type AnnouncementSecret;
    type Response;

    fn gen_secret(statement: &Self::Statement, witness: &Self::Witness)
    -> Self::AnnouncementSecret;

    fn announce(
        statement: &Self::Statement,
        secret: &Self::AnnouncementSecret,
    ) -> Self::Announcement;

    fn challenge() -> Scalar {
        Scalar::random(&mut Ctx::get_rng())
    }

    fn respond(
        witness: &Self::Witness,
        statement: &Self::Statement,
        announcement: &Self::Announcement,
        secret: &Self::AnnouncementSecret,
        challenge: &Scalar,
    ) -> Self::Response;

    #[must_use]
    fn verify(
        statement: &Self::Statement,
        announcement: &Self::Announcement,
        challenge: &Scalar,
        response: &Self::Response,
    ) -> bool;

    fn simulate(
        statement: &Self::Statement,
        challenge: &Scalar,
    ) -> (Self::Announcement, Self::Response);
}

mod test {
    use super::*;

    #[allow(unused)]
    pub trait SigmaTester: Sigma {
        fn gen_real_statement() -> (Self::Statement, Self::Witness);
        fn gen_fake_statement() -> Self::Statement;

        fn test_verify() {
            let (statement, witness) = &Self::gen_real_statement();

            let secret = &Self::gen_secret(statement, witness);
            let announcement = &Self::announce(statement, secret);
            let challenge = &Self::challenge();
            let response = &Self::respond(witness, statement, announcement, secret, challenge);

            assert!(Self::verify(statement, announcement, challenge, response));
        }

        fn test_simulate() {
            let statement = &Self::gen_fake_statement();
            let challenge = &Self::challenge();
            let (announcement, response) = &Self::simulate(statement, challenge);

            assert!(Self::verify(statement, announcement, challenge, response))
        }
    }
}
