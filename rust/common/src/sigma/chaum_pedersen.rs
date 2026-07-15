//! An implementation of the Chaum-Pedersen sigma protocol
//! for the relation v = g ^ beta and w = u ^ beta
//! https://toc.cryptobook.us/book.pdf section 19.5.

use crate::sigma::*;

pub struct ChaumPedersen;
pub struct Statement {
    pub u: Element,
    pub v: Element,
    pub w: Element,
}

pub struct Announcement {
    pub v_t: Element,
    pub w_t: Element,
}

impl Sigma for ChaumPedersen {
    type Witness = Scalar;
    type Statement = Statement;
    type Announcement = Announcement;
    type AnnouncementSecret = Scalar;
    type Response = Scalar;

    fn gen_secret(_: &Self::Statement, _: &Self::Witness) -> Self::AnnouncementSecret {
        Scalar::random(&mut Ctx::get_rng())
    }

    fn announce(
        statement: &Self::Statement,
        beta_t: &Self::AnnouncementSecret,
    ) -> Self::Announcement {
        let Statement { u, .. } = statement;

        let g = Ctx::generator();
        Announcement {
            v_t: g.exp(beta_t),
            w_t: u.exp(beta_t),
        }
    }

    fn respond(
        witness: &Self::Witness,
        _statement: &Self::Statement,
        _announcement: &Self::Announcement,
        secret: &Self::AnnouncementSecret,
        challenge: &Scalar,
    ) -> Self::Response {
        let beta = witness;
        let beta_t = secret;

        beta_t.add(&beta.mul(challenge))
    }

    fn verify(
        statement: &Self::Statement,
        announcement: &Self::Announcement,
        challenge: &Scalar,
        response: &Self::Response,
    ) -> bool {
        let g = Ctx::generator();
        let Statement { u, v, w } = statement;
        let Announcement { v_t, w_t } = announcement;
        let c = challenge;
        let beta_z = response;

        g.exp(beta_z) == v_t.mul(&v.exp(c)) && u.exp(beta_z) == w_t.mul(&w.exp(c))
    }

    fn simulate(
        statement: &Self::Statement,
        challenge: &Scalar,
    ) -> (Self::Announcement, Self::Response) {
        let g = Ctx::generator();
        let Statement { u, v, w, .. } = statement;
        let c = challenge;

        let beta_z = Scalar::random(&mut Ctx::get_rng());
        let v_t = g.exp(&beta_z).mul(&v.exp(c).inv());
        let w_t = u.exp(&beta_z).mul(&w.exp(c).inv());

        (Announcement { v_t, w_t }, beta_z)
    }
}

#[cfg(test)]
mod test {
    use super::super::test::*;
    use super::*;

    const N: usize = 100;

    impl SigmaTester for ChaumPedersen {
        fn gen_real_statement() -> (Self::Statement, Self::Witness) {
            let rng = &mut Ctx::get_rng();
            let g = Ctx::generator();
            let beta = Scalar::random(rng);

            let v = g.exp(&beta);
            let u = Element::random(rng);
            let w = u.exp(&beta);

            (Statement { u, v, w }, beta)
        }

        fn gen_fake_statement() -> Self::Statement {
            let rng = &mut Ctx::get_rng();
            Statement {
                u: Element::random(rng),
                v: Element::random(rng),
                w: Element::random(rng),
            }
        }
    }

    #[test]
    fn test_chaum_pedersen_verify() {
        for _ in 0..N {
            ChaumPedersen::test_verify();
        }
    }

    #[test]
    fn test_chaum_pedersen_simulate() {
        for _ in 0..N {
            ChaumPedersen::test_simulate();
        }
    }
}
