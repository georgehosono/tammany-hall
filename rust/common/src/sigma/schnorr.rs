use crate::sigma::*;

// A Sigma protocol for knowledge of beta such that u = g^beta
pub struct Schnorr;

impl Sigma for Schnorr {
    type Witness = Scalar;
    type Statement = Element;
    type Announcement = Element;
    type AnnouncementSecret = Scalar;
    type Response = Scalar;

    fn gen_secret(_: &Self::Statement, _: &Self::Witness) -> Self::AnnouncementSecret {
        Scalar::random(&mut Ctx::get_rng())
    }

    fn announce(_: &Self::Statement, beta_t: &Self::AnnouncementSecret) -> Self::Announcement {
        let g = Ctx::generator();
        g.exp(beta_t)
    }

    fn respond(
        beta: &Self::Witness,
        _: &Self::Statement,
        _: &Self::Announcement,
        beta_t: &Self::AnnouncementSecret,
        c: &Scalar,
    ) -> Self::Response {
        beta_t.add(&beta.mul(c))
    }

    fn verify(
        u: &Self::Statement,
        u_t: &Self::Announcement,
        c: &Scalar,
        beta_z: &Self::Response,
    ) -> bool {
        let g = Ctx::generator();

        g.exp(beta_z) == u_t.mul(&u.exp(c))
    }

    fn simulate(u: &Self::Statement, c: &Scalar) -> (Self::Announcement, Self::Response) {
        let g = Ctx::generator();
        let beta_z = Scalar::random(&mut Ctx::get_rng());
        let u_t = g.exp(&beta_z).mul(&u.exp(c).inv());

        (u_t, beta_z)
    }
}

#[cfg(test)]
mod test {
    use super::super::test::*;
    use super::*;

    const N: usize = 100;

    impl SigmaTester for Schnorr {
        fn gen_real_statement() -> (Self::Statement, Self::Witness) {
            let g = Ctx::generator();
            let beta = Scalar::random(&mut Ctx::get_rng());

            (g.exp(&beta), beta)
        }

        fn gen_fake_statement() -> Self::Statement {
            Element::random(&mut Ctx::get_rng())
        }
    }

    #[test]
    fn test_schnorr_verify() {
        for _ in 0..N {
            Schnorr::test_verify();
        }
    }

    #[test]
    fn test_schnorr_simulate() {
        for _ in 0..N {
            Schnorr::test_verify();
        }
    }
}
