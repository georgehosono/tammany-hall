use votesecure::cryptography::{Context, CryptographyContext as Ctx};
use vs_cryptography::traits::groups::{GroupElement, GroupScalar};

type Scalar = <Ctx as Context>::Scalar;
type Element = <Ctx as Context>::Element;

// An implementation of the Chaum-Pedersen sigma protocol
// for the relation v = g ^ beta and w = u ^ beta
// https://toc.cryptobook.us/book.pdf section 19.5.
pub mod chaum_pedersen {
    use super::*;

    pub struct Prover {
        beta: Scalar,
        beta_t: Scalar,
        v_t: Element,
        w_t: Element,
    }
    pub struct Verifier {
        u: Element,
        v: Element,
        w: Element,
        c: Option<Scalar>,

        v_t: Option<Element>,
        w_t: Option<Element>,
    }

    impl Prover {
        #[allow(unused_variables)]
        pub fn new(beta: Scalar, u: Element, v: Element, w: Element) -> Self {
            let g = Ctx::generator();
            let beta_t = Ctx::random_scalar();
            Prover {
                beta,
                beta_t,
                v_t: g.exp(&beta_t),
                w_t: u.exp(&beta_t),
            }
        }

        pub fn commit(&self) -> (Element, Element) {
            (self.v_t, self.w_t)
        }

        pub fn respond(&self, c: &Scalar) -> Scalar {
            self.beta.mul(c).add(&self.beta_t)
        }
    }

    impl Verifier {
        pub fn new(u: Element, v: Element, w: Element) -> Self {
            Self {
                u,
                v,
                w,
                c: None,
                v_t: None,
                w_t: None,
            }
        }

        pub fn challenge(&mut self, v_t: &Element, w_t: &Element) -> Scalar {
            let c = Ctx::random_scalar();
            self.c = Some(c);
            self.v_t = Some(*v_t);
            self.w_t = Some(*w_t);
            c
        }

        pub fn verify(&self, beta_z: &Scalar) -> bool {
            let g = Ctx::generator();
            let u = self.u;
            let v = self.v;
            let w = self.w;
            let c = self.c.unwrap();
            let v_t = self.v_t.unwrap();
            let w_t = self.w_t.unwrap();

            let check_1 = g.exp(beta_z) == v_t.mul(&v.exp(&c));
            let check_2 = u.exp(beta_z) == w_t.mul(&w.exp(&c));

            check_1 && check_2
        }
    }
}
