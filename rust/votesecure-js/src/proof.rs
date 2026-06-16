use votesecure::cryptography::{
    Randomizer as Scalar, SelectionElement as Element, groups::Ristretto255Group as Group,
};

// An implementation of the Chaum-Pedersen sigma protocol
// for the relation v = g ^ beta and w = u ^ beta
// https://toc.cryptobook.us/book.pdf section 19.5.
mod chaum_pedersen {
    use super::*;
    struct Prover {
        beta_t: Scalar,
        v_t: Element,
        w_t: Element,
    }
    struct Verifier {
        c: Element,
    }

    impl Prover {
        pub fn new() -> Self {
            let g = Group::generator();
            todo!()
        }
    }
}
