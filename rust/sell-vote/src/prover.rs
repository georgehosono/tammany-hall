use curve25519_dalek::{RistrettoPoint as Element, Scalar};
use rand_core_06;
use sha2::{Digest, Sha256};

fn rng() -> impl rand_core_06::CryptoRngCore {
    rand_core_06::OsRng
}

#[derive(Clone)]
pub struct PublicParams {
    pub nullifier_base: Element,
    pub public_key: Element,
    pub message: Element,
}

#[derive(Clone)]
pub struct Statement {
    pub ciphertexts: Vec<Element>,
    pub nullifier: Element,
    pub params: PublicParams,
}

pub struct Witness {
    pub witness: Scalar,
    pub index: usize,
    pub statement: Statement,
}

impl Witness {
    pub fn rand(params: &PublicParams, n: usize) -> Self {
        let rng = &mut rng();

        let message = Element::random(rng);
        let mut ciphertexts: Vec<Element> = (0..n).map(|_| Element::random(rng)).collect();

        let index: usize = rand::random_range(0..n);
        let witness = Scalar::random(rng);
        ciphertexts[index] = (witness * params.public_key) + message;

        let nullifier = witness * params.nullifier_base;

        let statement = Statement {
            ciphertexts,
            nullifier,
            params: params.clone(),
        };

        Witness {
            statement,
            witness,
            index,
        }
    }
}

pub struct Announcement {
    pub ciphertext_announcements: Vec<Element>, // n elements
    pub nullifier_announcements: Vec<Element>,  // n elements
}

pub struct Response {
    pub challenges: Vec<Scalar>,
    pub responses: Vec<Scalar>,
}

pub struct Proof {
    pub statement: Statement,
    pub announcement: Announcement,
    pub response: Response,
    pub metadata: Vec<u8>,
}

impl Proof {
    pub fn prove(witness: &Witness, metadata: &[u8]) -> Self {
        let rng = &mut rng();
        let pk = witness.statement.params.public_key;
        let null_base = witness.statement.params.nullifier_base;
        let message = witness.statement.params.message;
        let nullifier = witness.statement.nullifier;

        let mut responses: Vec<Scalar> = witness
            .statement
            .ciphertexts
            .iter()
            .map(|_| Scalar::random(rng))
            .collect();
        let mut challenges: Vec<Scalar> = witness
            .statement
            .ciphertexts
            .iter()
            .map(|_| Scalar::random(rng))
            .collect();
        challenges[witness.index] = Scalar::ZERO;

        // Vec of ciphertext and nullifier announcements
        let mut all_announcements: Vec<_> = responses
            .iter()
            .zip(challenges.iter())
            .map(|(r, c)| ((r * pk) - (c * message), (r * null_base) - (c * nullifier)))
            .collect();

        // Now we do a real announcement
        let secret = Scalar::random(rng);
        let ct_ann = secret * pk;
        let null_ann = secret * null_base;
        all_announcements[witness.index] = (ct_ann, null_ann);

        let (ciphertext_announcements, nullifier_announcements) =
            all_announcements.into_iter().unzip();

        let announcement = Announcement {
            ciphertext_announcements,
            nullifier_announcements,
        };

        let chal = challenge(&witness.statement, &announcement, metadata);

        let sum = challenges.iter().fold(Scalar::ZERO, |a, b| a + b);
        let real_chal = chal - sum;
        let real_response = secret + witness.witness * real_chal;

        responses[witness.index] = real_response;

        Self {
            statement: witness.statement.clone(),
            response: Response {
                challenges,
                responses,
            },
            metadata: metadata.into(),
            announcement,
        }
    }

    pub fn verify(&self) -> bool {
        let pk = self.statement.params.public_key;
        let null_base = self.statement.params.nullifier_base;
        let message = self.statement.params.message;
        let nullifier = self.statement.nullifier;

        let chal = challenge(&self.statement, &self.announcement, &self.metadata);

        let mut ok = true;

        let sum = self.response.challenges.iter().sum();
        ok = chal == sum && ok;

        let it = self
            .announcement
            .ciphertext_announcements
            .iter()
            .zip(self.announcement.nullifier_announcements.iter())
            .zip(self.response.challenges.iter())
            .zip(self.response.responses.iter())
            .map(|(((ct_ann, null_ann), chal), resp)| (ct_ann, null_ann, chal, resp));

        for (ct_ann, null_ann, chal, resp) in it {
            ok = resp * pk == ct_ann + chal * message && ok;
            ok = resp * null_base == null_ann + chal * nullifier && ok;
        }
        ok
    }
}

fn challenge(statement: &Statement, announcement: &Announcement, metadata: &[u8]) -> Scalar {
    let mut hasher = Sha256::new();
    statement
        .ciphertexts
        .iter()
        .for_each(|ct| hasher.update(ct.compress().as_bytes()));

    hasher.update(statement.nullifier.compress().as_bytes());

    announcement
        .ciphertext_announcements
        .iter()
        .for_each(|ct| hasher.update(ct.compress().as_bytes()));

    announcement
        .nullifier_announcements
        .iter()
        .for_each(|c| hasher.update(c.compress().as_bytes()));

    hasher.update(metadata);

    let hash: [u8; 32] = hasher.finalize().into();

    Scalar::from_bytes_mod_order(hash)
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn valid_proof_verifies() {
        // let DLog { h, x } = DLog::rand_dlog();
        // let metadata: [u8; 32] = rand_bytes();

        // let p = Proof::prove(&x, &h, &metadata);

        // assert!(p.verify());
        todo!()
    }

    #[test]
    fn proof_for_a_different_claimant_is_rejected() {
        // let DLog { h, x } = DLog::rand_dlog();
        // let metadata: [u8; 32] = rand_bytes();

        // let mut p = Proof::prove(&x, &h, &metadata);

        // p.metadata = Vec::from(rand_bytes());

        // assert!(!p.verify());
        todo!()
    }

    #[test]
    fn proof_for_wrong_target_is_rejected() {
        // let DLog { h, .. } = DLog::rand_dlog();
        // let metadata: [u8; 32] = rand_bytes();

        // let new_x = random_scalar();
        // let p = Proof::prove(&new_x, &h, &metadata);

        // assert!(!p.verify());
        todo!()
    }
}
