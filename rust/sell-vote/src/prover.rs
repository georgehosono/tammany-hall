use curve25519_dalek::{RistrettoPoint as Element, Scalar};
use itertools::izip;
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

        let mut ciphertexts: Vec<Element> = (0..n).map(|_| Element::random(rng)).collect();

        let index: usize = rand::random_range(0..n);
        let witness = Scalar::random(rng);
        ciphertexts[index] = (witness * params.public_key) + params.message;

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
        let ciphertexts = &witness.statement.ciphertexts;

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

        let mut all_announcements: Vec<_> =
            izip!(responses.iter(), challenges.iter(), ciphertexts.iter())
                .map(|(r, c, ct)| {
                    (
                        (r * pk) - (c * (ct - message)),
                        (r * null_base) - (c * nullifier),
                    )
                })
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

        challenges[witness.index] = real_chal;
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

        let sum = self.response.challenges.iter().sum();
        if chal != sum {
            return false;
        }

        let it = izip!(
            self.statement.ciphertexts.iter(),
            self.announcement.ciphertext_announcements.iter(),
            self.announcement.nullifier_announcements.iter(),
            self.response.challenges.iter(),
            self.response.responses.iter()
        );

        for (ct, ct_ann, null_ann, chal, resp) in it {
            if resp * pk != ct_ann + chal * (ct - message) {
                return false;
            }
            if resp * null_base != null_ann + chal * nullifier {
                return false;
            }
        }
        true
    }
}

/// Exports a proof to the Borsh-serializable wire format `crate::solana_verifier`
/// uses, so it can be submitted in a Solana instruction and verified on-chain
/// via `solana_verifier::Proof::verify`. Note this deliberately drops
/// `params` - on-chain, those come from the contract's own account state
/// rather than the (attacker-supplied) instruction data. Use
/// `From<&PublicParams>` to derive the matching on-chain params separately.
impl From<&Proof> for crate::solana_verifier::Proof {
    fn from(p: &Proof) -> Self {
        crate::solana_verifier::Proof {
            statement: crate::solana_verifier::Statement {
                ciphertexts: p
                    .statement
                    .ciphertexts
                    .iter()
                    .map(|e| e.compress().to_bytes())
                    .collect(),
                nullifier: p.statement.nullifier.compress().to_bytes(),
            },
            announcement: crate::solana_verifier::Announcement {
                ciphertext_announcements: p
                    .announcement
                    .ciphertext_announcements
                    .iter()
                    .map(|e| e.compress().to_bytes())
                    .collect(),
                nullifier_announcements: p
                    .announcement
                    .nullifier_announcements
                    .iter()
                    .map(|e| e.compress().to_bytes())
                    .collect(),
            },
            response: crate::solana_verifier::Response {
                challenges: p.response.challenges.iter().map(Scalar::to_bytes).collect(),
                responses: p.response.responses.iter().map(Scalar::to_bytes).collect(),
            },
            metadata: p.metadata.clone(),
        }
    }
}

impl From<&PublicParams> for crate::solana_verifier::PublicParams {
    fn from(p: &PublicParams) -> Self {
        crate::solana_verifier::PublicParams {
            nullifier_base: p.nullifier_base.compress().to_bytes(),
            public_key: p.public_key.compress().to_bytes(),
            message: p.message.compress().to_bytes(),
        }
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
    use rand_core_06::RngCore;

    use super::*;

    fn rand_params() -> PublicParams {
        let rng = &mut rng();
        PublicParams {
            nullifier_base: Element::random(rng),
            public_key: Element::random(rng),
            message: Element::random(rng),
        }
    }

    fn rand_metadata() -> [u8; 32] {
        let mut buf = [0u8; 32];
        rng().fill_bytes(&mut buf);
        buf
    }

    #[test]
    fn valid_proof_verifies() {
        let params = rand_params();
        let witness = Witness::rand(&params, 5);
        let metadata = rand_metadata();

        let proof = Proof::prove(&witness, &metadata);

        assert!(proof.verify());
    }

    #[test]
    fn valid_proof_verifies_with_a_single_ciphertext() {
        let params = rand_params();
        let witness = Witness::rand(&params, 1);
        let metadata = rand_metadata();

        let proof = Proof::prove(&witness, &metadata);

        assert!(proof.verify());
    }

    #[test]
    fn proof_with_tampered_metadata_is_rejected() {
        let params = rand_params();
        let witness = Witness::rand(&params, 5);
        let metadata = rand_metadata();

        let mut proof = Proof::prove(&witness, &metadata);
        proof.metadata = rand_metadata().to_vec();

        assert!(!proof.verify());
    }

    #[test]
    fn proof_with_tampered_nullifier_is_rejected() {
        let params = rand_params();
        let witness = Witness::rand(&params, 5);
        let metadata = rand_metadata();

        let mut proof = Proof::prove(&witness, &metadata);
        proof.statement.nullifier = Element::random(&mut rng());

        assert!(!proof.verify());
    }

    #[test]
    fn proof_with_tampered_ciphertext_is_rejected() {
        let params = rand_params();
        let witness = Witness::rand(&params, 5);
        let metadata = rand_metadata();

        let mut proof = Proof::prove(&witness, &metadata);
        proof.statement.ciphertexts[0] = Element::random(&mut rng());

        assert!(!proof.verify());
    }

    #[test]
    fn proof_with_wrong_public_key_is_rejected() {
        let params = rand_params();
        let witness = Witness::rand(&params, 5);
        let metadata = rand_metadata();

        let mut proof = Proof::prove(&witness, &metadata);
        proof.statement.params.public_key = Element::random(&mut rng());

        assert!(!proof.verify());
    }

    /// A proof generated here, exported to the Borsh wire format, and
    /// round-tripped through (de)serialization must verify identically via
    /// `solana_verifier::Proof::verify` - that's the on-chain-safe
    /// reimplementation actually deployed, so this is the check that matters.
    #[test]
    fn proof_verifies_after_export_to_solana_wire_format() {
        let params = rand_params();
        let witness = Witness::rand(&params, 5);
        let metadata = rand_metadata();

        let proof = Proof::prove(&witness, &metadata);
        assert!(proof.verify(), "sanity: the dalek-based proof itself must verify");

        let wire: crate::solana_verifier::Proof = (&proof).into();
        let bytes = borsh::to_vec(&wire).expect("borsh serialization should succeed");
        let round_tripped: crate::solana_verifier::Proof =
            borsh::from_slice(&bytes).expect("borsh deserialization should succeed");

        let onchain_params: crate::solana_verifier::PublicParams = (&params).into();
        assert!(round_tripped.verify(&onchain_params));
    }

    #[test]
    fn exported_proof_with_tampered_metadata_is_rejected_on_chain() {
        let params = rand_params();
        let witness = Witness::rand(&params, 5);
        let metadata = rand_metadata();

        let proof = Proof::prove(&witness, &metadata);
        let mut wire: crate::solana_verifier::Proof = (&proof).into();
        wire.metadata = rand_metadata().to_vec();

        let onchain_params: crate::solana_verifier::PublicParams = (&params).into();
        assert!(!wire.verify(&onchain_params));
    }
}
