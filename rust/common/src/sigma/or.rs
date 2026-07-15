use std::marker::PhantomData;

use crate::sigma::*;

// Sigma Or construction for two instances for the same protocol
pub struct Or<S: Sigma> {
    _: PhantomData<S>,
}

#[derive(Copy, Clone)]
enum Side {
    Left,
    Right
}

struct Witness<S: Sigma> {
    witness: S::Witness,
    side: Side,
}

pub struct AnnouncementSecret<S: Sigma> {
    real_secret: S::AnnouncementSecret,
    fake_announcement: S::Announcement,
    fake_challenge: Scalar,
    fake_response: S::Response,
    side: Side,
}

pub struct Response<S: Sigma> {
    left: S::Response,
    right: S::Response,
    challenge: Scalar,
}

impl<S: Sigma> Sigma for Or<S> {
    type Witness = Witness<S>;
    type Statement = (S::Statement, S::Statement);
    type Announcement = (S::Announcement, S::Announcement);
    type AnnouncementSecret = AnnouncementSecret<S>;
    type Response = Response<S>;

    fn gen_secret(statement: &Self::Statement, witness: &Self::Witness) -> Self::AnnouncementSecret {
        let (left, right) = statement;
        let fake_challenge = S::challenge();

        let (real_statement, real_witness, fake_statement) = match witness.side {
            Side::Left => (left, &witness.witness, right),
            Side::Right => (right, &witness.witness, left),
        };

        let (fake_announcement, fake_response) = S::simulate(fake_statement, &fake_challenge);
        let real_secret = S::gen_secret(real_statement, real_witness);

        AnnouncementSecret{
            real_secret,
            fake_announcement,
            fake_challenge,
            fake_response,
            side: witness.side,
        }
    }

    fn announce(
        statement: &Self::Statement,
        secret: &Self::AnnouncementSecret,
    ) -> Self::Announcement {
        let fake_announcement = secret.fake_announcement.clone();
        let real_announcement = match secret.side {
            Side::Left => S::announce(&statement.0, &secret.real_secret),
            Side::Right => S::announce(&statement.1, &secret.real_secret),
        };

        match secret.side {
            Side::Left => (real_announcement, fake_announcement),
            Side::Right => (fake_announcement, real_announcement),
        }
    }

    fn respond(
        witness: &Self::Witness,
        statement: &Self::Statement,
        announcement: &Self::Announcement,
        secret: &Self::AnnouncementSecret,
        challenge: &Scalar,
    ) -> Self::Response {
        todo!()
    }

    fn verify(
        statement: &Self::Statement,
        announcement: &Self::Announcement,
        challenge: &Scalar,
        response: &Self::Response,
    ) -> bool {
        todo!()
    }

    fn simulate(
        statement: &Self::Statement,
        challenge: &Scalar,
    ) -> (Self::Announcement, Self::Response) {
        todo!()
    }
}
