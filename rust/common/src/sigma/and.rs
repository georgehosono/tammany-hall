use crate::sigma::{Scalar, Sigma};

use std::marker::PhantomData;

pub struct And<A: Sigma, B: Sigma> {
    _a: PhantomData<A>,
    _b: PhantomData<B>,
}

impl<A: Sigma, B: Sigma> Sigma for And<A, B> {
    type Witness = (A::Witness, B::Witness);
    type Statement = (A::Statement, B::Statement);
    type Announcement = (A::Announcement, B::Announcement);
    type AnnouncementSecret = (A::AnnouncementSecret, B::AnnouncementSecret);
    type Response = (A::Response, B::Response);

    fn gen_secret(
        statement: &Self::Statement,
        witness: &Self::Witness,
    ) -> Self::AnnouncementSecret {
        (
            A::gen_secret(&statement.0, &witness.0),
            B::gen_secret(&statement.1, &witness.1),
        )
    }

    fn announce(
        statement: &Self::Statement,
        secret: &Self::AnnouncementSecret,
    ) -> Self::Announcement {
        (
            A::announce(&statement.0, &secret.0),
            B::announce(&statement.1, &secret.1),
        )
    }

    fn respond(
        witness: &Self::Witness,
        statement: &Self::Statement,
        announcement: &Self::Announcement,
        secret: &Self::AnnouncementSecret,
        challenge: &Scalar,
    ) -> Self::Response {
        (
            A::respond(
                &witness.0,
                &statement.0,
                &announcement.0,
                &secret.0,
                challenge,
            ),
            B::respond(
                &witness.1,
                &statement.1,
                &announcement.1,
                &secret.1,
                challenge,
            ),
        )
    }

    fn verify(
        statement: &Self::Statement,
        announcement: &Self::Announcement,
        challenge: &Scalar,
        response: &Self::Response,
    ) -> bool {
        A::verify(&statement.0, &announcement.0, challenge, &response.0)
            && B::verify(&statement.1, &announcement.1, challenge, &response.1)
    }

    fn simulate(
        statement: &Self::Statement,
        challenge: &Scalar,
    ) -> (Self::Announcement, Self::Response) {
        let (a_announcement, a_response) = A::simulate(&statement.0, challenge);
        let (b_announcement, b_response) = B::simulate(&statement.1, challenge);

        ((a_announcement, b_announcement), (a_response, b_response))
    }
}
