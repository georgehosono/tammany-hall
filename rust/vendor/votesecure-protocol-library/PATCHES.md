# Vendored copy of `votesecure-protocol-library`

This is a copy of the `protocol` crate from
[FreeAndFair/VoteSecure](https://github.com/FreeAndFair/VoteSecure) at tag `v1_4`.
We have not changed its sibling crates and still pull them directly from git.

We made changes to compile VoteSecure Voting Application and Ballot Check Application
for WebAssembly. None of these changes are necessary for the actual vote selling protocol.

## Patch file
We've included our modifications at `./changes.patch`.
This is a patch file showing the difference between the original VoteSecure repo
and our modified version.
You can run `git apply path/to/changes.patch` in the original VoteSecure repo
to apply these changes.

This copy of the repository has also deleted parts of the library we don't use.
We deleted `src/trustee_protocols` and the integration tests.
The lets us avoid pulling in several dependencies.

## Platform dependent behavior in ballot_check_context.

The `ballot_check_context` function in `src/cryptography.rs` creates a shared
context between the Voting Application and Ballot Checking Application,
which lets the VA send its encrypted randomizers to the BCA.
The original version included the Debug print of the BCA's VerifyingKey in that context.
Unfortunately, the same Curve25519 point can have multiple different underlying
representations, which the Debug print exposes. Additionally, 32 and 64-bit
systems use different underlying types to store curve points.
This caused the VA and BCA to use different context strings
even when they had the same key.

The fix is to use the hex representation of the compressed curve point,
which is always the same for a given curve point and doesn't depend on the platform. 

## Expose the decrypted randomizers from the Ballot Check Application

`BallotCheckOutput::PlaintextBallot` in
`src/participants/ballot_check_application/sub_actors/ballot_check.rs` was
`PlaintextBallot(Ballot)`; it is now `PlaintextBallot(Ballot, RandomizersStruct)`,
returning the randomizers the BCA already decrypts (to decrypt the ballot).
This lets the Ballot Check UI show the same `r_s` the Voting Application shows.

## Switch from std::time to web_time

The original library uses `std::time::SystemTime::now` to get the current time.
That function is not implemented in wasm32-unknown-unknown, the target used for
web browsers. To fix this, we replaced `std::time` with `web_time`.
The `web_time` crate uses `std::time` on targets that supports it, but
it replaces it with [`Performance.now()`](https://developer.mozilla.org/en-US/docs/Web/API/Performance/now) in browsers.
