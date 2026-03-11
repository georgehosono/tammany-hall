# Instructions

In one terminal, navigate to the `rust` directory and run `cargo run --package services`.
In another terminal, run `pnpm dev`.
The website will be available at `localhost:5173`.
The services crate contains a monolithic server that bundle together the Election Authority, Authentication Service, and Digital Ballot Box.
Logically, these are separate services that should run on different domains, but for simplicity they all run in the same binary.

# Requirements
- Access to the accompanying `VoteSecure-rust-patched` library.
- pnpm
- cargo
