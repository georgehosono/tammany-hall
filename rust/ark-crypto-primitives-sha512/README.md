# ark-crypto-primitives (vendored, patched for SHA-512)

Vendored copy of `arkworks-rs/crypto-primitives` at 0.6.0, based on the
unmerged fork [`tgodden/crypto-primitives`](https://github.com/tgodden/crypto-primitives)
(the branch behind the stalled [arkworks-rs/crypto-primitives#85](https://github.com/arkworks-rs/crypto-primitives/pull/85),
adding SHA-384/SHA-512 R1CS gadgets), forward-ported to 0.6.0 and with the
following bugs fixed locally (mainline `arkworks-rs/crypto-primitives` has
none of this -- see PR #85's review history, which stalled on a separate
code-duplication concern and was never updated for arkworks' later API
changes):

- `crh/sha512`/`crh/sha384`'s R1CS `constraints` submodule was gated behind
  a `"r1cs"` feature that isn't declared anywhere in this crate's
  `[features]` table (sha256's equivalent module correctly uses
  `"constraints"`) -- fixed to `"constraints"`.
- A literal duplicate `pub mod constraints;` line in `crh/mod.rs`.
- Stale `R1CSVar` (renamed to `GR1CSVar` upstream) and `ark_relations::r1cs`
  (renamed to `ark_relations::gr1cs`) references throughout
  `crh/sha512/constraints.rs`.
- The entire SHA-512 compression function used a stale `UInt64` API:
  `.rotr()` -> `.rotate_right()`, `.xor()`/`.bitand()`/`.not()` -> plain
  `core::ops` trait methods (different names, and consume `self` by value
  instead of `&self`), `wrapping_add`/`wrapping_add_in_place` changed from
  fallible to infallible, `wrapping_add_many` changed from an instance
  method to a static one.
- `DigestVar`'s internal representation changed from `Vec<UInt8>` to a
  fixed `[UInt8; N]` array upstream, but the code constructing/consuming it
  (`finalize()`, `to_bytes_le()`, `conditionally_select()`, the `AllocVar`
  impl) was never updated to match.

`sha384`'s equivalent module has the same issues but was **not** fixed --
it's excluded from compilation (`crh/mod.rs`) since nothing in this repo
needs it. Only `sha512` (used via `crh::sha512::{Sha512, constraints::Sha512Gadget}`)
is validated: its output matches Python's `hashlib.sha512` bit-for-bit.

Vendored (rather than a `path`/`git` dependency on the original fork
location) so this repo builds standalone and reproducibly. If this
functionality is needed more broadly, it should be upstreamed or
maintained as a real fork rather than living as ad hoc local patches
indefinitely.
