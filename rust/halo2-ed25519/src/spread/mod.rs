//! `SpreadChip`: the in-circuit interface to the fixed spread table
//! ([`table`]), analogous to how `RangeChip` wraps `RangeConfig`'s lookup
//! table. Wired into the SHA-512 round function via [`chunks`].

pub mod chunks;
pub mod extract;
pub mod table;

use halo2_base::{
    gates::{GateChip, RangeChip, RangeInstructions},
    utils::BigPrimeField,
    virtual_region::lookups::LookupAnyManager,
    AssignedValue, Context,
};

pub use table::{bit_length, spread_bits, SpreadTableConfig};

#[derive(Clone)]
pub struct SpreadChip<'a, F: BigPrimeField> {
    pub gate: &'a GateChip<F>,
    pub range: &'a RangeChip<F>,
    lookup_manager: LookupAnyManager<F, 3>,
    max_bits: usize,
}

impl<'a, F: BigPrimeField> SpreadChip<'a, F> {
    pub fn new(
        gate: &'a GateChip<F>,
        range: &'a RangeChip<F>,
        lookup_manager: LookupAnyManager<F, 3>,
        max_bits: usize,
    ) -> Self {
        Self { gate, range, lookup_manager, max_bits }
    }

    pub fn max_bits(&self) -> usize {
        self.max_bits
    }

    /// Loads `dense`'s spread form as a new witness and queues the
    /// `(tag, dense, spread)` triple for the lookup table.
    ///
    /// Constrains `dense < 2^width` (via a range check on the *looked-up*
    /// tag, which the table guarantees is `dense`'s true bit-length -- see
    /// module docs on [`SpreadTableConfig`] for why a successful lookup
    /// alone doesn't already prove this without the extra range check).
    ///
    /// # Panics
    /// If `width > self.max_bits` (the chunk wouldn't fit in the table) or
    /// if `dense`'s witnessed value doesn't actually fit in `width` bits
    /// (a caller bug, not a malicious-prover scenario -- the resulting
    /// circuit would just be unsatisfiable).
    pub fn spread(
        &self,
        ctx: &mut Context<F>,
        dense: AssignedValue<F>,
        width: usize,
    ) -> AssignedValue<F> {
        assert!(width <= self.max_bits, "chunk width {width} exceeds table width {}", self.max_bits);

        let dense_native = fe_to_u64(dense.value());
        assert!(
            dense_native < (1u64 << width),
            "dense value {dense_native} does not fit in {width} bits"
        );

        let tag_val = bit_length(dense_native);
        let spread_val = spread_bits(dense_native);

        let tag = ctx.load_witness(F::from(tag_val));
        let spread = ctx.load_witness(F::from(spread_val));

        self.lookup_manager.add_lookup(ctx.tag(), [tag, dense, spread]);
        self.range.check_less_than_safe(ctx, tag, (width + 1) as u64);

        spread
    }
}

fn fe_to_u64<F: BigPrimeField>(fe: &F) -> u64 {
    halo2_base::utils::fe_to_biguint(fe)
        .try_into()
        .expect("value does not fit in u64")
}
