//! Fixed `(tag, dense, spread)` lookup table: `dense` ranges over
//! `[0, 2^max_bits)`, `spread` is `dense` with a `0` bit inserted between
//! every bit (so summing two spread values as plain field elements can't
//! carry between bit-pairs -- the basis for the spread-table XOR/Ch/Maj
//! technique), and `tag` is `dense`'s true bit-length (`0` for `dense == 0`).
//!
//! The table only ever contains `dense`'s *correct* tag, so a successful
//! lookup is itself a soundness guarantee: if a caller gets back `(tag,
//! dense, spread)` from a lookup, `tag` is provably `dense`'s real bit-length
//! -- not something the prover can misreport. Callers that need "this chunk
//! is at most W bits" then just range-check the returned `tag <= W` using
//! the ordinary `RangeChip` (see `spread/mod.rs::SpreadChip::spread`).

use halo2_base::halo2_proofs::{
    circuit::{Layouter, Value},
    plonk::{Advice, Column, ConstraintSystem, Error, TableColumn},
    poly::Rotation,
};
use halo2_base::utils::ScalarField;

#[derive(Clone, Debug)]
pub struct SpreadTableConfig {
    pub tag: TableColumn,
    pub dense: TableColumn,
    pub spread: TableColumn,
    /// Dedicated (tag, dense, spread) advice-column triples with the lookup
    /// always enabled -- this is exactly `LookupAnyManager<F, 3>::Config`.
    pub lookup_advice: Vec<[Column<Advice>; 3]>,
    pub max_bits: usize,
}

impl SpreadTableConfig {
    pub fn configure<F: ScalarField>(
        meta: &mut ConstraintSystem<F>,
        max_bits: usize,
        num_advice_triples: usize,
    ) -> Self {
        assert!(max_bits <= 16, "dense table would exceed 2^16 rows");
        let tag = meta.lookup_table_column();
        let dense = meta.lookup_table_column();
        let spread = meta.lookup_table_column();

        let lookup_advice: Vec<[Column<Advice>; 3]> = (0..num_advice_triples)
            .map(|_| {
                std::array::from_fn(|_| {
                    let c = meta.advice_column();
                    meta.enable_equality(c);
                    c
                })
            })
            .collect();

        for cols in &lookup_advice {
            meta.lookup("spread table", |meta| {
                let t = meta.query_advice(cols[0], Rotation::cur());
                let d = meta.query_advice(cols[1], Rotation::cur());
                let s = meta.query_advice(cols[2], Rotation::cur());
                vec![(t, tag), (d, dense), (s, spread)]
            });
        }

        Self { tag, dense, spread, lookup_advice, max_bits }
    }

    pub fn load_table<F: ScalarField>(
        &self,
        layouter: &mut impl Layouter<F>,
    ) -> Result<(), Error> {
        layouter.assign_table(
            || "spread table",
            |mut table| {
                for dense_val in 0u64..(1u64 << self.max_bits) {
                    let idx = dense_val as usize;
                    table.assign_cell(
                        || "tag",
                        self.tag,
                        idx,
                        || Value::known(F::from(bit_length(dense_val))),
                    )?;
                    table.assign_cell(
                        || "dense",
                        self.dense,
                        idx,
                        || Value::known(F::from(dense_val)),
                    )?;
                    table.assign_cell(
                        || "spread",
                        self.spread,
                        idx,
                        || Value::known(F::from(spread_bits(dense_val))),
                    )?;
                }
                Ok(())
            },
        )
    }
}

/// `dense`'s bit-length: `0` for `dense == 0`, else the position of the
/// highest set bit plus one (so `dense < 2^bit_length(dense)` always).
pub fn bit_length(dense: u64) -> u64 {
    64 - dense.leading_zeros() as u64
}

/// Interleaves `dense`'s bits with zeros: bit `i` of `dense` becomes bit
/// `2*i` of the result.
pub fn spread_bits(dense: u64) -> u64 {
    let mut x = dense;
    let mut result = 0u64;
    let mut i = 0u32;
    while x != 0 {
        if x & 1 == 1 {
            result |= 1 << (2 * i);
        }
        x >>= 1;
        i += 1;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_spread_bits_matches_definition() {
        assert_eq!(spread_bits(0b0), 0b0);
        assert_eq!(spread_bits(0b1), 0b01);
        assert_eq!(spread_bits(0b10), 0b0100);
        assert_eq!(spread_bits(0b11), 0b0101);
        assert_eq!(spread_bits(0b101), 0b010001);
        assert_eq!(spread_bits(0xffff), 0x5555_5555);
    }

    #[test]
    fn test_bit_length() {
        assert_eq!(bit_length(0), 0);
        assert_eq!(bit_length(1), 1);
        assert_eq!(bit_length(2), 2);
        assert_eq!(bit_length(3), 2);
        assert_eq!(bit_length(4), 3);
        assert_eq!(bit_length(0xffff), 16);
    }
}
