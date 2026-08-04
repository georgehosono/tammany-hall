//! Second lookup table: extracts XOR/majority bits from a *sum* of spread
//! values. For up to 3 dense P-bit values `a,b,(c)`, `spread(a)+spread(b)+spread(c)`
//! (plain field addition -- each 2-bit slot holds a small count in `{0,1,2,3}`
//! with no cross-slot carry, since spreading leaves a `0` bit between every
//! data bit) is a `2P`-bit "combined" value whose:
//! - even bit positions give `a XOR b (XOR c)` -- slot value mod 2
//! - odd bit positions give `AND(a,b)` for 2 inputs, or `Maj(a,b,c)` for 3 --
//!   floor(slot value / 2)
//!
//! This needs a *separate* table from the forward spread table
//! ([`super::table::SpreadTableConfig`]): its input is a sum of spread
//! values, not a valid single spread, so it ranges over all of `[0, 2^2P)`,
//! not just achievable spreads. Since the combined value is `2P` bits for a
//! `P`-bit piece, `P` must stay small (`P <= 8` keeps this table at `<= 2^16`
//! rows) even though the forward spread table alone could handle `P` up to
//! 16 -- this is the real ceiling on chunk width for this technique, not the
//! forward table's own capacity.

use halo2_base::halo2_proofs::{
    circuit::{Layouter, Value},
    plonk::{Advice, Column, ConstraintSystem, Error, TableColumn},
    poly::Rotation,
};
use halo2_base::{
    gates::GateChip, utils::BigPrimeField, virtual_region::lookups::LookupAnyManager,
    AssignedValue, Context,
};
use halo2_base::utils::ScalarField;

#[derive(Clone, Debug)]
pub struct ExtractTableConfig {
    pub combined: TableColumn,
    pub even: TableColumn,
    pub odd: TableColumn,
    pub lookup_advice: Vec<[Column<Advice>; 3]>,
    pub max_bits: usize, // P: combined ranges over [0, 2^(2P))
}

impl ExtractTableConfig {
    pub fn configure<F: ScalarField>(
        meta: &mut ConstraintSystem<F>,
        max_bits: usize,
        num_advice_triples: usize,
    ) -> Self {
        assert!(2 * max_bits <= 16, "combined-sum table would exceed 2^16 rows");
        let combined = meta.lookup_table_column();
        let even = meta.lookup_table_column();
        let odd = meta.lookup_table_column();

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
            meta.lookup("extract table", |meta| {
                let c = meta.query_advice(cols[0], Rotation::cur());
                let e = meta.query_advice(cols[1], Rotation::cur());
                let o = meta.query_advice(cols[2], Rotation::cur());
                vec![(c, combined), (e, even), (o, odd)]
            });
        }

        Self { combined, even, odd, lookup_advice, max_bits }
    }

    pub fn load_table<F: ScalarField>(
        &self,
        layouter: &mut impl Layouter<F>,
    ) -> Result<(), Error> {
        layouter.assign_table(
            || "extract table",
            |mut table| {
                for combined_val in 0u64..(1u64 << (2 * self.max_bits)) {
                    let idx = combined_val as usize;
                    let (even_val, odd_val) = extract_even_odd(combined_val, self.max_bits);
                    table.assign_cell(
                        || "combined",
                        self.combined,
                        idx,
                        || Value::known(F::from(combined_val)),
                    )?;
                    table.assign_cell(
                        || "even",
                        self.even,
                        idx,
                        || Value::known(F::from(even_val)),
                    )?;
                    table.assign_cell(
                        || "odd",
                        self.odd,
                        idx,
                        || Value::known(F::from(odd_val)),
                    )?;
                }
                Ok(())
            },
        )
    }
}

#[derive(Clone)]
pub struct ExtractChip<'a, F: BigPrimeField> {
    pub gate: &'a GateChip<F>,
    lookup_manager: LookupAnyManager<F, 3>,
    max_bits: usize,
}

impl<'a, F: BigPrimeField> ExtractChip<'a, F> {
    pub fn new(gate: &'a GateChip<F>, lookup_manager: LookupAnyManager<F, 3>, max_bits: usize) -> Self {
        Self { gate, lookup_manager, max_bits }
    }

    /// `combined` must be the plain field sum of 2 or 3 spread values from
    /// pieces each `<= max_bits` bits wide (the caller is responsible for
    /// computing that sum via ordinary field addition -- this chip only
    /// handles the lookup-based extraction). Returns `(even, odd)`: for a
    /// 2-piece sum, `(XOR, AND)`; for a 3-piece sum, `(XOR3, Maj)`.
    pub fn extract(
        &self,
        ctx: &mut Context<F>,
        combined: AssignedValue<F>,
    ) -> (AssignedValue<F>, AssignedValue<F>) {
        let combined_native: u64 = halo2_base::utils::fe_to_biguint(combined.value())
            .try_into()
            .expect("combined spread-sum does not fit in u64");
        assert!(
            combined_native < (1u64 << (2 * self.max_bits)),
            "combined value out of range for this extract table"
        );
        let (even_val, odd_val) = extract_even_odd(combined_native, self.max_bits);

        let even = ctx.load_witness(F::from(even_val));
        let odd = ctx.load_witness(F::from(odd_val));
        self.lookup_manager.add_lookup(ctx.tag(), [combined, even, odd]);
        (even, odd)
    }
}

/// Splits `combined` (`num_pieces` 2-bit slots, LSB-first) into its even-bit
/// dense value (slot value mod 2, per slot) and odd-bit dense value (slot
/// value / 2, per slot).
pub fn extract_even_odd(combined: u64, num_pieces: usize) -> (u64, u64) {
    let mut even = 0u64;
    let mut odd = 0u64;
    for i in 0..num_pieces {
        let slot = (combined >> (2 * i)) & 0b11;
        even |= (slot & 1) << i;
        odd |= (slot >> 1) << i;
    }
    (even, odd)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spread::table::spread_bits;

    #[test]
    fn test_extract_matches_two_way_xor_and() {
        for a in 0u64..16 {
            for b in 0u64..16 {
                let combined = spread_bits(a) + spread_bits(b);
                let (even, odd) = extract_even_odd(combined, 4);
                assert_eq!(even, a ^ b, "xor mismatch a={a} b={b}");
                assert_eq!(odd, a & b, "and mismatch a={a} b={b}");
            }
        }
    }

    #[test]
    fn test_extract_matches_three_way_xor_and_maj() {
        for a in 0u64..8 {
            for b in 0u64..8 {
                for c in 0u64..8 {
                    let combined = spread_bits(a) + spread_bits(b) + spread_bits(c);
                    let (even, odd) = extract_even_odd(combined, 3);
                    let expected_xor = a ^ b ^ c;
                    let expected_maj = (a & b) | (a & c) | (b & c);
                    assert_eq!(even, expected_xor, "xor3 mismatch a={a} b={b} c={c}");
                    assert_eq!(odd, expected_maj, "maj mismatch a={a} b={b} c={c}");
                }
            }
        }
    }
}
