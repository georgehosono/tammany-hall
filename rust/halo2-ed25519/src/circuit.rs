//! Custom top-level `Circuit`: `BaseCircuitBuilder` (all the existing
//! gate/range-check machinery, reused unmodified) plus two extra lookup
//! tables -- the spread table ([`crate::spread::table::SpreadTableConfig`])
//! and the extraction table ([`crate::spread::extract::ExtractTableConfig`])
//! -- composed via the standard halo2 "compose chip configs on one
//! `ConstraintSystem`" idiom. This does *not* require forking `halo2-base`:
//! `BaseConfig::configure` is a plain public function, and
//! `ConstraintSystem::lookup` can be called any number of times against
//! independent column sets.

use halo2_base::{
    gates::{
        circuit::{
            builder::BaseCircuitBuilder, BaseCircuitParams, BaseConfig, CircuitBuilderStage,
            MaybeRangeConfig,
        },
        flex_gate::MultiPhaseThreadBreakPoints,
    },
    halo2_proofs::{
        circuit::{Layouter, SimpleFloorPlanner},
        plonk::{Circuit, ConstraintSystem, Error},
    },
    utils::ScalarField,
    virtual_region::{lookups::LookupAnyManager, manager::VirtualRegionManager},
};

use crate::spread::{extract::ExtractTableConfig, table::SpreadTableConfig};

/// Every "piece" used by the spread-table SHA-512 gadget is at most this
/// many bits wide. This bounds the spread table to `2^SPREAD_MAX_BITS` rows
/// and, more importantly, the extraction table to `2^(2*SPREAD_MAX_BITS)`
/// rows -- the extraction table's `2P`-bit input width (not the forward
/// spread table's own capacity) is the real ceiling on piece width for this
/// technique. 8 keeps the extraction table at a manageable 65536 rows.
pub const SPREAD_MAX_BITS: usize = 8;

#[derive(Clone, Default, Debug)]
pub struct Sha512CircuitParams {
    pub base: BaseCircuitParams,
    pub num_spread_advice: usize,
    pub num_extract_advice: usize,
}

#[derive(Clone, Debug)]
pub struct Sha512Config<F: ScalarField> {
    pub base: BaseConfig<F>,
    pub spread: SpreadTableConfig,
    pub extract: ExtractTableConfig,
}

pub struct Sha512CircuitBuilder<F: ScalarField> {
    pub base: BaseCircuitBuilder<F>,
    pub spread_manager: LookupAnyManager<F, 3>,
    pub extract_manager: LookupAnyManager<F, 3>,
    /// Populated by `calculate_params`/`prover` -- **not** derivable on
    /// demand, so `Circuit::params()` (which halo2 calls internally, e.g.
    /// from `keygen_vk`, to re-derive the config) reads this stored value
    /// rather than recomputing it. Getting this wrong silently under-sizes
    /// the lookup advice columns for real proving (though not for
    /// `MockProver`, which doesn't round-trip through `params()` the same
    /// way) -- caught while wiring up real-prover benchmarking.
    extra_params: Sha512ExtraParams,
}

#[derive(Clone, Default, Debug)]
struct Sha512ExtraParams {
    num_spread_advice: usize,
    num_extract_advice: usize,
}

impl<F: ScalarField> Sha512CircuitBuilder<F> {
    pub fn new(witness_gen_only: bool) -> Self {
        let base = BaseCircuitBuilder::new(witness_gen_only);
        let spread_manager =
            LookupAnyManager::new(witness_gen_only, base.core().copy_manager.clone());
        let extract_manager =
            LookupAnyManager::new(witness_gen_only, base.core().copy_manager.clone());
        Self { base, spread_manager, extract_manager, extra_params: Default::default() }
    }

    pub fn from_stage(stage: CircuitBuilderStage) -> Self {
        let mut builder = Self::new(stage.witness_gen_only());
        builder.base = builder.base.unknown(stage == CircuitBuilderStage::Keygen);
        builder
    }

    /// Rebuilds a prover-stage instance from previously computed params and
    /// break points (mirrors `BaseCircuitBuilder::prover`).
    pub fn prover(config_params: Sha512CircuitParams, break_points: MultiPhaseThreadBreakPoints) -> Self {
        let mut builder = Self::new(true);
        builder.base = builder.base.use_params(config_params.base).use_break_points(break_points);
        builder.extra_params = Sha512ExtraParams {
            num_spread_advice: config_params.num_spread_advice,
            num_extract_advice: config_params.num_extract_advice,
        };
        builder
    }

    /// Sizes the circuit (same two-pass Keygen -> `calculate_params` ->
    /// Prover flow used throughout this codebase for `BaseCircuitBuilder`).
    /// Stores the result on `self` so a subsequent `Circuit::params()` call
    /// (made internally by halo2, not by application code) sees it.
    pub fn calculate_params(&mut self, minimum_rows: Option<usize>) -> Sha512CircuitParams {
        let base = self.base.calculate_params(minimum_rows);
        let usable_rows = (1usize << base.k) - minimum_rows.unwrap_or(0);
        let num_spread_advice = self.spread_manager.num_advice_chunks(usable_rows);
        let num_extract_advice = self.extract_manager.num_advice_chunks(usable_rows);
        self.extra_params = Sha512ExtraParams { num_spread_advice, num_extract_advice };
        Sha512CircuitParams { base, num_spread_advice, num_extract_advice }
    }
}

impl<F: ScalarField> Circuit<F> for Sha512CircuitBuilder<F> {
    type Config = Sha512Config<F>;
    type FloorPlanner = SimpleFloorPlanner;
    type Params = Sha512CircuitParams;

    fn params(&self) -> Self::Params {
        Sha512CircuitParams {
            base: self.base.config_params.clone(),
            num_spread_advice: self.extra_params.num_spread_advice,
            num_extract_advice: self.extra_params.num_extract_advice,
        }
    }

    fn without_witnesses(&self) -> Self {
        unimplemented!()
    }

    fn configure_with_params(meta: &mut ConstraintSystem<F>, params: Self::Params) -> Self::Config {
        let base = BaseConfig::configure(meta, params.base);
        let spread =
            SpreadTableConfig::configure(meta, SPREAD_MAX_BITS, params.num_spread_advice.max(1));
        let extract = ExtractTableConfig::configure(
            meta,
            SPREAD_MAX_BITS,
            params.num_extract_advice.max(1),
        );
        Sha512Config { base, spread, extract }
    }

    fn configure(_: &mut ConstraintSystem<F>) -> Self::Config {
        unreachable!("use configure_with_params");
    }

    fn synthesize(&self, config: Self::Config, mut layouter: impl Layouter<F>) -> Result<(), Error> {
        if let MaybeRangeConfig::WithRange(range_config) = &config.base.base {
            range_config.load_lookup_table(&mut layouter).expect("range lookup table load failed");
        } else {
            assert!(
                self.base.lookup_manager().iter().all(|lm| lm.total_rows() == 0),
                "range lookups were queued but the circuit was configured without a RangeConfig"
            );
        }
        config.spread.load_table(&mut layouter).expect("spread lookup table load failed");
        config.extract.load_table(&mut layouter).expect("extract lookup table load failed");

        layouter
            .assign_region(
                || "Sha512CircuitBuilder generated circuit",
                |mut region| {
                    let usable_rows = config.base.gate().max_rows;
                    self.base.core().phase_manager[0].assign_raw(
                        &(config.base.gate().basic_gates[0].clone(), usable_rows),
                        &mut region,
                    );
                    if let MaybeRangeConfig::WithRange(range_config) = &config.base.base {
                        self.base.assign_lookups_in_phase(range_config, &mut region, 0);
                    }
                    self.spread_manager.assign_raw(&config.spread.lookup_advice, &mut region);
                    self.extract_manager.assign_raw(&config.extract.lookup_advice, &mut region);
                    if !self.base.witness_gen_only() {
                        self.base
                            .core()
                            .copy_manager
                            .assign_raw(config.base.constants(), &mut region);
                    }
                    Ok(())
                },
            )
            .unwrap();

        self.base.assign_instances(&config.base.instance, layouter.namespace(|| "expose"));
        Ok(())
    }
}
