use std::time::Instant;

fn main() {
    ed25519_arkworks::spike();

    let start = Instant::now();
    ed25519_arkworks::spike_scalar_mul();
    println!("variable-base scalar_mul wall time: {:?}", start.elapsed());

    let start = Instant::now();
    ed25519_arkworks::spike_fixed_base_scalar_mul();
    println!("fixed-base scalar_mul wall time: {:?}", start.elapsed());

    for window_bits in [5, 6, 7, 8, 9, 10] {
        let start = Instant::now();
        ed25519_arkworks::spike_windowed_fixed_base_scalar_mul(window_bits);
        println!("windowed(w={window_bits}) wall time: {:?}", start.elapsed());
    }
}
