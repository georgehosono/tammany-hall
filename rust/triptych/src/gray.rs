//! Reflected mixed-radix Gray code generation, ported from the reference
//! Python implementation's `gray()` generator.
//!
//! Triptych indexes the `N = 2^m` public keys/commitments by their base-2
//! digit decomposition, but visits those decompositions in *Gray-code*
//! order rather than counting order: each successive index's decomposition
//! differs from the previous one in exactly one digit. That's what lets the
//! verifier update its running coefficient product `t` in O(1) per index
//! (via a single scalar inversion and multiplication) instead of
//! recomputing an m-term product from scratch every time - the entire
//! reason this construction is efficient. The base is kept as a runtime
//! parameter (matching the reference) even though Triptych only ever calls
//! it with a base of 2.

/// The state of a base-`n`, `k`-digit reflected Gray code counter, plus the
/// per-digit direction (+1/-1) used to decide which digit changes next.
///
/// Mirrors the `g`/`u` arrays in the reference `gray()` generator. `g` (and
/// `u`) carry one extra sentinel digit beyond the `k` real digits - required
/// by the direction-reversal algorithm to always find a valid next digit to
/// change.
struct GrayCode {
    n: i64,
    digits: Vec<i64>,
    directions: Vec<i64>,
}

impl GrayCode {
    fn new(n: i64, k: usize) -> Self {
        Self {
            n,
            digits: vec![0; k + 1],
            directions: vec![1; k + 1],
        }
    }

    /// Advances to the next digit vector in Gray-code order, returning the
    /// transition that was applied: `(changed_index, old_value, new_value)`.
    fn advance(&mut self) -> (usize, i64, i64) {
        let mut i = 0;
        let mut next = self.digits[0] + self.directions[0];
        while next >= self.n || next < 0 {
            self.directions[i] = -self.directions[i];
            i += 1;
            next = self.digits[i] + self.directions[i];
        }
        let old = self.digits[i];
        self.digits[i] = next;
        (i, old, next)
    }

    /// The current `k` real digits (excluding the sentinel).
    fn digits(&self) -> &[i64] {
        &self.digits[..self.digits.len() - 1]
    }
}

/// Yields the base-`n`, `k`-digit Gray-code transition sequence for
/// positions `0..n^k`, matching `gray(n, k)` (with `v=None`) in the
/// reference implementation.
///
/// The item at position 0 is the placeholder `(0, 0, 0)`, describing the
/// initial all-zero digit vector (no digit has changed yet). Applying the
/// item at position `p` to a digit vector that has already had items
/// `0..p` applied produces the Gray-code digit vector for position `p`.
pub(crate) fn gray_transitions(n: i64, k: usize) -> impl Iterator<Item = (usize, i64, i64)> {
    let total = (n as u64).pow(k as u32);
    let mut code = GrayCode::new(n, k);
    let mut next = (0usize, 0i64, 0i64);
    (0..total).map(move |_| {
        let current = next;
        next = code.advance();
        current
    })
}

/// Returns the base-`n`, `k`-digit Gray-code digit vector for position `v`,
/// matching `next(gray(n, k, v))` in the reference implementation.
pub(crate) fn gray_digits(n: i64, k: usize, v: u64) -> Vec<i64> {
    let mut code = GrayCode::new(n, k);
    for _ in 0..v {
        code.advance();
    }
    code.digits().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Applying every transition from `gray_transitions` in order must
    /// reproduce `gray_digits` at every position, and every position's
    /// digit vector must be the base-`n` representation of *some* distinct
    /// value in `0..n^k` (Gray codes are a bijection on that range, just
    /// not in counting order).
    #[test]
    fn transitions_match_digits_and_cover_all_values() {
        let n = 2i64;
        let k = 5usize;

        let mut digits = vec![0i64; k];
        let mut seen = std::collections::HashSet::new();
        for (position, (i, old, new)) in gray_transitions(n, k).enumerate() {
            if position > 0 {
                assert_eq!(
                    digits[i], old,
                    "transition's old value must match current state"
                );
            }
            digits[i] = new;

            assert_eq!(digits, gray_digits(n, k, position as u64));

            let value: i64 = digits.iter().rev().fold(0, |acc, &d| acc * n + d);
            assert!(seen.insert(value), "Gray code must not repeat a value");
        }
        assert_eq!(seen.len(), 1usize << k);
    }
}
