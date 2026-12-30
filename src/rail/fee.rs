#![forbid(unsafe_code)]

pub const TEMPO_EXPIRING_NONCE_MASK: u64 = 0x0000_ffff_ffff_ffff;
pub const TEMPO_ATTODOLLARS_PER_ATOMIC_UNIT: u128 = 1_000_000_000_000;

pub const fn tempo_worst_case_fee_atomic(gas_limit: u64, max_fee_per_gas: u64) -> Option<u64> {
    let attodollars = (gas_limit as u128).saturating_mul(max_fee_per_gas as u128);
    let atomic = attodollars.div_ceil(TEMPO_ATTODOLLARS_PER_ATOMIC_UNIT);
    if atomic > i64::MAX as u128 {
        None
    } else {
        Some(atomic as u64)
    }
}

pub const fn mask_tempo_expiring_nonce(raw: u64) -> u64 {
    raw & TEMPO_EXPIRING_NONCE_MASK
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn tempo_fee_bound_ceiling_and_overflow_boundaries() {
        let gas: u64 = kani::any();
        let fee: u64 = kani::any();
        let near_unit = (999_999_999_996..=1_000_000_000_004).contains(&fee);
        let near_mainnet =
            (199_998..=200_002).contains(&gas) && (19_999_999_998..=20_000_000_002).contains(&fee);
        let near_i64_cliff =
            ((i64::MAX as u64) - 2..=(i64::MAX as u64) + 2).contains(&gas) && near_unit;
        let near_u64_max = gas >= u64::MAX - 2 && fee >= u64::MAX - 2;
        kani::assume(
            (gas <= 63 && fee <= 63)
                || (gas <= 15 && near_unit)
                || near_mainnet
                || near_i64_cliff
                || near_u64_max,
        );
        let exact = (gas as u128).saturating_mul(fee as u128);
        let res = tempo_worst_case_fee_atomic(gas, fee);
        match res {
            Some(bound) => {
                assert!(bound <= i64::MAX as u64);
                let covered = (bound as u128).saturating_mul(TEMPO_ATTODOLLARS_PER_ATOMIC_UNIT);
                assert!(covered >= exact);
                if bound > 0 {
                    let prev =
                        ((bound - 1) as u128).saturating_mul(TEMPO_ATTODOLLARS_PER_ATOMIC_UNIT);
                    assert!(prev < exact);
                }
            }
            None => {
                assert!(
                    exact > (i64::MAX as u128).saturating_mul(TEMPO_ATTODOLLARS_PER_ATOMIC_UNIT)
                );
            }
        }
        kani::cover!(res.is_none());
        kani::cover!(res == Some(0));
        kani::cover!(res == Some(i64::MAX as u64));
        kani::cover!(matches!(res, Some(v) if v > 0 && v < i64::MAX as u64));
    }

    #[kani::proof]
    fn tempo_expiring_nonce_mask_bounds_to_48_bits() {
        let raw: u64 = kani::any();
        let masked = mask_tempo_expiring_nonce(raw);
        assert!(masked <= TEMPO_EXPIRING_NONCE_MASK);
        assert_eq!(masked >> 48, 0);
    }
}
