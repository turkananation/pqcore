//! ML-DSA sampling property tests.

use pqcore_mldsa::ntt::N;
use pqcore_mldsa::reduce::Q;
use pqcore_mldsa::sampling::{expand_mask, rej_bounded_poly, rej_ntt_poly, sample_in_ball};
use pqcore_types::Result;

// REQ: PQC-ALG-002
#[test]
fn rej_ntt_is_canonical_and_deterministic() -> Result<()> {
    let rho = [7_u8; 32];
    let first = rej_ntt_poly(&rho, 1, 2)?;
    let second = rej_ntt_poly(&rho, 1, 2)?;
    assert_eq!(first, second);
    for coefficient in first {
        let unsigned = u32::from_ne_bytes(coefficient.to_ne_bytes());
        assert!(unsigned < Q);
    }
    let other = rej_ntt_poly(&rho, 2, 1)?;
    assert_ne!(first, other);
    Ok(())
}

// REQ: PQC-ALG-002
#[test]
fn rej_bounded_stays_within_eta() -> Result<()> {
    let seed = [0x33_u8; 64];
    for eta in [2_u32, 4_u32] {
        let poly = rej_bounded_poly(&seed, 3, eta)?;
        let bound = i32::try_from(eta).unwrap_or_default();
        for coefficient in poly {
            assert!(coefficient >= bound.wrapping_neg());
            assert!(coefficient <= bound);
        }
    }
    assert!(rej_bounded_poly(&seed, 3, 3).is_err());
    Ok(())
}

// REQ: PQC-ALG-002
#[test]
fn expand_mask_respects_gamma1_bounds() -> Result<()> {
    let rho = [0x21_u8; 64];
    for gamma1 in [1_i32.wrapping_shl(17), 1_i32.wrapping_shl(19)] {
        let mut polys = [[0_i32; N]; 4];
        expand_mask(&rho, 5, gamma1, &mut polys)?;
        for poly in polys {
            for coefficient in poly {
                assert!(coefficient > gamma1.wrapping_neg());
                assert!(coefficient <= gamma1);
            }
        }
    }
    let mut polys = [[0_i32; N]; 1];
    assert!(expand_mask(&rho, 0, 1, &mut polys).is_err());
    Ok(())
}

// REQ: PQC-ALG-002
#[test]
fn sample_in_ball_has_tau_signed_nonzero_coefficients() -> Result<()> {
    let rho = [0x55_u8; 32];
    for tau in [39_u32, 49, 60] {
        let poly = sample_in_ball(&rho, tau)?;
        let mut nonzero = 0_usize;
        for coefficient in poly {
            if coefficient != 0 {
                assert!(coefficient == 1 || coefficient == -1);
                nonzero = nonzero.wrapping_add(1);
            }
        }
        assert_eq!(u32::try_from(nonzero).unwrap_or_default(), tau);
    }
    assert!(sample_in_ball(&rho, 257).is_err());
    Ok(())
}
