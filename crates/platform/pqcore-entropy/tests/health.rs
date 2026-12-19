//! Health-test and conditioning unit tests.

use pqcore_entropy::{
    AdaptiveProportionTest, HealthMonitor, HealthTestConfig, RepetitionCountTest, condition_entropy,
};
use pqcore_hash::Shake256;
use pqcore_types::ErrorCode;

// REQ: PQC-FIPS-009
#[test]
fn repetition_count_rejects_runs_at_cutoff() -> pqcore_types::Result<()> {
    let mut test = RepetitionCountTest::new(4)?;
    assert!(test.observe(1).is_ok());
    assert!(test.observe(1).is_ok());
    assert!(test.observe(1).is_ok());
    let failure = test.observe(1).err().map(|error| error.code());
    assert_eq!(failure, Some(ErrorCode::EntropyFailure));
    let mut varied = RepetitionCountTest::new(4)?;
    for sample in [0_u8, 1, 0, 1, 0, 1] {
        assert!(varied.observe(sample).is_ok());
    }
    assert_eq!(
        RepetitionCountTest::new(1).err().map(|error| error.code()),
        Some(ErrorCode::InvalidArgument)
    );
    Ok(())
}

// REQ: PQC-FIPS-009
#[test]
fn adaptive_proportion_resets_windows_and_detects_imbalance() -> pqcore_types::Result<()> {
    let mut test = AdaptiveProportionTest::new(8, 4)?;
    assert!(test.observe(1).is_ok());
    assert!(test.observe(1).is_ok());
    assert!(test.observe(1).is_ok());
    let failure = test.observe(1).err().map(|error| error.code());
    assert_eq!(failure, Some(ErrorCode::EntropyFailure));

    let mut window_reset = AdaptiveProportionTest::new(4, 3)?;
    for sample in [1_u8, 2, 3, 4, 1, 2, 3, 4, 7, 7] {
        assert!(window_reset.observe(sample).is_ok());
    }
    assert_eq!(
        window_reset.observe(7).err().map(|error| error.code()),
        Some(ErrorCode::EntropyFailure)
    );
    assert_eq!(
        AdaptiveProportionTest::new(1, 1)
            .err()
            .map(|error| error.code()),
        Some(ErrorCode::InvalidArgument)
    );
    assert_eq!(
        AdaptiveProportionTest::new(4, 5)
            .err()
            .map(|error| error.code()),
        Some(ErrorCode::InvalidArgument)
    );
    Ok(())
}

// REQ: PQC-FIPS-009
#[test]
fn health_monitor_tracks_distinct_symbols() -> pqcore_types::Result<()> {
    let config = HealthTestConfig {
        repetition_cutoff: 4,
        adaptive_window: 16,
        adaptive_cutoff: 8,
        startup_samples: 16,
        startup_distinct_min: 2,
    };
    let mut monitor = HealthMonitor::new(config)?;
    monitor.observe(0x11)?;
    monitor.observe(0x11)?;
    monitor.observe(0x22)?;
    monitor.observe(0x11)?;
    assert_eq!(monitor.distinct_symbols(), 2);
    let mut invalid = config;
    invalid.adaptive_cutoff = 0;
    assert_eq!(
        HealthMonitor::new(invalid).err().map(|error| error.code()),
        Some(ErrorCode::InvalidArgument)
    );
    Ok(())
}

// REQ: PQC-FIPS-009
#[test]
fn conditioning_is_domain_separated_and_length_framed() -> pqcore_types::Result<()> {
    let raw = [0x5A_u8; 32];
    let mut first = [0_u8; 32];
    let mut second = [0_u8; 32];
    condition_entropy(&raw, b"platform-a", &mut first)?;
    condition_entropy(&raw, b"platform-b", &mut second)?;
    assert_ne!(first, second);

    let mut expected = [0_u8; 32];
    let mut shake = Shake256::new()?;
    shake.update(b"PQCore-Entropy-Conditioner-v1")?;
    shake.update(&10_u32.to_be_bytes())?;
    shake.update(b"platform-a")?;
    shake.update(&32_u64.to_be_bytes())?;
    shake.update(&raw)?;
    shake.squeeze(&mut expected)?;
    assert_eq!(first, expected);

    assert_eq!(
        condition_entropy(&[], b"p", &mut first)
            .err()
            .map(|e| e.code()),
        Some(ErrorCode::InvalidLength)
    );
    assert_eq!(
        condition_entropy(&raw, b"p", &mut [])
            .err()
            .map(|e| e.code()),
        Some(ErrorCode::InvalidLength)
    );
    Ok(())
}
