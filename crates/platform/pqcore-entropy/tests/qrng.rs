//! Mock-transport tests for the ID Quantique QRNG adapter.

use pqcore_entropy::{
    CheckedEntropy, HealthTestConfig, IdQuantiqueQrng, QrngStatus, QrngTransport,
};
use pqcore_types::error::Error;
use pqcore_types::{ErrorCode, Result};

#[derive(Clone, Copy)]
enum Fault {
    None,
    StatusError,
    Unhealthy,
    StatusFailsAfter(usize),
    ZeroReadAfter(usize),
    OversizeAfter(usize),
    ReadErrorAfter(usize),
}

struct MockTransport {
    state: u32,
    status_calls: usize,
    read_calls: usize,
    max_chunk: usize,
    fault: Fault,
    last_target_lengths: [usize; 16],
}

impl MockTransport {
    const fn healthy(seed: u32, max_chunk: usize) -> Self {
        Self {
            state: seed,
            status_calls: 0,
            read_calls: 0,
            max_chunk,
            fault: Fault::None,
            last_target_lengths: [0; 16],
        }
    }

    const fn faulty(seed: u32, fault: Fault) -> Self {
        Self {
            state: seed,
            status_calls: 0,
            read_calls: 0,
            max_chunk: 64,
            fault,
            last_target_lengths: [0; 16],
        }
    }

    fn next_byte(&mut self) -> u8 {
        self.state = self
            .state
            .wrapping_mul(1_664_525)
            .wrapping_add(1_013_904_223);
        u8::try_from(self.state.wrapping_shr(16) & 0xFF).unwrap_or_default()
    }
}

impl QrngTransport for MockTransport {
    fn status(&mut self) -> Result<QrngStatus> {
        self.status_calls = self.status_calls.saturating_add(1);
        match self.fault {
            Fault::StatusError => Err(Error::internal(0x0E31)),
            Fault::Unhealthy => Ok(QrngStatus {
                ready: false,
                error_flags: 0,
            }),
            Fault::StatusFailsAfter(limit) if self.status_calls > limit => Ok(QrngStatus {
                ready: true,
                error_flags: 0x01,
            }),
            _ => Ok(QrngStatus {
                ready: true,
                error_flags: 0,
            }),
        }
    }

    fn read_raw(&mut self, out: &mut [u8]) -> Result<usize> {
        self.read_calls = self.read_calls.saturating_add(1);
        let slot = self.read_calls.saturating_sub(1);
        if let Some(entry) = self.last_target_lengths.get_mut(slot) {
            *entry = out.len();
        }
        match self.fault {
            Fault::ReadErrorAfter(limit) if self.read_calls > limit => {
                return Err(Error::internal(0x0E32));
            }
            Fault::ZeroReadAfter(limit) if self.read_calls > limit => return Ok(0),
            Fault::OversizeAfter(limit) if self.read_calls > limit => {
                return Ok(out.len().saturating_add(1));
            }
            _ => {}
        }
        let count = out.len().min(self.max_chunk);
        let prefix = out
            .get_mut(..count)
            .ok_or_else(|| Error::internal(0x0E33))?;
        for byte in prefix.iter_mut() {
            *byte = self.next_byte();
        }
        Ok(count)
    }
}

// REQ: PQC-FIPS-009
#[test]
fn startup_gates_reads_and_chunked_assembly_checks_status() -> Result<()> {
    let mut device = IdQuantiqueQrng::new(MockTransport::healthy(0x1234, 7));
    let mut out = [0_u8; 70];
    assert_eq!(
        device.fill_raw(&mut out).err().map(|error| error.code()),
        Some(ErrorCode::InvalidState)
    );
    assert_eq!(device.transport().status_calls, 0);
    device.startup()?;
    assert!(device.is_started());
    assert!(!device.is_latched());
    device.fill_raw(&mut out)?;
    let transport = device.transport();
    assert!(out.iter().any(|byte| *byte != 0));
    assert!(transport.status_calls >= 2);
    assert!(transport.read_calls >= 2);
    for length in transport.last_target_lengths.iter() {
        assert!(*length <= 64);
    }
    Ok(())
}

// REQ: PQC-FIPS-009
#[test]
fn unhealthy_or_failing_status_latches() -> Result<()> {
    let mut unhealthy = IdQuantiqueQrng::new(MockTransport::faulty(1, Fault::Unhealthy));
    assert_eq!(
        unhealthy.startup().err().map(|error| error.code()),
        Some(ErrorCode::EntropyFailure)
    );
    assert!(unhealthy.is_latched());
    assert_eq!(
        unhealthy.startup().err().map(|error| error.code()),
        Some(ErrorCode::EntropyFailure)
    );
    let mut status_error = IdQuantiqueQrng::new(MockTransport::faulty(2, Fault::StatusError));
    assert_eq!(
        status_error.startup().err().map(|error| error.code()),
        Some(ErrorCode::EntropyFailure)
    );
    assert!(status_error.is_latched());

    let mut before = IdQuantiqueQrng::new(MockTransport::faulty(3, Fault::StatusFailsAfter(1)));
    before.startup()?;
    let mut out = [0_u8; 8];
    assert_eq!(
        before.fill_raw(&mut out).err().map(|error| error.code()),
        Some(ErrorCode::EntropyFailure)
    );
    assert!(before.is_latched());
    assert_eq!(before.transport().read_calls, 0);
    let mut after = IdQuantiqueQrng::new(MockTransport::faulty(4, Fault::StatusFailsAfter(2)));
    after.startup()?;
    assert_eq!(
        after.fill_raw(&mut out).err().map(|error| error.code()),
        Some(ErrorCode::EntropyFailure)
    );
    assert!(after.is_latched());
    assert_eq!(after.transport().read_calls, 1);
    Ok(())
}

// REQ: PQC-FIPS-009
#[test]
fn zero_oversize_and_transport_errors_latch() -> Result<()> {
    for fault in [
        Fault::ZeroReadAfter(0),
        Fault::OversizeAfter(0),
        Fault::ReadErrorAfter(0),
    ] {
        let mut device = IdQuantiqueQrng::new(MockTransport::faulty(5, fault));
        device.startup()?;
        let mut out = [0_u8; 16];
        assert_eq!(
            device.fill_raw(&mut out).err().map(|error| error.code()),
            Some(ErrorCode::EntropyFailure)
        );
        assert!(device.is_latched());
        let reads_before = device.transport().read_calls;
        assert_eq!(
            device.fill_raw(&mut out).err().map(|error| error.code()),
            Some(ErrorCode::EntropyFailure)
        );
        assert_eq!(device.transport().read_calls, reads_before);
    }
    Ok(())
}

// REQ: PQC-FIPS-009
#[test]
fn checked_entropy_over_qrng_conditions_after_startup() -> Result<()> {
    let mut device = IdQuantiqueQrng::new(MockTransport::healthy(0x42, 9));
    device.startup()?;
    let mut checked = CheckedEntropy::new(device, HealthTestConfig::default(), b"qrng-test")?;
    let mut out = [0_u8; 32];
    checked.fill(&mut out)?;
    assert!(checked.started());
    assert!(out.iter().any(|byte| *byte != 0));

    let unstarted = IdQuantiqueQrng::new(MockTransport::healthy(0x43, 9));
    let mut blocked = CheckedEntropy::new(unstarted, HealthTestConfig::default(), b"qrng-test")?;
    assert_eq!(
        blocked.fill(&mut out).err().map(|error| error.code()),
        Some(ErrorCode::InvalidState)
    );
    assert!(blocked.latched());
    Ok(())
}
