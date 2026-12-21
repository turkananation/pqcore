//! Reservation-token protocol for stateful signatures.
//!
//! # Why
//!
//! Reusing a one-time index of LMS/HSS or XMSS/XMSS^MT destroys the key. The
//! durable authority (`pqfoundry`) owns the monotonic counter; `pqcore-lms`
//! and `pqcore-xmss` may sign only with a token that the authority has already
//! made durable.
//!
//! # State machine
//!
//! ```text
//!            request                reserve (durable advance)
//!   Idle -------------> Requested ----------------------> Reserved
//!     ^                    |                                 |
//!     |       abort        |                                 | commit
//!     +--------------------+                                 v
//!     |                                                    Idle
//!     |                       burn / commit
//!     +<------------------------------------------------------+
//!
//!   crash: Requested -> Idle (RAM lost)
//!          Reserved  -> Idle (RAM lost, durable counter keeps the burned index)
//!   restore(snapshot): rejected when the snapshot is older than the floor
//! ```
//!
//! # Invariants
//!
//! 1. The durable counter advances **before** a token is returned, and it
//!    never decreases.
//! 2. A token is single-use: `commit` or `burn` consumes it, and the authority
//!    also rejects a second presentation.
//! 3. A crash between reserve and commit loses the token. The index stays
//!    consumed and is never reissued; the next reservation gets the successor.
//! 4. A token from an earlier boot, epoch, key, or authority generation is
//!    rejected as stale.
//! 5. Restoring a durable snapshot older than the highest sequence observed is
//!    rejected as a rollback.
//!
//! The process that owns the authority must persist the snapshot returned by
//! [`ReservationAuthority::snapshot`] in one-way storage (OTP/eFuse or a
//! dedicated monotonic counter) and restore it on boot. Saving it in RAM or a
//! rollbackable filesystem defeats invariant 5.

use crate::error::{AbiError, AbiResult};
use crate::key_handle::KeyHandle;

/// Durable counter value: ceremony epoch plus sequence.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReservationSnapshot {
    epoch: u64,
    sequence: u64,
}

impl ReservationSnapshot {
    /// Creates a snapshot.
    ///
    /// # Errors
    ///
    /// Rejects epoch zero; the epoch identifies one provisioning ceremony.
    pub const fn new(epoch: u64, sequence: u64) -> AbiResult<Self> {
        if epoch == 0 {
            return Err(AbiError::InvalidEpoch);
        }
        Ok(Self { epoch, sequence })
    }

    /// Returns the ceremony epoch.
    pub const fn epoch(self) -> u64 {
        self.epoch
    }

    /// Returns the next-unused index.
    pub const fn sequence(self) -> u64 {
        self.sequence
    }
}

/// Request to reserve one index for `key` in `epoch`.
///
/// A request carries no authority: it can only be exchanged for a token by the
/// authority that issued it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReservationRequest {
    key: KeyHandle,
    epoch: u64,
    id: u64,
}

impl ReservationRequest {
    /// Returns the key this request names.
    pub const fn key(self) -> KeyHandle {
        self.key
    }

    /// Returns the ceremony epoch.
    pub const fn epoch(self) -> u64 {
        self.epoch
    }

    /// Returns the request identifier.
    pub const fn id(self) -> u64 {
        self.id
    }
}

/// Durable reservation handed to a stateful signer.
///
/// Not `Clone` and not `Copy`: the signer flow is reserve, sign, then commit or
/// burn. The index is the irrecoverable value; it is exposed only through
/// [`ReservationToken::index`] and must not be logged in full next to a key
/// identity.
#[must_use]
pub struct ReservationToken {
    key: KeyHandle,
    epoch: u64,
    request_id: u64,
    index: u64,
    sequence: u64,
}

impl ReservationToken {
    /// Returns the key this token belongs to.
    pub const fn key(&self) -> KeyHandle {
        self.key
    }

    /// Returns the ceremony epoch.
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Returns the reserved one-time index.
    ///
    /// This value is consumed exactly once. Do not log it next to a key
    /// identity; log a ceremony digest instead.
    pub const fn index(&self) -> u64 {
        self.index
    }

    /// Returns the durable sequence after the reservation.
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Returns the request identifier that produced this token.
    pub const fn request_id(&self) -> u64 {
        self.request_id
    }
}

impl core::fmt::Debug for ReservationToken {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("ReservationToken")
            .field("key", &self.key)
            .field("epoch", &self.epoch)
            .field("index", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

/// What happened to a reserved index.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReservationOutcome {
    /// The signature was released; the index is used.
    Committed = 1,
    /// The signature failed or was abandoned; the index is consumed anyway.
    Burned = 2,
}

/// Audit record for a committed or burned reservation.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ReservationReceipt {
    key: KeyHandle,
    epoch: u64,
    index: u64,
    sequence: u64,
    outcome: ReservationOutcome,
}

impl ReservationReceipt {
    /// Returns the key.
    pub const fn key(&self) -> KeyHandle {
        self.key
    }

    /// Returns the ceremony epoch.
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Returns the consumed index.
    pub const fn index(&self) -> u64 {
        self.index
    }

    /// Returns the durable sequence after the reservation.
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Returns whether the index was committed or burned.
    pub const fn outcome(&self) -> ReservationOutcome {
        self.outcome
    }
}

impl core::fmt::Debug for ReservationReceipt {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("ReservationReceipt")
            .field("key", &self.key)
            .field("epoch", &self.epoch)
            .field("index", &"[REDACTED]")
            .field("outcome", &self.outcome)
            .finish()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Idle,
    Requested { id: u64 },
    Reserved { id: u64, sequence: u64 },
}

/// Reference durable-authority state machine.
///
/// One authority manages one key. The real durable counter lives in
/// `pqfoundry`; this type is the reviewable protocol model and the helper a
/// firmware or test harness can use. It performs no I/O: the caller persists
/// [`ReservationAuthority::snapshot`] and calls
/// [`ReservationAuthority::restore`] after a reboot.
pub struct ReservationAuthority {
    key: KeyHandle,
    epoch: u64,
    durable: ReservationSnapshot,
    floor: ReservationSnapshot,
    phase: Phase,
    next_request: u64,
}

impl ReservationAuthority {
    /// Provisions a fresh authority at sequence zero.
    ///
    /// # Errors
    ///
    /// Rejects the "no key" handle or epoch zero.
    pub const fn provision(key: KeyHandle, epoch: u64) -> AbiResult<Self> {
        if key.is_none() {
            return Err(AbiError::InvalidKeyHandle);
        }
        if epoch == 0 {
            return Err(AbiError::InvalidEpoch);
        }
        let durable = ReservationSnapshot { epoch, sequence: 0 };
        Ok(Self {
            key,
            epoch,
            durable,
            floor: durable,
            phase: Phase::Idle,
            next_request: 1,
        })
    }

    /// Returns the managed key.
    pub const fn key(&self) -> KeyHandle {
        self.key
    }

    /// Returns the ceremony epoch.
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Returns the durable snapshot to persist.
    pub const fn snapshot(&self) -> ReservationSnapshot {
        self.durable
    }

    /// Returns the next-unused durable index.
    pub const fn next_index(&self) -> u64 {
        self.durable.sequence
    }

    /// Returns whether a request or token is outstanding in RAM.
    pub const fn is_pending(&self) -> bool {
        !matches!(self.phase, Phase::Idle)
    }

    /// Issues a reservation request.
    ///
    /// # Errors
    ///
    /// Rejects the call while another request or token is outstanding, or when
    /// the request identifier space is exhausted.
    pub fn request(&mut self) -> AbiResult<ReservationRequest> {
        if !matches!(self.phase, Phase::Idle) {
            return Err(AbiError::ReservationState);
        }
        let id = self.next_request;
        self.next_request = id.checked_add(1).ok_or(AbiError::Exhausted)?;
        self.phase = Phase::Requested { id };
        Ok(ReservationRequest {
            key: self.key,
            epoch: self.epoch,
            id,
        })
    }

    /// Exchanges a request for a durable token.
    ///
    /// The durable counter is advanced before the token is returned. If this
    /// call succeeds but the token is lost, the index stays consumed.
    ///
    /// # Errors
    ///
    /// Rejects a foreign or outdated request, a request that is not the
    /// outstanding one, or an exhausted index space.
    pub fn reserve(&mut self, request: ReservationRequest) -> AbiResult<ReservationToken> {
        if request.key != self.key {
            return Err(AbiError::KeyMismatch);
        }
        if request.epoch != self.epoch {
            return Err(AbiError::EpochMismatch);
        }
        match self.phase {
            Phase::Requested { id } if id == request.id => {}
            _ => return Err(AbiError::ReservationState),
        }
        let index = self.durable.sequence;
        let sequence = index.checked_add(1).ok_or(AbiError::Exhausted)?;
        self.durable.sequence = sequence;
        self.floor = self.durable;
        self.phase = Phase::Reserved {
            id: request.id,
            sequence,
        };
        Ok(ReservationToken {
            key: self.key,
            epoch: self.epoch,
            request_id: request.id,
            index,
            sequence,
        })
    }

    /// Cancels an outstanding request before any durable advance.
    ///
    /// # Errors
    ///
    /// Rejects a foreign or non-outstanding request.
    pub fn abort(&mut self, request: ReservationRequest) -> AbiResult<()> {
        if request.key != self.key {
            return Err(AbiError::KeyMismatch);
        }
        if request.epoch != self.epoch {
            return Err(AbiError::EpochMismatch);
        }
        match self.phase {
            Phase::Requested { id } if id == request.id => {
                self.phase = Phase::Idle;
                Ok(())
            }
            _ => Err(AbiError::ReservationState),
        }
    }

    /// Marks a token's signature as released.
    ///
    /// # Errors
    ///
    /// Rejects a token that is not the outstanding one.
    pub fn commit(&mut self, token: ReservationToken) -> AbiResult<ReservationReceipt> {
        self.finish(&token, ReservationOutcome::Committed)
    }

    /// Consumes a token whose signature failed or was abandoned.
    ///
    /// The index is not returned to the pool.
    ///
    /// # Errors
    ///
    /// Rejects a token that is not the outstanding one.
    pub fn burn(&mut self, token: ReservationToken) -> AbiResult<ReservationReceipt> {
        self.finish(&token, ReservationOutcome::Burned)
    }

    fn finish(
        &mut self,
        token: &ReservationToken,
        outcome: ReservationOutcome,
    ) -> AbiResult<ReservationReceipt> {
        if token.key != self.key {
            return Err(AbiError::KeyMismatch);
        }
        if token.epoch != self.epoch {
            return Err(AbiError::EpochMismatch);
        }
        match self.phase {
            Phase::Reserved { id, sequence }
                if id == token.request_id && sequence == token.sequence => {}
            _ => return Err(AbiError::StaleToken),
        }
        self.phase = Phase::Idle;
        Ok(ReservationReceipt {
            key: self.key,
            epoch: self.epoch,
            index: token.index,
            sequence: token.sequence,
            outcome,
        })
    }

    /// Simulates a crash: RAM-only request/token state is lost.
    ///
    /// The durable snapshot and the rollback floor survive, so the next
    /// reservation continues after the reserved index and the lost token is
    /// stale.
    pub fn crash(&mut self) {
        self.phase = Phase::Idle;
    }

    /// Applies a durable snapshot read after a reboot.
    ///
    /// # Errors
    ///
    /// Rejects a different epoch or a snapshot older than the observed floor.
    pub fn restore(&mut self, snapshot: ReservationSnapshot) -> AbiResult<()> {
        if snapshot.epoch != self.epoch {
            return Err(AbiError::EpochMismatch);
        }
        if snapshot.sequence < self.floor.sequence || snapshot.sequence < self.durable.sequence {
            return Err(AbiError::Rollback);
        }
        self.durable = snapshot;
        self.floor = snapshot;
        self.phase = Phase::Idle;
        Ok(())
    }
}

/// Hook for `pqcore-lms` and `pqcore-xmss` signers.
///
/// A signer must only ever be invoked with a token obtained from the durable
/// authority. The trait is defined here so both algorithm crates can implement
/// it without depending on `pqfoundry`; neither crate is modified by the ABI
/// work that introduced it.
pub trait ReservedSignature {
    /// Signature output type, usually `[u8]`.
    type Signature: ?Sized;
    /// Error type of the signing implementation.
    type Error;

    /// Signs `message` using the one-time index in `token`.
    ///
    /// The caller owns the token lifecycle: on success it commits, on any
    /// failure it burns. Implementations must reject a token whose key does
    /// not match the signer.
    ///
    /// # Errors
    ///
    /// Returns the implementation's error on malformed input or signing
    /// failure.
    fn sign_reserved(
        &mut self,
        token: &ReservationToken,
        message: &[u8],
        out: &mut Self::Signature,
    ) -> core::result::Result<(), Self::Error>;
}
