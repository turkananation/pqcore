//! Reservation-token protocol scenarios.

use pqcore_abi::{
    AbiError, KeyClass, KeyHandle, ReservationAuthority, ReservationOutcome, ReservationSnapshot,
    ReservationToken, ReservedSignature,
};

fn key() -> KeyHandle {
    match KeyHandle::new(KeyClass::Lms, 1, 3) {
        Ok(handle) => handle,
        Err(_) => KeyHandle::NONE,
    }
}

fn authority() -> Result<ReservationAuthority, AbiError> {
    ReservationAuthority::provision(key(), 7)
}

fn reserve(authority: &mut ReservationAuthority) -> Result<ReservationToken, AbiError> {
    let request = authority.request()?;
    authority.reserve(request)
}

// REQ: PQC-STH-001
#[test]
fn reserve_commit_consumes_exactly_one_index() -> Result<(), AbiError> {
    let mut authority = authority()?;
    assert_eq!(authority.next_index(), 0);
    let token = reserve(&mut authority)?;
    assert_eq!(token.index(), 0);
    assert_eq!(token.sequence(), 1);
    assert_eq!(authority.next_index(), 1);
    assert!(authority.is_pending());

    let receipt = authority.commit(token)?;
    assert_eq!(receipt.outcome(), ReservationOutcome::Committed);
    assert_eq!(receipt.index(), 0);
    assert_eq!(receipt.key(), key());
    assert!(!authority.is_pending());
    assert_eq!(authority.next_index(), 1);
    Ok(())
}

// REQ: PQC-STH-001
#[test]
fn double_reserve_is_rejected() -> Result<(), AbiError> {
    let mut authority = authority()?;
    let request = authority.request()?;
    assert!(matches!(
        authority.request(),
        Err(AbiError::ReservationState)
    ));
    let _ = authority.reserve(request)?;
    assert!(matches!(
        authority.reserve(request),
        Err(AbiError::ReservationState)
    ));
    assert!(matches!(
        authority.request(),
        Err(AbiError::ReservationState)
    ));
    Ok(())
}

// REQ: PQC-STH-001
#[test]
fn crash_between_reserve_and_commit_never_reissues_the_index() -> Result<(), AbiError> {
    let mut authority = authority()?;
    let lost = reserve(&mut authority)?;
    assert_eq!(lost.index(), 0);
    authority.crash();
    let durable = authority.snapshot();
    assert_eq!(durable.sequence(), 1);
    authority.restore(durable)?;

    let fresh = reserve(&mut authority)?;
    assert_eq!(fresh.index(), 1, "the lost index stays burned");

    assert!(matches!(authority.commit(lost), Err(AbiError::StaleToken)));
    let receipt = authority.commit(fresh)?;
    assert_eq!(receipt.index(), 1);
    Ok(())
}

// REQ: PQC-STH-001
#[test]
fn token_from_another_authority_instance_is_stale() -> Result<(), AbiError> {
    let mut first = authority()?;
    let token = reserve(&mut first)?;
    let mut second = authority()?;
    assert!(matches!(second.commit(token), Err(AbiError::StaleToken)));
    Ok(())
}

// REQ: PQC-STH-001
#[test]
fn token_for_another_key_or_epoch_is_rejected() -> Result<(), AbiError> {
    let mut first = authority()?;
    let key_token = reserve(&mut first)?;

    let other_key = KeyHandle::new(KeyClass::Xmss, 1, 3)?;
    let mut other = ReservationAuthority::provision(other_key, 7)?;
    assert!(matches!(
        other.commit(key_token),
        Err(AbiError::KeyMismatch)
    ));

    let mut epoch_source = authority()?;
    let epoch_token = reserve(&mut epoch_source)?;
    let mut other_epoch = ReservationAuthority::provision(key(), 8)?;
    assert!(matches!(
        other_epoch.commit(epoch_token),
        Err(AbiError::EpochMismatch)
    ));
    Ok(())
}

// REQ: PQC-STH-001
#[test]
fn rollback_and_epoch_rollback_are_rejected() -> Result<(), AbiError> {
    let mut authority = authority()?;
    let first = reserve(&mut authority)?;
    authority.commit(first)?;
    let second = reserve(&mut authority)?;
    authority.commit(second)?;
    let current = authority.snapshot();
    assert_eq!(current.sequence(), 2);

    authority.crash();
    let older = ReservationSnapshot::new(current.epoch(), 1)?;
    assert!(matches!(authority.restore(older), Err(AbiError::Rollback)));

    let older_epoch = ReservationSnapshot::new(6, 2)?;
    assert!(matches!(
        authority.restore(older_epoch),
        Err(AbiError::EpochMismatch)
    ));

    authority.restore(current)?;
    let third = reserve(&mut authority)?;
    assert_eq!(third.index(), 2);
    Ok(())
}

// REQ: PQC-STH-001
#[test]
fn abort_cancels_only_an_outstanding_request() -> Result<(), AbiError> {
    let mut authority = authority()?;
    let request = authority.request()?;
    authority.abort(request)?;
    assert!(!authority.is_pending());
    assert!(matches!(
        authority.reserve(request),
        Err(AbiError::ReservationState)
    ));
    let next = authority.request()?;
    assert_ne!(next.id(), request.id());
    let _ = authority.reserve(next)?;
    assert!(matches!(
        authority.abort(next),
        Err(AbiError::ReservationState)
    ));
    Ok(())
}

// REQ: PQC-STH-001
#[test]
fn exhausted_index_space_fails_closed() -> Result<(), AbiError> {
    let mut authority = authority()?;
    let last = ReservationSnapshot::new(7, u64::MAX)?;
    authority.restore(last)?;
    let request = authority.request()?;
    assert!(matches!(
        authority.reserve(request),
        Err(AbiError::Exhausted)
    ));
    assert_eq!(authority.next_index(), u64::MAX);
    Ok(())
}

// REQ: PQC-STH-001
#[test]
fn burn_consumes_the_index_without_reuse() -> Result<(), AbiError> {
    let mut authority = authority()?;
    let token = reserve(&mut authority)?;
    let receipt = authority.burn(token)?;
    assert_eq!(receipt.outcome(), ReservationOutcome::Burned);
    assert_eq!(authority.next_index(), 1);
    let next = reserve(&mut authority)?;
    assert_eq!(next.index(), 1);
    Ok(())
}

// REQ: PQC-STH-001
#[test]
fn pqcore_side_trait_is_implementable_with_a_token() -> Result<(), AbiError> {
    struct FakeSigner {
        seen: Option<u64>,
    }

    impl ReservedSignature for FakeSigner {
        type Signature = [u8];
        type Error = AbiError;

        fn sign_reserved(
            &mut self,
            token: &ReservationToken,
            message: &[u8],
            out: &mut Self::Signature,
        ) -> Result<(), Self::Error> {
            if message.is_empty() || out.is_empty() {
                return Err(AbiError::InvalidArgument);
            }
            self.seen = Some(token.index());
            out.fill(1);
            Ok(())
        }
    }

    let mut authority = authority()?;
    let token = reserve(&mut authority)?;
    let mut signer = FakeSigner { seen: None };
    let mut signature = [0_u8; 4];
    signer.sign_reserved(&token, b"message", &mut signature)?;
    assert_eq!(signer.seen, Some(0));
    assert_eq!(signature, [1; 4]);
    authority.commit(token)?;
    Ok(())
}
