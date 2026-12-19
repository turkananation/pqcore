#![no_main]

use libfuzzer_sys::fuzz_target;

use pqcore_hash::Shake256;

const MAX_OUTPUT: usize = 512;

// REQ: PQC-ALG-006
fuzz_target!(|data: &[u8]| {
    let Some((schedule, message)) = data.split_first() else {
        return;
    };
    let output_length = usize::from(*schedule).min(MAX_OUTPUT);
    let mut one_shot = [0_u8; MAX_OUTPUT];
    let Ok(mut hasher) = Shake256::new() else {
        return;
    };
    if hasher.update(message).is_err() {
        return;
    }
    if hasher.squeeze(&mut one_shot[..output_length]).is_err() {
        return;
    }

    let Ok(mut hasher) = Shake256::new() else {
        return;
    };
    if hasher.update(message).is_err() {
        return;
    }
    let Ok(mut reader) = hasher.finalize() else {
        return;
    };
    let mut incremental = [0_u8; MAX_OUTPUT];
    let mut written = 0_usize;
    let mut chunk = 1_usize;
    while written < output_length {
        let remaining = output_length - written;
        let take = chunk.min(remaining);
        let Some(target) = incremental.get_mut(written..written + take) else {
            return;
        };
        if reader.squeeze(target).is_err() {
            return;
        }
        written += take;
        chunk = chunk.saturating_mul(2).min(64);
    }
    assert_eq!(
        incremental.get(..output_length),
        one_shot.get(..output_length)
    );
});
