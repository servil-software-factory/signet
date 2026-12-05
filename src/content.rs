use crate::params::ensure_init;
use blake3_servil_core::throughput::TreeHasher;
use blake3_servil_core::{Mode, convenience};
use std::fmt;
use std::io::{self, ErrorKind, Write};

const SMALL_SLICE_LIMIT: usize = 16_384;

struct SinkState {
    hasher: convenience::Hasher,
    check_hasher: Option<Box<convenience::Hasher>>,
    total_bytes: u64,
    overflowed: bool,
}

impl SinkState {
    fn new(key: &[u8; 32], track_check_digest: bool) -> Self {
        let check_hasher = if track_check_digest { Some(Box::new(convenience::Hasher::new(Mode::Plain, None))) } else { None };
        Self { hasher: convenience::Hasher::new(Mode::Keyed(key), None), check_hasher, total_bytes: 0, overflowed: false }
    }

    fn push(&mut self, bytes: &[u8]) -> bool {
        if self.overflowed {
            return false;
        }
        let Some(total) = u64::try_from(bytes.len()).ok().and_then(|n| self.total_bytes.checked_add(n)) else {
            self.overflowed = true;
            return false;
        };
        self.total_bytes = total;
        self.hasher.update(bytes);
        if let Some(check) = &mut self.check_hasher {
            check.update(bytes);
        }
        true
    }
}

/// Streaming byte sink passed to [`crate::Signet::imprint_with`] and [`crate::SignetId::verify_with`].
///
/// Feed raw message bytes via [`Sink::update`] or [`std::io::Write`] (including `std::io::copy`).
/// The underlying keyed-BLAKE3 key (`K_salt` or `K_1`) is initialized before the caller's closure
/// runs and is never exposed through this type. Each invocation binds a distinct invariant
/// lifetime, so nested callbacks cannot swap two sinks in safe Rust:
///
/// ```compile_fail
/// use signet::{Context, Randomness, Signet};
///
/// fn cannot_swap(sk: &Signet, rng: &Randomness) {
///     let _ = sk.imprint_with(rng, Context::EMPTY, |outer| {
///         let _ = sk.imprint_with(rng, Context::EMPTY, |inner| {
///             std::mem::swap(outer, inner);
///             Ok::<(), std::io::Error>(())
///         });
///         Ok::<(), std::io::Error>(())
///     });
/// }
/// ```
pub struct Sink<'a>(&'a mut SinkState);

impl fmt::Debug for Sink<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sink").field("total_bytes", &self.0.total_bytes).field("overflowed", &self.0.overflowed).finish()
    }
}

impl Sink<'_> {
    /// Feed a slice of message bytes into the raw keyed-BLAKE3 stream (`H_SALT` or `H_MSG`).
    ///
    /// If the cumulative byte count would exceed `u64::MAX`, the sink enters a sticky overflowed
    /// state and ignores subsequent writes.
    pub fn update(&mut self, bytes: &[u8]) {
        let _ = self.0.push(bytes);
    }

    #[cfg(test)]
    pub(crate) fn set_total_for_test(&mut self, total: u64) {
        self.0.total_bytes = total;
    }
}

impl Write for Sink<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if !self.0.push(buf) {
            return Err(io::Error::new(ErrorKind::InvalidData, "stream length exceeds u64::MAX"));
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Hash a raw message slice `M` directly under 32-byte key `key` (`H_SALT` or `H_MSG`, `BLINCS160_SPEC.pdf` §2).
pub(crate) fn hash_message_slice(key: &[u8; 32], message: &[u8]) -> [u8; 32] {
    ensure_init();
    if message.len() <= SMALL_SLICE_LIMIT {
        *TreeHasher::new(Mode::Keyed(key)).on_this_core().hash(message).as_bytes()
    } else {
        *TreeHasher::new(Mode::Keyed(key)).hash(message).as_bytes()
    }
}

/// Stream a raw message from `produce` under 32-byte key `key` (`H_MSG`, single pass, no check digest).
/// Returns `Ok(None)` if the sink overflowed `u64::MAX`, `Ok(Some((digest, total_bytes)))` on
/// normal completion, or `Err(e)` if `produce` returned an error.
pub(crate) fn hash_message_with<E>(key: &[u8; 32], mut produce: impl for<'s> FnMut(&mut Sink<'s>) -> Result<(), E>) -> Result<Option<([u8; 32], u64)>, E> {
    ensure_init();
    let mut state = SinkState::new(key, false);
    let mut sink = Sink(&mut state);
    produce(&mut sink)?;
    if state.overflowed {
        return Ok(None);
    }
    Ok(Some((*state.hasher.finalize().as_bytes(), state.total_bytes)))
}

pub(crate) struct StreamCheck {
    pub(crate) digest: [u8; 32],
    pub(crate) check: [u8; 32],
    pub(crate) total_bytes: u64,
}

/// Stream a raw message from `produce` under 32-byte key `key` (`H_SALT` or `H_MSG` during signing),
/// also computing an independent plain BLAKE3 digest of the streamed bytes so the two-pass signer
/// can enforce §5.4 message immutability fail-closed across passes.
pub(crate) fn hash_message_with_check<E>(key: &[u8; 32], mut produce: impl for<'s> FnMut(&mut Sink<'s>) -> Result<(), E>) -> Result<Option<StreamCheck>, E> {
    ensure_init();
    let mut state = SinkState::new(key, true);
    let mut sink = Sink(&mut state);
    produce(&mut sink)?;
    if state.overflowed {
        return Ok(None);
    }
    let digest = *state.hasher.finalize().as_bytes();
    let check = *state.check_hasher.unwrap().finalize().as_bytes();
    Ok(Some(StreamCheck { digest, check, total_bytes: state.total_bytes }))
}
