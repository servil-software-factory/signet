//! Signet (BLINCS-160) — a Rust implementation of **BLINCS-160**
//! (`BLINCS-BLAKE3-q40-192-hc16-7-7-7-7-14`, `PID = 0x5A`), a >= 160-bit single-user classical
//! stateless hash-based post-quantum signature algorithm on BLAKE3 with deterministic Hypercube (`HC16`) WOTS.
//!
//! **Pre-1.0 experimental software (unsupported):** formats, context strings, and APIs may change
//! incompatibly before 1.0, and no independent human cryptographic audit has been performed.
//!
//! Designed for post-quantum use targeting at least 160-bit single-user classical EU-CMA/SUF-CMA
//! security at up to 2⁴⁰ imprints per signet (do not imprint more than 2⁴⁰ things with one signet;
//! see `SPEC.md` for bounds). Runs strictly on the calling thread (`blake3-servil-core`; no
//! background worker threads) with 24-byte (`192`-bit, `6 × u32`) tree nodes, a 5-layer
//! `(7, 7, 7, 7, 14)` Hypercube `HC16` Winternitz hypertree (`w = 16, len = 52, Sigma = 270`,
//! `384 KiB` cached layer-4 internal Merkle nodes), and a `19 × 2¹²` FORS forest (`13,232`-byte
//! fixed-length imprints).
//! Supported platforms: Linux (`x86_64`, `aarch64`) and macOS (`x86_64`, `aarch64`).
//!
//! Because a cryptographic key is a transferable bearer authority rather than a person's handwritten
//! signature, this API calls the secret a [`Signet`], its 48-byte self-certifying identifier a
//! [`SignetId`] (which names which signet you mean and verifies its imprints), and the 13,232-byte
//! proof an [`Imprint`]. Pass a domain-separating [`Context`] (either a variable-length `0..=255` B
//! label mapped via `BLAKE3_derive_key("BLINCS-ctx32-v1", ctx)`, with [`Context::EMPTY`] mapping to
//! `0^32`, or a raw 32-byte normative `ctx32` via [`Context::from_ctx32`]) and the original message
//! bytes or stream directly. Verification hashes the message in a single pass.
//!
//! ```no_run
//! use signet::{Context, Randomness, Signet, SignetId, VerifyError};
//!
//! const RELEASE_CTX: Context<'static> = Context::new(b"example.org release manifest v1");
//!
//! Randomness::create("/path/to/signet.salt")?;
//! let randomness = Randomness::initialize("/path/to/signet.salt")?;
//! let publisher = Signet::generate(&randomness)?;
//! let expected_publisher: SignetId = publisher.id();
//!
//! let imprint = publisher.imprint(&randomness, RELEASE_CTX, b"hello, BLINCS-160");
//! expected_publisher.verify(RELEASE_CTX, b"hello, BLINCS-160", &imprint)?;
//!
//! // Streaming or structured messages push bytes into a `Sink` (which implements `std::io::Write`).
//! // Signing calls `produce` twice (hedged salt `H_SALT`, then `H_MSG`); verification streams once.
//! let streamed = publisher.imprint_with(&randomness, RELEASE_CTX, |sink| {
//!     sink.update(b"hello, ");
//!     sink.update(b"BLINCS-160");
//!     Ok::<(), std::io::Error>(())
//! })?;
//! expected_publisher.verify_with(RELEASE_CTX, &streamed, |sink| {
//!     std::io::copy(&mut &b"hello, BLINCS-160"[..], sink)?;
//!     Ok::<(), std::io::Error>(())
//! })?;
//!
//! // A valid imprint from a different signet or a different context must be rejected.
//! let other = Signet::generate(&randomness)?;
//! let other_imprint = other.imprint(&randomness, RELEASE_CTX, b"hello, BLINCS-160");
//! assert!(expected_publisher.verify(RELEASE_CTX, b"hello, BLINCS-160", &other_imprint).is_err());
//! assert!(expected_publisher.verify(Context::new(b"other-protocol"), b"hello, BLINCS-160", &imprint).is_err());
//! # Ok::<(), VerifyError>(())
//! ```

#![forbid(unsafe_code)]

mod coding;
mod content;
mod engine;
mod few_time;
mod one_time;
mod params;
mod randomness;

#[cfg(test)]
mod test;

pub use content::Sink;
pub use params::{CTX32_LEN, IMPRINT_LEN, MAX_CONTEXT_LEN, PID, SEED_LEN, SIGNET_ID_LEN, SUITE_NAME};
pub use randomness::Randomness;

use content::{hash_message_slice, hash_message_with, hash_message_with_check};
use engine::Dispatch;
use few_time::fors_verify;
use one_time::{build_top_cache, sign_superwave, verify_layer};
use params::{
    BottomAddr, CTX_CTX32, CTX_GENERATE_SIGNET, CTX_PUBLIC_SEED, FORS_SECTION_LEN, Layer, N, PublicKey, SALT_LEN, SecretKey, WIRE_FORS_OFF, WIRE_KJ_OFF,
    derive_key, ensure_init, first_n, h_subset_input, kdf_msg_input, keyed,
};
use randomness::read_os_randomness;
use std::array::TryFromSliceError;
use std::error::Error;
use std::fmt;
use std::io;

/// Error returned when a variable-length [`Context`] exceeds [`MAX_CONTEXT_LEN`] (`255`) bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContextTooLong {
    /// Actual byte length supplied by the caller.
    pub len: usize,
}

impl fmt::Display for ContextTooLong {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BLINCS application context length {} exceeds maximum {MAX_CONTEXT_LEN} bytes", self.len)
    }
}

impl Error for ContextTooLong {}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ContextKind<'a> {
    Label(&'a [u8]),
    Raw32(&'a [u8; CTX32_LEN]),
}

/// Application domain-separation context bound into every imprint (`BLINCS160_SPEC.pdf` §1).
///
/// Using a distinct `Context` per protocol or message purpose prevents cross-protocol replay
/// under the same [`SignetId`]. Construct variable-length (`0..=255` B) labels at compile time
/// with [`Context::new`] or at runtime with [`Context::try_new`] (empty maps to `0^32`, non-empty
/// maps to `BLAKE3_derive_key("BLINCS-ctx32-v1", bytes)`), or supply a raw 32-byte normative
/// `ctx32` directly with [`Context::from_ctx32`]. Applications using variable-length labels
/// should not mix [`Context::new`] and [`Context::from_ctx32`] under the same key (`BLINCS160_SPEC.pdf` §1).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Context<'a>(ContextKind<'a>);

impl<'a> Context<'a> {
    /// Empty application context (`b""`), which maps to the normative all-zero `ctx32 = [0u8; 32]`.
    /// Prefer a non-empty protocol-specific label.
    pub const EMPTY: Self = Self(ContextKind::Label(b""));

    /// Construct a `Context` from a variable-length byte label of at most [`MAX_CONTEXT_LEN`] (`255`) bytes.
    ///
    /// Panics if `bytes.len() > MAX_CONTEXT_LEN` (fails at compile time when used in a `const`).
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        assert!(bytes.len() <= MAX_CONTEXT_LEN, "BLINCS application context exceeds 255 bytes");
        Self(ContextKind::Label(bytes))
    }

    /// Validate a runtime byte slice as a variable-length `Context` (`<= 255` bytes).
    pub fn try_new(bytes: &'a [u8]) -> Result<Self, ContextTooLong> {
        if bytes.len() > MAX_CONTEXT_LEN {
            return Err(ContextTooLong { len: bytes.len() });
        }
        Ok(Self(ContextKind::Label(bytes)))
    }

    /// Wrap a raw 32-byte normative BLINCS-160 `ctx32` directly without hashing (`BLINCS160_SPEC.pdf` §1).
    #[must_use]
    pub const fn from_ctx32(ctx32: &'a [u8; CTX32_LEN]) -> Self {
        Self(ContextKind::Raw32(ctx32))
    }

    /// Borrow the underlying context bytes (the label slice for `new`/`try_new`, or the 32 raw bytes for `from_ctx32`).
    pub const fn as_bytes(&self) -> &'a [u8] {
        match self.0 {
            ContextKind::Label(b) => b,
            ContextKind::Raw32(c) => c.as_slice(),
        }
    }

    /// Resolve this context to its normative 32-byte `ctx32` (`BLINCS160_SPEC.pdf` §1):
    /// - `Context::EMPTY` (`b""`) -> `[0u8; 32]`
    /// - non-empty label -> `BLAKE3_derive_key("BLINCS-ctx32-v1", bytes)`
    /// - `Context::from_ctx32(raw)` -> `*raw`
    #[must_use]
    pub fn to_ctx32(&self) -> [u8; CTX32_LEN] {
        match self.0 {
            ContextKind::Label([]) => [0u8; CTX32_LEN],
            ContextKind::Label(b) => {
                ensure_init();
                derive_key(CTX_CTX32, b)
            }
            ContextKind::Raw32(c) => *c,
        }
    }
}

impl<'a> TryFrom<&'a [u8]> for Context<'a> {
    type Error = ContextTooLong;

    fn try_from(bytes: &'a [u8]) -> Result<Self, Self::Error> {
        Self::try_new(bytes)
    }
}

/// Imprint verification failed: the imprint is not valid for this [`SignetId`], [`Context`], and message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidImprint;

impl fmt::Display for InvalidImprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid BLINCS-160 imprint")
    }
}

impl Error for InvalidImprint {}

/// Error returned by [`SignetId::verify_with`], distinguishing producer failure from an invalid imprint.
#[derive(Debug)]
pub enum VerifyError<E = io::Error> {
    /// Producing the message bytes failed.
    Source(E),
    /// The imprint is not valid for this [`SignetId`], [`Context`], and message.
    Invalid,
}

impl<E: fmt::Display> fmt::Display for VerifyError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Source(e) => write!(f, "failed to produce message bytes: {e}"),
            Self::Invalid => f.write_str("invalid BLINCS-160 imprint"),
        }
    }
}

impl<E: Error + 'static> Error for VerifyError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Source(e) => Some(e),
            Self::Invalid => None,
        }
    }
}

impl From<io::Error> for VerifyError<io::Error> {
    fn from(err: io::Error) -> Self {
        Self::Source(err)
    }
}

impl<E> From<InvalidImprint> for VerifyError<E> {
    fn from(_: InvalidImprint) -> Self {
        Self::Invalid
    }
}

fn ct_eq_n(a: &[u8; N], b: &[u8; N]) -> bool {
    constant_time_eq::constant_time_eq_n::<N>(a, b)
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    constant_time_eq::constant_time_eq_32(a, b)
}

fn fmt_hex(f: &mut fmt::Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    for &b in bytes {
        write!(f, "{b:02x}")?;
    }
    Ok(())
}

/// Derive the 32-byte message-hashing key `K_1 = 04 KDF_MSG(K_v; R, ctx32)`.
pub(crate) fn compute_k1(kv: &[u8; 32], r: &[u8; SALT_LEN], ctx32: &[u8; CTX32_LEN]) -> [u8; 32] {
    let input = kdf_msg_input(r, ctx32);
    keyed(kv, &input)
}

/// Derive the 32-byte FORS subset digest `X = 05 H_SUBSET(K_v; J, K_J, mu)`.
pub(crate) fn compute_subset_digest(kv: &[u8; 32], j: BottomAddr, k_j: &[u8; N], mu: &[u8; 32]) -> [u8; 32] {
    let input = h_subset_input(j, k_j, mu);
    keyed(kv, &input)
}

/// A 13,232-byte `BLINCS-BLAKE3-q40-192-hc16-7-7-7-7-14` imprint (proof produced by pressing a [`Signet`] onto a context and message).
#[derive(Clone, PartialEq, Eq)]
pub struct Imprint([u8; IMPRINT_LEN]);

impl Imprint {
    /// Wrap a raw 13,232-byte imprint array.
    #[must_use]
    pub fn from_bytes(bytes: &[u8; IMPRINT_LEN]) -> Self {
        Self(*bytes)
    }

    /// Borrow the raw 13,232 imprint bytes.
    pub fn as_bytes(&self) -> &[u8; IMPRINT_LEN] {
        &self.0
    }

    fn salt(&self) -> &[u8; SALT_LEN] {
        self.0[..SALT_LEN].try_into().unwrap()
    }

    fn subset_key(&self) -> &[u8; N] {
        self.0[WIRE_KJ_OFF..WIRE_KJ_OFF + N].try_into().unwrap()
    }

    fn fors(&self) -> &[u8; FORS_SECTION_LEN] {
        self.0[WIRE_FORS_OFF..WIRE_FORS_OFF + FORS_SECTION_LEN].try_into().unwrap()
    }

    fn layer(&self, layer: Layer) -> &[u8] {
        let off = layer.wire_offset();
        &self.0[off..off + layer.wire_len()]
    }
}

impl TryFrom<&[u8]> for Imprint {
    type Error = TryFromSliceError;

    fn try_from(slice: &[u8]) -> Result<Self, Self::Error> {
        Ok(Self(slice.try_into()?))
    }
}

impl fmt::Debug for Imprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Imprint({SUITE_NAME}, {IMPRINT_LEN} bytes, R=")?;
        fmt_hex(f, self.salt())?;
        f.write_str(")")
    }
}

/// A publisher's self-certifying 48-byte identifier and its complete `BLINCS-BLAKE3-q40-192-hc16-7-7-7-7-14`
/// verifying key (`pk_seed || root`), caching `K_v = KDF_VK(P; root)` once per handle.
///
/// Receiving a `SignetId` does not authenticate the sender: obtain the expected `SignetId` from a
/// pinned or authenticated channel and call `expected_publisher.verify(ctx, message, &imprint)?`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SignetId {
    bytes: [u8; SIGNET_ID_LEN],
    public_key: PublicKey,
    kv: [u8; 32],
}

impl TryFrom<&[u8]> for SignetId {
    type Error = TryFromSliceError;

    fn try_from(slice: &[u8]) -> Result<Self, Self::Error> {
        Ok(Self::from_bytes(slice.try_into()?))
    }
}

impl fmt::Debug for SignetId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SignetId(")?;
        fmt_hex(f, &self.bytes)?;
        f.write_str(")")
    }
}

impl SignetId {
    fn from_parts(bytes: [u8; SIGNET_ID_LEN], public_key: PublicKey) -> Self {
        let root: &[u8; N] = bytes[N..].try_into().unwrap();
        let kv = public_key.derive_kv(root);
        Self { bytes, public_key, kv }
    }

    /// Construct a signet identifier from its 48-byte wire encoding (`pk_seed || root`).
    #[must_use]
    pub fn from_bytes(bytes: &[u8; SIGNET_ID_LEN]) -> Self {
        ensure_init();
        let public_key = PublicKey::from_seed(bytes[..N].try_into().unwrap());
        Self::from_parts(*bytes, public_key)
    }

    /// The 48-byte wire encoding of this signet identifier (`pk_seed || root`).
    pub fn as_bytes(&self) -> &[u8; SIGNET_ID_LEN] {
        &self.bytes
    }

    fn root(&self) -> &[u8; N] {
        self.bytes[N..].try_into().unwrap()
    }

    #[cfg(test)]
    pub(crate) fn kv(&self) -> &[u8; 32] {
        &self.kv
    }

    /// Verify that `imprint` was made by this signet for `ctx` and an in-memory `message` slice (zero heap allocation).
    ///
    /// Fails closed: returns `Ok(())` only if the imprint is valid. Verify against an expected
    /// [`SignetId`] obtained from a pinned or authenticated channel.
    #[must_use = "imprint verification result must be checked"]
    pub fn verify(&self, ctx: Context<'_>, message: &[u8], imprint: &Imprint) -> Result<(), InvalidImprint> {
        let ctx32 = ctx.to_ctx32();
        let k_1 = compute_k1(&self.kv, imprint.salt(), &ctx32);
        let mu = hash_message_slice(&k_1, message);
        self.verify_mu(imprint.salt(), &mu, imprint)
    }

    /// Verify that `imprint` was made by this signet for `ctx` and bytes streamed into [`Sink`]
    /// by `produce` in one salted pass (zero heap allocation).
    ///
    /// Fails closed: returns `Ok(())` only if `produce` succeeds without overflow and the imprint
    /// is valid. For any `std::io::Read` source, call `std::io::copy(&mut reader, sink)` inside
    /// `produce`. Verify against an expected [`SignetId`] obtained from a pinned or authenticated
    /// channel.
    #[must_use = "imprint verification result must be checked"]
    pub fn verify_with<E>(
        &self,
        ctx: Context<'_>,
        imprint: &Imprint,
        produce: impl for<'s> FnOnce(&mut Sink<'s>) -> Result<(), E>,
    ) -> Result<(), VerifyError<E>> {
        let ctx32 = ctx.to_ctx32();
        let k_1 = compute_k1(&self.kv, imprint.salt(), &ctx32);
        let mut produce = Some(produce);
        let Some((mu, _)) = hash_message_with(&k_1, |sink| produce.take().unwrap()(sink)).map_err(VerifyError::Source)? else {
            return Err(VerifyError::Invalid);
        };
        self.verify_mu(imprint.salt(), &mu, imprint)?;
        Ok(())
    }

    #[inline(never)]
    pub(crate) fn verify_mu(&self, expected_r: &[u8; SALT_LEN], mu: &[u8; 32], imprint: &Imprint) -> Result<(), InvalidImprint> {
        if !ct_eq_32(imprint.salt(), expected_r) {
            return Err(InvalidImprint);
        }
        let j = BottomAddr::from_mu(mu);
        let k_j = imprint.subset_key();
        let x = compute_subset_digest(&self.kv, j, k_j, mu);
        let public = self.public_key.engine(Dispatch::OnCore);
        let mut node = fors_verify(&public, j, k_j, &x, imprint.fors());
        for layer in Layer::ALL {
            node = verify_layer(&public, layer, j, &node, imprint.layer(layer));
        }
        if ct_eq_n(&node, self.root()) { Ok(()) } else { Err(InvalidImprint) }
    }
}

/// A `BLINCS-BLAKE3-q40-192-hc16-7-7-7-7-14` signet (bearer authority derived from a 32-byte master
/// seed, retaining the `384 KiB` cached layer-4 internal Merkle nodes in memory).
pub struct Signet {
    seed: [u8; SEED_LEN],
    secret_key: SecretKey,
    id: SignetId,
    top_cache: Box<[[u8; N]]>,
}

impl fmt::Debug for Signet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Signet({:?})", self.id)
    }
}

/// Pure key-generation seed combiner (`SPEC.md`, "Key-derivation contexts").
pub(crate) fn generate_seed(local: &[u8; 32], os: &[u8; 32]) -> [u8; SEED_LEN] {
    let mut material = [0u8; 64];
    material[..32].copy_from_slice(local);
    material[32..].copy_from_slice(os);
    derive_key(CTX_GENERATE_SIGNET, &material)
}

impl Signet {
    /// Generate a fresh signet by mixing a domain-separated draw from `randomness` with fresh OS
    /// randomness (`getrandom`). Persist [`Signet::seed`] securely if you need to reload this signet.
    pub fn generate(randomness: &Randomness) -> io::Result<Self> {
        let seed = generate_seed(&randomness.draw_for_keygen(), &read_os_randomness()?);
        Ok(Self::from_seed(&seed))
    }

    /// Derive a signet from a persisted 32-byte master `seed`, deriving independent uniform
    /// `(S, pk_seed)` and building the `384 KiB` cached layer-4 internal Merkle tree on the
    /// calling thread.
    ///
    /// Performs no entropy check on `seed`. For creating new signets, use [`Signet::generate`].
    #[must_use]
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        ensure_init();
        let secret_key = SecretKey::derive(seed);
        let pk_seed = first_n(&derive_key(CTX_PUBLIC_SEED, seed));
        Self::from_key_parts(*seed, secret_key, pk_seed)
    }

    fn from_key_parts(seed: [u8; SEED_LEN], secret_key: SecretKey, pk_seed: [u8; N]) -> Self {
        let public_key = PublicKey::from_seed(&pk_seed);
        let top_cache = build_top_cache(&secret_key, &public_key);

        let mut id_bytes = [0u8; SIGNET_ID_LEN];
        id_bytes[..N].copy_from_slice(&pk_seed);
        id_bytes[N..].copy_from_slice(&top_cache[1]);
        Self { seed, secret_key, id: SignetId::from_parts(id_bytes, public_key), top_cache }
    }

    #[cfg(test)]
    pub(crate) fn from_raw_keys_for_test(s: [u8; 32], pk_seed: [u8; N]) -> Self {
        ensure_init();
        Self::from_key_parts([0u8; SEED_LEN], SecretKey::from_raw(s), pk_seed)
    }

    /// The 32-byte master seed from which this signet was derived.
    pub fn seed(&self) -> &[u8; SEED_LEN] {
        &self.seed
    }

    /// The 48-byte identifier of this signet (`pk_seed || root`).
    pub fn id(&self) -> SignetId {
        self.id
    }

    #[inline(never)]
    fn build_imprint_into(&self, r: &[u8; SALT_LEN], mu: &[u8; 32], sig: &mut [u8; IMPRINT_LEN]) {
        assert!(ct_eq_n(&self.top_cache[1], self.id.root()), "internal error: layer-4 cache root mismatch");
        let j = BottomAddr::from_mu(mu);
        let k_j = self.secret_key.derive_subset_key(j);
        let x = compute_subset_digest(&self.id.kv, j, &k_j, mu);
        sig[..SALT_LEN].copy_from_slice(r);
        sign_superwave(&self.secret_key, &self.id.public_key, &k_j, j, &x, &self.top_cache, sig);
    }

    pub(crate) fn imprint_with_draw(&self, opt_rand: &[u8; 32], ctx: Context<'_>, message: &[u8]) -> Imprint {
        ensure_init();
        let ctx32 = ctx.to_ctx32();
        let k_salt = self.secret_key.derive_salt_key(self.id.as_bytes(), opt_rand, &ctx32);
        let r = hash_message_slice(&k_salt, message);
        let k_1 = compute_k1(&self.id.kv, &r, &ctx32);
        let mu = hash_message_slice(&k_1, message);
        let mut imprint = Imprint([0u8; IMPRINT_LEN]);
        self.build_imprint_into(&r, &mu, &mut imprint.0);
        assert!(self.id.verify(ctx, message, &imprint).is_ok(), "internal error: generated imprint failed self-verification");
        imprint
    }

    pub(crate) fn imprint_with_draw_stream<E>(
        &self,
        opt_rand: &[u8; 32],
        ctx: Context<'_>,
        mut produce: impl for<'s> FnMut(&mut Sink<'s>) -> Result<(), E>,
    ) -> Result<Imprint, E> {
        ensure_init();
        let ctx32 = ctx.to_ctx32();
        let k_salt = self.secret_key.derive_salt_key(self.id.as_bytes(), opt_rand, &ctx32);
        let pass1 = hash_message_with_check(&k_salt, &mut produce)?.expect("stream length exceeds u64::MAX");
        let k_1 = compute_k1(&self.id.kv, &pass1.digest, &ctx32);
        let pass2 = hash_message_with_check(&k_1, &mut produce)?.expect("stream length exceeds u64::MAX");
        assert_eq!(pass1.total_bytes, pass2.total_bytes, "imprint_with producer emitted different byte lengths across passes");
        assert!(ct_eq_32(&pass1.check, &pass2.check), "imprint_with producer emitted different bytes across passes");
        let mut imprint = Imprint([0u8; IMPRINT_LEN]);
        self.build_imprint_into(&pass1.digest, &pass2.digest, &mut imprint.0);
        assert!(self.id.verify_mu(&pass1.digest, &pass2.digest, &imprint).is_ok(), "internal error: generated imprint failed self-verification");
        Ok(imprint)
    }

    /// Imprint an in-memory `message` under `ctx`, drawing fresh 32-byte `opt_rand` from `randomness`.
    ///
    /// Executes full `Verify(v, ctx32, M, sig)` before returning. Do not imprint more than 2⁴⁰
    /// things with one signet.
    #[must_use]
    pub fn imprint(&self, randomness: &Randomness, ctx: Context<'_>, message: &[u8]) -> Imprint {
        let opt_rand = randomness.draw();
        self.imprint_with_draw(&opt_rand, ctx, message)
    }

    /// Imprint bytes streamed into [`Sink`] by `produce` under `ctx`, drawing fresh 32-byte
    /// `opt_rand` from `randomness`.
    ///
    /// Because BLINCS-160 hedges the per-imprint salt over the message (`R = H_SALT(K_salt, M)`,
    /// then `mu = H_MSG(K_1, M)`), `produce` is invoked **twice** and must emit the exact same
    /// byte stream on each invocation (for example, opening a fresh reader or rewinding inside the
    /// closure). Both byte length and an independent per-pass BLAKE3 digest are compared before
    /// signing, panicking fail-closed if `produce` emits different bytes or lengths across passes
    /// (`BLINCS160_SPEC.pdf` §5.4). If `produce` returns `Err(e)`, imprinting aborts and returns
    /// `Err(e)`. Exceeding `u64::MAX` streamed bytes causes [`std::io::Write::write`] to fail with
    /// `InvalidData` (and panics before emitting an imprint if ignored through [`Sink::update`]).
    /// Self-verifies the finished imprint against `(R, mu)` without a third stream pass (whereas
    /// [`Signet::imprint`] runs full `Verify(v, ctx32, M, sig)`). Do not imprint more than 2⁴⁰
    /// things with one signet.
    pub fn imprint_with<E>(
        &self,
        randomness: &Randomness,
        ctx: Context<'_>,
        produce: impl for<'s> FnMut(&mut Sink<'s>) -> Result<(), E>,
    ) -> Result<Imprint, E> {
        let opt_rand = randomness.draw();
        self.imprint_with_draw_stream(&opt_rand, ctx, produce)
    }
}
