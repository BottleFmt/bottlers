//! `bottlers` — a Rust implementation of the [Bottle] secure-container protocol,
//! built entirely on the [`purecrypto`] toolkit (no foreign crypto code).
//!
//! Bottle is a unified container supporting multi-recipient encryption, multiple
//! signatures, recursive nesting, and both classical and post-quantum
//! algorithms. The companion IDCard protocol provides cryptographic identity.
//!
//! This crate aims for byte-exact wire compatibility with the reference Go
//! implementation (`gobottle`) and the other BottleFmt libraries.
//!
//! # Stability
//!
//! The public API is meant to grow in minor releases without breaking callers:
//!
//! - The data types ([`Bottle`], [`MessageRecipient`], [`MessageSignature`],
//!   [`IDCard`], [`SubKey`], [`Membership`], [`OpenResult`]) are
//!   `#[non_exhaustive]`: their fields can be read and modified, but they are
//!   built through their constructors (or decoders), so new fields may appear.
//! - [`PublicKey`], [`PrivateKey`], [`BottleError`], [`MessageFormat`] and
//!   [`mlkem::MlKemVariant`] are `#[non_exhaustive]`: new algorithms, errors
//!   and formats may be added, so `match` on them needs a wildcard arm.
//! - [`ExternalKey`] may gain methods, always with a default implementation.
//! - All public types are `Send + Sync`, and key holders are also
//!   `UnwindSafe + RefUnwindSafe`; `tests/api.rs` checks both.
//!
//! **Public dependencies.** [`purecrypto`] key types appear in [`PublicKey`]
//! and [`PrivateKey`], and [`HeaderValue`] is [`ciborium`]'s `Value`, so a
//! breaking upgrade of either is a breaking release of bottlers. Both are
//! re-exported so you can name the exact versions in use.
//!
//! [Bottle]: https://github.com/BottleFmt

#![forbid(unsafe_code)]

mod aead;
pub mod bottle;
pub mod cbor;
mod ecdh;
mod ed_convert;
pub mod error;
pub mod hash;
pub mod idcard;
mod json;
pub mod key;
pub mod keychain;
pub mod membership;
mod memclr;
pub mod mlkem;
pub mod opener;
pub mod pkix;
mod pqkey;
mod pqsig;
mod seal;
pub mod short;
pub mod sign;

/// The [`purecrypto`] version bottlers is built on; its key types appear in
/// [`PublicKey`] and [`PrivateKey`].
pub use purecrypto;

/// The [`ciborium`] version bottlers is built on; [`HeaderValue`] is its
/// `Value` type.
pub use ciborium;

pub use bottle::{Bottle, HeaderValue, MessageFormat, MessageRecipient, MessageSignature};
pub use error::{BottleError, Result};
pub use idcard::{IDCard, SubKey};
pub use key::{ExternalKey, PrivateKey, PublicKey};
pub use keychain::Keychain;
pub use membership::Membership;
pub use opener::{OpenResult, Opener};
