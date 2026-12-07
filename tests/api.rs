//! Compile-time guard for the promises the public API makes: auto traits and
//! derives that callers may rely on. Losing one is a semver break, so it must
//! fail the build here first.

use bottlers::mlkem::{MlKemPrivate, MlKemPublic, MlKemVariant};
use bottlers::{
    Bottle, BottleError, ExternalKey, IDCard, Keychain, Membership, MessageFormat,
    MessageRecipient, MessageSignature, OpenResult, Opener, PrivateKey, PublicKey, SubKey,
};

const fn send_sync<T: Send + Sync>() {}
const fn unwind_safe<T: std::panic::UnwindSafe + std::panic::RefUnwindSafe>() {}
const fn clone<T: Clone>() {}
const fn copy_eq<T: Copy + Eq + core::fmt::Debug>() {}
const fn debug<T: core::fmt::Debug>() {}
const fn default<T: Default>() {}
const fn error<T: std::error::Error + Send + Sync + 'static>() {}

const _: () = {
    // Every public type can cross threads.
    send_sync::<Bottle>();
    send_sync::<MessageRecipient>();
    send_sync::<MessageSignature>();
    send_sync::<MessageFormat>();
    send_sync::<IDCard>();
    send_sync::<SubKey>();
    send_sync::<Membership>();
    send_sync::<OpenResult>();
    send_sync::<Opener>();
    send_sync::<Keychain>();
    send_sync::<PublicKey>();
    send_sync::<PrivateKey>();
    send_sync::<BottleError>();
    send_sync::<MlKemPublic>();
    send_sync::<MlKemPrivate>();
    send_sync::<MlKemVariant>();
    send_sync::<std::sync::Arc<dyn ExternalKey>>();

    // Key holders stay unwind-safe (as in 0.1), external keys included.
    unwind_safe::<PrivateKey>();
    unwind_safe::<PublicKey>();
    unwind_safe::<Keychain>();
    unwind_safe::<Opener>();
    unwind_safe::<Bottle>();
    unwind_safe::<IDCard>();

    // Cloneable values.
    clone::<Bottle>();
    clone::<MessageRecipient>();
    clone::<MessageSignature>();
    clone::<IDCard>();
    clone::<SubKey>();
    clone::<Membership>();
    clone::<PublicKey>();
    clone::<MlKemPublic>();

    // Plain fieldless selectors.
    copy_eq::<MessageFormat>();
    copy_eq::<MlKemVariant>();

    debug::<Bottle>();
    debug::<MessageRecipient>();
    debug::<MessageSignature>();
    debug::<IDCard>();
    debug::<SubKey>();
    debug::<Membership>();

    default::<Keychain>();
    default::<Opener>();

    error::<BottleError>();
};

#[test]
fn api_promises_hold() {}
