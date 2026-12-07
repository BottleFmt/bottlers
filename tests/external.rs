//! `PrivateKey::External`: a device-held key (TPM, HSM, …) driven through the
//! `ExternalKey` trait must behave exactly like the in-process key it stands
//! for — the model here is a TPM with separate P-256 signing and ECDH keys.

use std::sync::Arc;

use bottlers::{Bottle, BottleError, ExternalKey, IDCard, Keychain, Opener, PrivateKey, PublicKey};
use purecrypto::ec::ecdh::EcdhPrivateKey;
use purecrypto::ec::ecdsa::EcdsaPrivateKey;
use purecrypto::rng::OsRng;

/// A "device" holding one P-256 scalar, usable for signing or decryption only
/// (like a TPM's separate sign and decrypt keys).
struct Device {
    sk: EcdsaPrivateKey,
    decrypt: bool,
}

impl ExternalKey for Device {
    fn public(&self) -> PublicKey {
        PrivateKey::Ecdsa(EcdsaPrivateKey::from_bytes(&self.sk.to_bytes()).unwrap()).public()
    }
    fn can_sign(&self) -> bool {
        !self.decrypt
    }
    fn can_decrypt(&self) -> bool {
        self.decrypt
    }
    fn sign(&self, msg: &[u8]) -> bottlers::Result<Vec<u8>> {
        let sig = self
            .sk
            .sign::<purecrypto::hash::Sha256>(msg)
            .map_err(|e| BottleError::Crypto(format!("{e:?}")))?;
        Ok(sig.to_der())
    }
    fn ecdh(&self, peer: &PublicKey) -> bottlers::Result<Vec<u8>> {
        let PublicKey::Ecdsa(p) = peer else {
            return Err(BottleError::UnsupportedKey("not P-256"));
        };
        let peer = purecrypto::ec::ecdsa::EcdsaPublicKey::from_sec1(&p.to_sec1()).unwrap();
        let ecdh = EcdhPrivateKey::from_bytes(&self.sk.to_bytes()).unwrap();
        Ok(ecdh.diffie_hellman(&peer).unwrap().to_vec())
    }
}

fn device(decrypt: bool) -> PrivateKey {
    PrivateKey::External(Arc::new(Device {
        sk: EcdsaPrivateKey::generate(&mut OsRng),
        decrypt,
    }))
}

#[test]
fn device_keys_sign_and_decrypt_bottles() {
    let signer = device(false);
    let decrypter = device(true);
    assert!(signer.can_sign() && !signer.can_decrypt());
    assert!(decrypter.can_decrypt() && !decrypter.can_sign());

    let signer_pkix = signer.public_pkix().unwrap();
    let recipient = decrypter.public();

    let mut b = Bottle::new(b"tss share".to_vec());
    b.encrypt(&[recipient]).unwrap();
    b.bottle_up().unwrap();
    b.sign(&signer).unwrap();
    let wire = b.to_cbor().unwrap();

    let kc = Keychain::from_keys([signer, decrypter]).unwrap();
    let (data, info) = Opener::new(kc).open_cbor(&wire).unwrap();
    assert_eq!(data, b"tss share");
    assert_eq!(info.decryption, 1);
    assert!(info.signed_by_pkix(&signer_pkix));
}

#[test]
fn device_key_signs_an_idcard() {
    let signer = device(false);
    let card = IDCard::new(&signer, 1_700_000_000).unwrap();
    let signed = card.sign(&signer).unwrap();
    let back = IDCard::from_signed(&signed).unwrap();
    assert_eq!(back.self_key, signer.public_pkix().unwrap());
}

#[test]
fn device_key_clones_share_the_device_and_never_serialize() {
    let k = device(true);
    let c = k.try_clone().unwrap();
    assert_eq!(c.public_pkix().unwrap(), k.public_pkix().unwrap());

    let kc = Keychain::from_keys([k]).unwrap();
    assert!(kc.serialize(None).is_err());
}
