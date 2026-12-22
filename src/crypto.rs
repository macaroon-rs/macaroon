use crate::error::MacaroonError;
use crate::Result;
use crypto_secretbox::aead::rand_core::RngCore;
use crypto_secretbox::aead::{Aead, AeadCore, KeyInit, OsRng};
use crypto_secretbox::{Nonce, XSalsa20Poly1305};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::borrow::Borrow;
use std::ops::{Deref, DerefMut};
use subtle::ConstantTimeEq;

/// Size of a key, and of an HMAC-SHA256 tag.
const KEY_BYTES: usize = 32;
/// XSalsa20 nonce size, as in libsodium `crypto_secretbox`.
const NONCE_BYTES: usize = 24;
/// Poly1305 tag size, as in libsodium `crypto_secretbox`.
const MAC_BYTES: usize = 16;

const KEY_GENERATOR: MacaroonKey = MacaroonKey(*b"macaroons-key-generator\0\0\0\0\0\0\0\0\0");

/// Secret cryptographic key used to sign and verify Macaroons.
///
/// This is a wrapper type around an array of bytes of the correct size for the underlying
/// cryptographic primatives (currently 32 bytes). Keys can be either provided verbatim as raw
/// bytes; generated randomly; or generated via an HMAC from a byte string of any length. For
/// security, keys should be generated using at least 32 bytes of entropy, and stored securely.
///
/// No special techniques are used by this crate to keep key material safe in memory. The `Debug`
/// trait will output the secret key material, which could end up leaked in logs.
///
/// ## Creation
///
/// ```rust
/// # use std::error::Error;
/// #
/// # fn main() -> Result<(), Box<dyn Error>> {
/// use macaroon::MacaroonKey;
/// use base64::Engine;
///
/// // generate a new random key from scratch
/// let fresh_key = MacaroonKey::generate_random();
///
/// // generate from a byte string
/// let weak_example_key = MacaroonKey::generate(b"some-secret-here");
///
/// // import a base64-encoded key (eg, from a secrets vault)
/// let mut key_bytes: [u8; 32] = [0; 32];
/// key_bytes.copy_from_slice(&base64::engine::general_purpose::STANDARD.decode("zV/IaqNgsWe2c22J5ilLY/d9DbxEir2z1bYBrzBemsM=")?);
/// let secret_key: MacaroonKey = key_bytes.into();
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Copy, Debug)]
pub struct MacaroonKey([u8; KEY_BYTES]);

/// Compares in constant time, so that checking a signature does not reveal through timing how
/// many leading bytes were correct.
impl PartialEq for MacaroonKey {
    fn eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

impl Eq for MacaroonKey {}

impl AsRef<[u8; KEY_BYTES]> for MacaroonKey {
    fn as_ref(&self) -> &[u8; KEY_BYTES] {
        &self.0
    }
}

impl AsRef<[u8]> for MacaroonKey {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Borrow<[u8; KEY_BYTES]> for MacaroonKey {
    fn borrow(&self) -> &[u8; KEY_BYTES] {
        &self.0
    }
}

impl Deref for MacaroonKey {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for MacaroonKey {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl From<[u8; KEY_BYTES]> for MacaroonKey {
    /// Uses bytes directly as a MacaroonKey (with no HMAC)
    fn from(b: [u8; KEY_BYTES]) -> Self {
        MacaroonKey(b)
    }
}

impl From<&[u8; KEY_BYTES]> for MacaroonKey {
    /// Uses bytes directly as a MacaroonKey (with no HMAC)
    fn from(b: &[u8; KEY_BYTES]) -> Self {
        MacaroonKey(*b)
    }
}

impl MacaroonKey {
    /// Generate a new random key, using a secure random number generator.
    ///
    /// ```rust
    /// # use macaroon::MacaroonKey;
    /// let key = MacaroonKey::generate_random();
    /// ```
    pub fn generate_random() -> Self {
        let mut key = [0; KEY_BYTES];
        OsRng.fill_bytes(&mut key);
        MacaroonKey(key)
    }

    /// Use some seed data to reproducibly generate a MacaroonKey via HMAC.
    ///
    /// ```rust
    /// # use macaroon::MacaroonKey;
    /// let key = MacaroonKey::generate(b"secret-byte-string");
    /// let key = MacaroonKey::generate("secret-unicode-string‽".as_bytes());
    ///
    /// let b = [5,4,3,2,1];
    /// let key = MacaroonKey::generate(&b);
    /// ```
    pub fn generate(seed: &[u8]) -> Self {
        generate_derived_key(seed)
    }
}

fn generate_derived_key(key: &[u8]) -> MacaroonKey {
    hmac(&KEY_GENERATOR, key)
}

pub fn hmac<T, U>(key: &T, text: &U) -> MacaroonKey
where
    T: AsRef<[u8; KEY_BYTES]> + ?Sized,
    U: AsRef<[u8]> + ?Sized,
{
    let mut mac = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(key.as_ref())
        .expect("HMAC accepts keys of any length");
    mac.update(text.as_ref());
    MacaroonKey(mac.finalize().into_bytes().into())
}

pub fn hmac2<T, U>(key: &T, text1: &U, text2: &U) -> MacaroonKey
where
    T: AsRef<[u8; KEY_BYTES]> + ?Sized,
    U: AsRef<[u8]> + ?Sized,
{
    let MacaroonKey(tmp1) = hmac(key, text1);
    let MacaroonKey(tmp2) = hmac(key, text2);
    let tmp = [tmp1, tmp2].concat();
    hmac(key, &tmp)
}

/// Encrypts `plaintext` with libsodium's `crypto_secretbox` construction
/// (XSalsa20-Poly1305), returning `nonce || tag || ciphertext`. This is the
/// layout libmacaroons and pymacaroons use for third-party caveat verifier IDs.
pub fn encrypt_key<T>(key: &T, plaintext: &T) -> Vec<u8>
where
    T: AsRef<[u8; KEY_BYTES]> + ?Sized,
{
    let nonce = XSalsa20Poly1305::generate_nonce(&mut OsRng);
    seal(key.as_ref(), &nonce, plaintext.as_ref())
}

fn seal(key: &[u8; KEY_BYTES], nonce: &Nonce, plaintext: &[u8]) -> Vec<u8> {
    let cipher = XSalsa20Poly1305::new(key.into());
    let encrypted = cipher
        .encrypt(nonce, plaintext)
        .expect("XSalsa20-Poly1305 encryption of a 32-byte key cannot fail");
    let mut ret = Vec::with_capacity(NONCE_BYTES + encrypted.len());
    ret.extend_from_slice(nonce);
    ret.extend(encrypted);
    ret
}

pub fn decrypt_key<T, U>(key: &T, data: &U) -> Result<MacaroonKey>
where
    T: AsRef<[u8; KEY_BYTES]> + ?Sized,
    U: AsRef<[u8]> + ?Sized,
{
    let raw_data: &[u8] = data.as_ref();
    if raw_data.len() <= NONCE_BYTES + MAC_BYTES {
        error!("crypto::decrypt: Encrypted data {:?} too short", raw_data);
        return Err(MacaroonError::CryptoError("encrypted data too short"));
    }
    let (nonce, ciphertext) = raw_data.split_at(NONCE_BYTES);
    let cipher = XSalsa20Poly1305::new(key.as_ref().into());
    let plaintext = cipher
        .decrypt(Nonce::from_slice(nonce), ciphertext)
        .map_err(|_| {
            error!(
                "crypto::decrypt: Unknown decryption error decrypting {:?}",
                raw_data
            );
            MacaroonError::CryptoError("failed to decrypt ciphertext")
        })?;
    let key: [u8; KEY_BYTES] = plaintext.as_slice().try_into().map_err(|_| {
        MacaroonError::CryptoError("supplied key has wrong length (expected 32 bytes)")
    })?;
    Ok(MacaroonKey(key))
}

#[cfg(test)]
mod test {
    use super::{decrypt_key, encrypt_key, seal, MacaroonKey, Nonce, NONCE_BYTES};

    #[test]
    fn test_encrypt_decrypt() {
        // NOTE: these are keys as byte sequences, not generated via HMAC
        let secret: MacaroonKey = b"This is my encrypted key\0\0\0\0\0\0\0\0".into();
        let key: MacaroonKey = b"This is my secret key\0\0\0\0\0\0\0\0\0\0\0".into();
        let encrypted = encrypt_key(&key, &secret);
        let decrypted = decrypt_key(&key, &encrypted).unwrap();
        assert_eq!(secret, decrypted);
    }

    // Output of libsodium `crypto_secretbox_easy` (via sodiumoxide 0.2.7) for
    // the key and plaintext below and the nonce b"0123456789abcdefghijklmn".
    const LIBSODIUM_TAG_AND_CIPHERTEXT: &str = "0b1599a96c6595fe82de0138e18951e9f508dd12b2994cf010eb39c0af8f4d0b870deb165f62fa515b82fb4e7440423f";
    const NONCE: &[u8; NONCE_BYTES] = b"0123456789abcdefghijklmn";

    fn hex_decode(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn libsodium_vector() -> Vec<u8> {
        let mut data = NONCE.to_vec();
        data.extend(hex_decode(LIBSODIUM_TAG_AND_CIPHERTEXT));
        data
    }

    #[test]
    fn test_seal_matches_libsodium() {
        let secret: MacaroonKey = b"This is my encrypted key\0\0\0\0\0\0\0\0".into();
        let key: MacaroonKey = b"This is my secret key\0\0\0\0\0\0\0\0\0\0\0".into();
        let sealed = seal(key.as_ref(), Nonce::from_slice(NONCE), secret.as_ref());
        assert_eq!(sealed, libsodium_vector());
    }

    #[test]
    fn test_decrypt_libsodium_output() {
        let secret: MacaroonKey = b"This is my encrypted key\0\0\0\0\0\0\0\0".into();
        let key: MacaroonKey = b"This is my secret key\0\0\0\0\0\0\0\0\0\0\0".into();
        assert_eq!(decrypt_key(&key, &libsodium_vector()).unwrap(), secret);
    }

    #[test]
    fn test_decrypt_rejects_tampering_and_short_input() {
        let key: MacaroonKey = b"This is my secret key\0\0\0\0\0\0\0\0\0\0\0".into();
        let mut data = libsodium_vector();
        let last = data.len() - 1;
        data[last] ^= 1;
        assert!(decrypt_key(&key, &data).is_err());
        assert!(decrypt_key(&key, &data[..NONCE_BYTES + 16]).is_err());
        let wrong_key: MacaroonKey = b"This is not the secret key\0\0\0\0\0\0".into();
        assert!(decrypt_key(&wrong_key, &libsodium_vector()).is_err());
    }

    #[test]
    fn test_key_equality() {
        let a = MacaroonKey::generate(b"a");
        let mut b = a;
        assert_eq!(a, b);
        b[0] ^= 1;
        assert_ne!(a, b);
        let mut c = a;
        c[31] ^= 1;
        assert_ne!(a, c);
    }
}
