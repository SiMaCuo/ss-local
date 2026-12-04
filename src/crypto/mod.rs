pub mod aead;
pub mod cipher;
mod ring;

use aead::{AeadDecryptor, AeadEncryptor};
use cipher::CipherMethod::{self, *};
use self::ring::RingAeadCipher;

pub fn new_aead_decryptor(method: CipherMethod, key_derive_from_pass: &[u8], salt: &[u8]) -> AeadDecryptor {
    match method {
        Aes256Gcm | Chacha20IetfPoly1305 => AeadDecryptor::Ring(RingAeadCipher::new(method, key_derive_from_pass, salt)),
    }
}

pub fn new_aead_encryptor(method: CipherMethod, key_derive_from_pass: &[u8], salt: &[u8]) -> AeadEncryptor {
    match method {
        Aes256Gcm | Chacha20IetfPoly1305 => AeadEncryptor::Ring(RingAeadCipher::new(method, key_derive_from_pass, salt)),
    }
}
