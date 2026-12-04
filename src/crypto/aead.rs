use std::io;
use super::RingAeadCipher;

pub enum AeadDecryptor {
    Ring(RingAeadCipher),
}

impl AeadDecryptor {
    pub fn decrypt(&mut self, in_out: &mut [u8]) -> io::Result<()>
    {
        match self {
            Self::Ring(cipher) => cipher.decrypt(in_out)
        }
    }
}


pub enum AeadEncryptor {
    Ring(RingAeadCipher),
}

impl AeadEncryptor {
     pub fn encrypt(&mut self, in_out: &mut [u8]) -> io::Result<()>
     {
        match self {
            Self::Ring(cipher) => cipher.encrypt(in_out)
        }
     }
}



