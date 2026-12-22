use crate::keys::{Key, hash};
use aes::{
    Aes256,
    cipher::{BlockDecrypt, BlockEncrypt, KeyInit},
};
use sha2::{Digest, Sha256};
use std::io::{self, Error, Read, Write};
use zeroize::{Zeroize, Zeroizing};

pub struct Cbc<R, B = Aes256> {
    data: R,
    left: u64,
    aes: B,
    prev: [u8; 16],
    buf: Zeroizing<[u8; 16]>,
    start: usize,
    end: usize,
}
impl<R: Read, B: KeyInit> Cbc<R, B> {
    pub fn new(data: R, len: u64, key: &Key, iv: [u8; 16]) -> io::Result<Self> {
        if len == 0 || !len.is_multiple_of(16) {
            return Err(Error::other("invalid encrypted length"));
        }
        Ok(Self {
            data,
            left: len,
            aes: B::new_from_slice(key).map_err(|_| Error::other("cipher key"))?,
            prev: iv,
            buf: Zeroizing::new([0; 16]),
            start: 0,
            end: 0,
        })
    }
}
impl<R: Read, B: BlockDecrypt<BlockSize = aes::cipher::consts::U16>> Read for Cbc<R, B> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let mut n = 0;
        while n < out.len() {
            if self.start == self.end {
                if self.left == 0 {
                    break;
                }
                let mut block = [0; 16];
                self.data.read_exact(&mut block)?;
                self.left -= 16;
                self.buf.copy_from_slice(&block);
                self.aes.decrypt_block((&mut *self.buf).into());
                for (x, b) in self.buf.iter_mut().zip(self.prev) {
                    *x ^= b
                }
                self.prev = block;
                self.start = 0;
                self.end = 16;
                if self.left == 0 {
                    let pad = self.buf[15] as usize;
                    if !(1..=16).contains(&pad)
                        || !self.buf[16 - pad..].iter().all(|b| *b as usize == pad)
                    {
                        return Err(Error::other("invalid padding"));
                    }
                    self.end -= pad;
                }
            }
            let k = (out.len() - n).min(self.end - self.start);
            out[n..n + k].copy_from_slice(&self.buf[self.start..self.start + k]);
            self.buf[self.start..self.start + k].zeroize();
            self.start += k;
            n += k;
        }
        Ok(n)
    }
}

pub struct Blocks<R> {
    input: R,
    index: u32,
    left: u32,
    expected: Key,
    digest: Sha256,
    done: bool,
}
impl<R> Blocks<R> {
    pub fn new(input: R) -> Self {
        Self {
            input,
            index: 0,
            left: 0,
            expected: [0; 32],
            digest: Sha256::new(),
            done: false,
        }
    }
}
impl<R: Read> Read for Blocks<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.done || out.is_empty() {
            return Ok(0);
        }
        if self.left == 0 {
            let mut word = [0; 4];
            self.input.read_exact(&mut word)?;
            if u32::from_le_bytes(word) != self.index {
                return Err(Error::other("block index"));
            }
            self.index += 1;
            self.input.read_exact(&mut self.expected)?;
            self.input.read_exact(&mut word)?;
            self.left = u32::from_le_bytes(word);
            if self.left == 0 {
                if self.expected != [0; 32] || self.input.read(&mut word)? != 0 {
                    return Err(Error::other("invalid terminator"));
                }
                self.done = true;
                return Ok(0);
            }
        }
        let n = out.len().min(self.left as usize);
        self.input.read_exact(&mut out[..n])?;
        self.digest.update(&out[..n]);
        self.left -= n as u32;
        if self.left == 0 && self.digest.finalize_reset()[..] != self.expected {
            return Err(Error::other("block digest"));
        }
        Ok(n)
    }
}

pub struct Encoder<W> {
    sink: W,
    aes: Aes256,
    block: [u8; 16],
    used: usize,
    index: u32,
    framed: bool,
}
impl<W: Write> Encoder<W> {
    pub fn new(sink: W, key: &Key, iv: [u8; 16], start: Option<&Key>) -> io::Result<Self> {
        let mut enc = Self {
            sink,
            aes: Aes256::new(key.into()),
            block: iv,
            used: 0,
            index: 0,
            framed: start.is_some(),
        };
        if let Some(start) = start {
            enc.push(start)?;
        }
        Ok(enc)
    }
    fn push(&mut self, bytes: &[u8]) -> io::Result<()> {
        for b in bytes {
            self.block[self.used] ^= *b;
            self.used += 1;
            if self.used == 16 {
                self.aes.encrypt_block((&mut self.block).into());
                self.sink.write_all(&self.block)?;
                self.used = 0;
            }
        }
        Ok(())
    }
    pub fn finish(mut self) -> io::Result<()> {
        if self.framed {
            self.push(&self.index.to_le_bytes())?;
            self.push(&[0; 36])?;
        }
        let n = 16 - self.used;
        self.push(&[n as u8; 16][..n])?;
        self.sink.flush()
    }
}
impl<W> Drop for Encoder<W> {
    fn drop(&mut self) {
        self.block.zeroize()
    }
}
impl<W: Write> Write for Encoder<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if !self.framed {
            self.push(buf)?;
            return Ok(buf.len());
        }
        for part in buf.chunks(4096) {
            self.push(&self.index.to_le_bytes())?;
            self.index += 1;
            self.push(&hash(part))?;
            self.push(&(part.len() as u32).to_le_bytes())?;
            self.push(part)?;
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.sink.flush()
    }
}

pub struct Stream<R> {
    data: R,
    cipher: chacha20::ChaCha20,
}
impl<R: Read> Stream<R> {
    pub fn chacha20(data: R, key: &Key, nonce: &[u8; 12]) -> io::Result<Self> {
        use chacha20::cipher::KeyIvInit;
        let cipher = chacha20::ChaCha20::new(key.into(), nonce.into());
        Ok(Self { data, cipher })
    }
}
impl<R: Read> Read for Stream<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        use chacha20::cipher::StreamCipher;
        let n = self.data.read(out)?;
        self.cipher
            .try_apply_keystream(&mut out[..n])
            .map_err(|_| Error::other("ChaCha20 stream exhausted"))?;
        Ok(n)
    }
}

#[test]
fn chacha_stream_handles_partial_reads() -> io::Result<()> {
    use chacha20::cipher::{KeyIvInit, StreamCipher};
    let mut data = [42; 1031];
    let key = [7; 32];
    let nonce = [5; 12];
    chacha20::ChaCha20::new((&key).into(), (&nonce).into()).apply_keystream(&mut data);
    let mut reader = Stream::chacha20(data.as_slice(), &key, &nonce)?;
    let mut plain = [0; 1031];
    for chunk in plain.chunks_mut(19) {
        reader.read_exact(chunk)?;
    }
    assert_eq!(plain, [42; 1031]);
    assert_eq!(reader.read(&mut plain)?, 0);
    Ok(())
}
