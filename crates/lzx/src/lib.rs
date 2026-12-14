#![allow(clippy::needless_range_loop)]
//! XMemCompress-compatible LZX for the `red4` precompressor.
//!
//! * [`compress`] reproduces, bit for bit, the encoder statically linked into the original
//!   `cls-red4.dll` (XMem LZX, 128 KiB window, 512 KiB partition, non-streaming).
//! * [`decompress`] decodes XMem-framed LZX streams.

mod decode;
mod encode;
mod huffman;
pub mod tables;

pub use decode::{decompress, DecodeError, Decoder};
pub use encode::{compress, compress_with, CompressError, EncoderParams};
