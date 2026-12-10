//! Streaming body reads under the size cap, and gzip decompression
//! under the same cap.
//!
//! Both bounds matter: the wire body is capped while streaming, and a
//! gzip body is capped again on its *decompressed* size, so a small
//! wire body that expands far beyond the cap (a zip bomb) is stopped
//! the moment its decompressed size passes the cap, without buffering
//! unbounded output.

use std::future::poll_fn;
use std::io::Read as _;

use bytes::Bytes;
use http_body::Body;

/// Why a body could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReadError {
    /// A frame pushed the accumulated body past the cap.
    TooLarge,
    /// A body frame failed (a transport failure mid-body).
    Frame,
}

/// Why a gzip body could not be decompressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DecompressError {
    /// Decompressed output passed the cap.
    TooLarge,
    /// The gzip stream itself is invalid.
    Invalid,
}

/// Whether an inbound body is plain protobuf or gzip-compressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BodyEncoding {
    /// Plain protobuf (`Content-Encoding` absent or `identity`).
    Plain,
    /// Gzip-compressed protobuf.
    Gzip,
}

/// Read `body` frame by frame, accumulating at most `cap` bytes.
///
/// The cap is checked per frame, so the read stops the moment the body
/// exceeds it instead of buffering everything first. Non-data frames
/// (trailers) are ignored.
pub(crate) async fn read_capped_body<ReqBody>(
    body: ReqBody,
    cap: usize,
) -> Result<Vec<u8>, ReadError>
where
    ReqBody: Body<Data = Bytes> + Send + 'static,
    ReqBody::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let mut body = std::pin::pin!(body);
    let mut buf = Vec::new();
    loop {
        let frame = poll_fn(|cx| body.as_mut().poll_frame(cx)).await;
        let Some(frame) = frame else { break };
        let frame = frame.map_err(|_| ReadError::Frame)?;
        if let Ok(data) = frame.into_data() {
            if buf.len().saturating_add(data.len()) > cap {
                return Err(ReadError::TooLarge);
            }
            buf.extend_from_slice(&data);
        }
    }
    Ok(buf)
}

/// Decompress a gzip body, streaming the output under `cap`.
///
/// Output is read in 8 KiB chunks and the cap is checked per chunk, so
/// a zip-bomb-shaped body is stopped the moment its decompressed size
/// passes the cap, without buffering unbounded output. A gzip stream
/// that fails to decode is [`DecompressError::Invalid`].
pub(crate) fn decompress_gzip(wire: &[u8], cap: usize) -> Result<Vec<u8>, DecompressError> {
    let mut decoder = flate2::read::MultiGzDecoder::new(wire);
    let mut out = Vec::new();
    let mut chunk = [0_u8; 8192];
    loop {
        match decoder.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => {
                if out.len().saturating_add(read) > cap {
                    return Err(DecompressError::TooLarge);
                }
                // `read` is at most the chunk size, so this always
                // succeeds; the guard keeps the slicing honest.
                let Some(bytes) = chunk.get(..read) else {
                    return Err(DecompressError::Invalid);
                };
                out.extend_from_slice(bytes);
            }
            Err(_) => return Err(DecompressError::Invalid),
        }
    }
    Ok(out)
}
