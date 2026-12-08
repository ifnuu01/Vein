//! Streaming HTTP body capture with bounded preview extraction and
//! `gzip` / `br` (Brotli) decompression.

use crate::scanner::{JsonStreamScanner, MAX_SCAN_BYTES};
use flate2::write::GzDecoder;
use std::io::{self, Write};
use vein_core::event::IngestMeta;

/// Output produced when a streaming body finishes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedBody {
    /// Capped UTF-8 preview (at most `max_body_bytes`), or `None` for empty/binary bodies.
    pub preview: Option<String>,
    /// Metadata extracted prior to truncation.
    pub meta: IngestMeta,
}

/// Supported `Content-Encoding` modes for body capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentEncoding {
    Identity,
    Gzip,
    Brotli,
    Unsupported,
}

impl ContentEncoding {
    /// Parses an HTTP `Content-Encoding` header value.
    #[must_use]
    pub fn from_header(value: Option<&str>) -> Self {
        let Some(raw) = value else {
            return Self::Identity;
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("identity") {
            return Self::Identity;
        }
        if trimmed.eq_ignore_ascii_case("gzip") || trimmed.eq_ignore_ascii_case("x-gzip") {
            return Self::Gzip;
        }
        if trimmed.eq_ignore_ascii_case("br") {
            return Self::Brotli;
        }
        Self::Unsupported
    }
}

/// Returns `true` if a `Content-Type` header denotes a JSON payload.
#[must_use]
pub fn is_json_content_type(content_type: Option<&str>) -> bool {
    let Some(raw) = content_type else {
        return false;
    };
    let mime = raw
        .split(';')
        .next()
        .map_or("", str::trim)
        .to_ascii_lowercase();
    mime == "application/json" || mime == "text/json" || mime.ends_with("+json")
}

/// Returns `true` if a `Content-Type` header is suitable for UTF-8 preview capture.
#[must_use]
pub fn is_previewable_content_type(content_type: Option<&str>) -> bool {
    let Some(raw) = content_type else {
        return true;
    };
    let mime = raw
        .split(';')
        .next()
        .map_or("", str::trim)
        .to_ascii_lowercase();
    if mime.is_empty() {
        return true;
    }
    mime.starts_with("text/")
        || mime == "application/json"
        || mime.ends_with("+json")
        || mime == "application/xml"
        || mime.ends_with("+xml")
        || mime == "application/x-www-form-urlencoded"
        || mime == "application/javascript"
        || mime == "application/graphql"
}

/// Streaming HTTP body tap that captures a capped UTF-8 preview and runs
/// [`JsonStreamScanner`] on JSON payloads (including streaming `gzip`/`br` decompression).
pub struct BodyCapture {
    wire_bytes: u64,
    is_json: bool,
    encoding: ContentEncoding,
    decoder: Option<DecoderPipe>,
    decoder_failed: bool,
}

enum DecoderPipe {
    Identity(Box<CaptureSink>),
    Gzip(Box<GzDecoder<CaptureSink>>),
    Brotli(Box<brotli::DecompressorWriter<CaptureSink>>),
}

impl BodyCapture {
    /// Creates a new streaming body capture for a request or response.
    #[must_use]
    pub fn new(
        content_type: Option<&str>,
        content_encoding: Option<&str>,
        max_preview_bytes: usize,
    ) -> Self {
        let is_json = is_json_content_type(content_type);
        let capture_preview = is_json || is_previewable_content_type(content_type);
        let encoding = ContentEncoding::from_header(content_encoding);

        let sink = CaptureSink::new(is_json, capture_preview, max_preview_bytes);
        let decoder = match encoding {
            ContentEncoding::Identity => Some(DecoderPipe::Identity(Box::new(sink))),
            ContentEncoding::Gzip if capture_preview => {
                Some(DecoderPipe::Gzip(Box::new(GzDecoder::new(sink))))
            }
            ContentEncoding::Brotli if capture_preview => Some(DecoderPipe::Brotli(Box::new(
                brotli::DecompressorWriter::new(sink, 4096),
            ))),
            ContentEncoding::Gzip | ContentEncoding::Brotli | ContentEncoding::Unsupported => None,
        };

        Self {
            wire_bytes: 0,
            is_json,
            encoding,
            decoder,
            decoder_failed: false,
        }
    }

    /// Feeds the next chunk of raw wire bytes into the capture without buffering the whole body.
    pub fn feed(&mut self, chunk: &[u8]) {
        let len_u64 = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
        self.wire_bytes = self.wire_bytes.saturating_add(len_u64);
        if chunk.is_empty() || self.decoder_failed {
            return;
        }

        let Some(decoder) = self.decoder.as_mut() else {
            return;
        };

        match decoder {
            DecoderPipe::Identity(sink) => {
                sink.ingest(chunk);
            }
            DecoderPipe::Gzip(gz) => {
                if gz.get_ref().is_decompression_capped() {
                    return;
                }
                if gz.write_all(chunk).is_err() {
                    self.decoder_failed = true;
                }
            }
            DecoderPipe::Brotli(br) => {
                if br.get_ref().is_decompression_capped() {
                    return;
                }
                if br.write_all(chunk).is_err() {
                    self.decoder_failed = true;
                }
            }
        }
    }

    /// Finalizes decompression, finishes the JSON scanner, and produces the capped preview + [`IngestMeta`].
    #[must_use]
    pub fn finish(self) -> CapturedBody {
        let sink = match self.decoder {
            None => None,
            Some(DecoderPipe::Identity(sink)) => Some(*sink),
            Some(DecoderPipe::Gzip(gz)) => gz.finish().ok(),
            Some(DecoderPipe::Brotli(br)) => match br.into_inner() {
                Ok(sink) | Err(sink) => Some(sink),
            },
        };

        let Some(sink) = sink else {
            return CapturedBody {
                preview: None,
                meta: IngestMeta {
                    body_bytes: self.wire_bytes,
                    ..IngestMeta::default()
                },
            };
        };

        let mut captured = sink.finish();
        if !self.is_json || self.decoder_failed || self.encoding == ContentEncoding::Identity {
            captured.meta.body_bytes = self.wire_bytes;
        }
        captured
    }
}

/// Internal sink receiving uncompressed bytes from either the identity stream or a decompressor.
struct CaptureSink {
    scanner: Option<JsonStreamScanner>,
    capture_preview: bool,
    max_preview_bytes: usize,
    preview_buf: Vec<u8>,
    ingested_bytes: u64,
    decompression_capped: bool,
}

impl CaptureSink {
    fn new(is_json: bool, capture_preview: bool, max_preview_bytes: usize) -> Self {
        Self {
            scanner: is_json.then(JsonStreamScanner::new),
            capture_preview,
            max_preview_bytes,
            preview_buf: Vec::new(),
            ingested_bytes: 0,
            decompression_capped: false,
        }
    }

    const fn is_decompression_capped(&self) -> bool {
        self.decompression_capped
    }

    fn ingest(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }

        if self.capture_preview && self.preview_buf.len() < self.max_preview_bytes {
            let remaining = self
                .max_preview_bytes
                .saturating_sub(self.preview_buf.len());
            let take = remaining.min(bytes.len());
            self.preview_buf.extend_from_slice(&bytes[..take]);
        }

        let len_u64 = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        self.ingested_bytes = self.ingested_bytes.saturating_add(len_u64);

        if let Some(scanner) = self.scanner.as_mut() {
            scanner.feed(bytes);
            if scanner.is_truncated() {
                self.decompression_capped = true;
            }
        } else if self.ingested_bytes >= MAX_SCAN_BYTES {
            self.decompression_capped = true;
        }
    }

    fn finish(self) -> CapturedBody {
        let preview = if self.capture_preview && !self.preview_buf.is_empty() {
            decode_utf8_preview(&self.preview_buf)
        } else {
            None
        };

        let meta = match self.scanner {
            Some(scanner) => scanner.finish(),
            None => IngestMeta {
                body_bytes: self.ingested_bytes,
                ..IngestMeta::default()
            },
        };

        CapturedBody { preview, meta }
    }
}

impl Write for CaptureSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.decompression_capped {
            // Stop consuming decompressed bytes once the 20 MB cap is hit so zip bombs
            // cannot exhaust CPU or memory; return `Ok` to keep the writer clean.
            return Ok(buf.len());
        }
        self.ingest(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Converts a bounded byte prefix into a valid UTF-8 string without panicking on split codepoints.
fn decode_utf8_preview(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    match std::str::from_utf8(bytes) {
        Ok(s) => Some(s.to_owned()),
        Err(err) => {
            let valid_up_to = err.valid_up_to();
            if err.error_len().is_none() && valid_up_to > 0 {
                std::str::from_utf8(&bytes[..valid_up_to])
                    .ok()
                    .map(str::to_owned)
            } else {
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;

    #[test]
    fn finds_vendor_cost_at_byte_80kb_in_150kb_response_before_64kb_preview_cut() {
        let padding_before = "a".repeat(80 * 1024);
        let padding_after = "b".repeat(70 * 1024);
        let payload = format!(
            r#"{{"paddingBefore":"{padding_before}","vendorCost":199.95,"paddingAfter":"{padding_after}"}}"#
        );
        assert!(payload.len() > 150 * 1024);

        let mut capture = BodyCapture::new(Some("application/json"), None, 64 * 1024);
        for chunk in payload.as_bytes().chunks(137) {
            capture.feed(chunk);
        }

        let result = capture.finish();
        let preview = result.preview.expect("expected preview");
        assert!(preview.len() <= 64 * 1024);
        assert!(
            !preview.contains("vendorCost"),
            "vendorCost is past the 64 KB preview cut"
        );
        assert!(
            result
                .meta
                .json_key_paths
                .contains(&"vendorCost".to_owned()),
            "scanner must find vendorCost at byte 80 KB"
        );
        assert_eq!(result.meta.body_bytes, payload.len() as u64);
        assert!(!result.meta.scan_truncated);
    }

    #[test]
    fn decompresses_gzip_and_brotli_for_preview_and_json_scan() {
        let raw_json = r#"{"order":{"id":1,"lines":[{"vendorCost":77}]}}"#;

        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(raw_json.as_bytes()).unwrap();
        let gzipped = gz.finish().unwrap();

        let mut gz_cap = BodyCapture::new(
            Some("application/json; charset=utf-8"),
            Some("gzip"),
            64 * 1024,
        );
        for chunk in gzipped.chunks(11) {
            gz_cap.feed(chunk);
        }
        let gz_res = gz_cap.finish();
        assert_eq!(gz_res.preview.as_deref(), Some(raw_json));
        assert!(
            gz_res
                .meta
                .json_key_paths
                .contains(&"order.lines[].vendorCost".to_owned())
        );

        let mut br_buf = Vec::new();
        {
            let mut br_enc = brotli::CompressorWriter::new(&mut br_buf, 4096, 4, 22);
            br_enc.write_all(raw_json.as_bytes()).unwrap();
        }
        let mut br_cap = BodyCapture::new(Some("application/json"), Some("br"), 64 * 1024);
        for chunk in br_buf.chunks(9) {
            br_cap.feed(chunk);
        }
        let br_res = br_cap.finish();
        assert_eq!(br_res.preview.as_deref(), Some(raw_json));
        assert!(
            br_res
                .meta
                .json_key_paths
                .contains(&"order.lines[].vendorCost".to_owned())
        );
    }

    #[test]
    fn non_json_binary_body_records_only_body_bytes() {
        let binary = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0xFF, 0x00];
        let mut cap = BodyCapture::new(Some("image/png"), None, 64 * 1024);
        cap.feed(&binary);
        let res = cap.finish();

        assert!(res.preview.is_none());
        assert!(res.meta.json_key_paths.is_empty());
        assert!(res.meta.field_sizes.is_empty());
        assert_eq!(res.meta.body_bytes, binary.len() as u64);
    }
}
