//! Bounded-memory streaming JSON metadata scanner.
//!
//! Runs BEFORE the 64 KB preview truncation cut so downstream rules such as
//! `client-field-leak` and `payload-bloat` observe key paths and field sizes
//! across the full payload (up to [`MAX_SCAN_BYTES`] = 20 MB) while using memory
//! bounded strictly by nesting depth and the 1,000-path cap.

mod machine;

use std::collections::HashMap;
use vein_core::event::{FieldSize, IngestMeta};

/// Maximum decompressed/raw bytes scanned per body before halting and setting `scan_truncated`.
pub const MAX_SCAN_BYTES: u64 = 20 * 1024 * 1024;

/// Maximum unique JSON key paths collected per body.
pub const MAX_UNIQUE_PATHS: usize = 1_000;

/// Maximum entries returned in `IngestMeta::field_sizes`.
pub const MAX_FIELD_SIZES: usize = 20;

/// Defensive maximum nesting depth for the scanner stack.
pub const MAX_NESTING_DEPTH: usize = 256;

/// Defensive maximum byte length stored for a single JSON object key.
const MAX_KEY_BYTES: usize = 256;

/// Incremental, depth-bounded JSON scanner that extracts key paths and field sizes
/// without storing any JSON values.
pub struct JsonStreamScanner {
    total_body_bytes: u64,
    scanned_bytes: u64,
    max_scan_bytes: u64,
    scan_truncated: bool,
    invalid: bool,
    finished_root: bool,
    stack: Vec<ContainerFrame>,
    lexer: LexerMode,
    pending_key_bytes: Vec<u8>,
    pending_field_idx: Option<usize>,
    paths: Vec<String>,
    path_sizes: Vec<u64>,
    path_to_idx: HashMap<String, usize>,
    scratch_path: String,
}

#[derive(Debug, Clone)]
pub(super) struct ContainerFrame {
    pub kind: ContainerKind,
    pub path_prefix: String,
    pub field_path_idx: Option<usize>,
    pub value_start_offset: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ContainerKind {
    Object(ObjectState),
    Array(ArrayState),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ObjectState {
    KeyOrClose,
    Key,
    Colon,
    Value,
    CommaOrClose,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ArrayState {
    ValueOrClose,
    Value,
    CommaOrClose,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LexerMode {
    Normal,
    InKeyString {
        escaped: bool,
    },
    InValueString {
        escaped: bool,
        start_offset: u64,
        field_idx: Option<usize>,
    },
    InPrimitive {
        start_offset: u64,
        field_idx: Option<usize>,
    },
}

impl Default for JsonStreamScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl JsonStreamScanner {
    /// Creates a scanner with the default 20 MB scan limit.
    #[must_use]
    pub fn new() -> Self {
        Self::with_max_scan_bytes(MAX_SCAN_BYTES)
    }

    /// Creates a scanner with a custom byte cap (primarily for tests).
    #[must_use]
    pub fn with_max_scan_bytes(max_scan_bytes: u64) -> Self {
        Self {
            total_body_bytes: 0,
            scanned_bytes: 0,
            max_scan_bytes,
            scan_truncated: false,
            invalid: false,
            finished_root: false,
            stack: Vec::with_capacity(16),
            lexer: LexerMode::Normal,
            pending_key_bytes: Vec::with_capacity(64),
            pending_field_idx: None,
            paths: Vec::new(),
            path_sizes: Vec::new(),
            path_to_idx: HashMap::new(),
            scratch_path: String::with_capacity(128),
        }
    }

    /// Returns `true` if scanning has stopped due to reaching the scan byte cap.
    #[must_use]
    pub const fn is_truncated(&self) -> bool {
        self.scan_truncated
    }

    /// Feeds an arbitrary chunk of bytes into the streaming scanner.
    ///
    /// Never panics on invalid, truncated, deeply nested, or non-UTF-8 input.
    pub fn feed(&mut self, chunk: &[u8]) {
        let chunk_len_u64 = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
        self.total_body_bytes = self.total_body_bytes.saturating_add(chunk_len_u64);

        if chunk.is_empty() || self.invalid || self.scan_truncated {
            return;
        }

        let remaining_budget = self.max_scan_bytes.saturating_sub(self.scanned_bytes);
        let hit_cap = chunk_len_u64 > remaining_budget;
        let to_scan = if hit_cap {
            usize::try_from(remaining_budget).unwrap_or(chunk.len())
        } else {
            chunk.len()
        };

        for &byte in &chunk[..to_scan] {
            let offset = self.scanned_bytes;
            self.scanned_bytes = self.scanned_bytes.saturating_add(1);
            self.step(byte, offset);
            if self.invalid || self.scan_truncated {
                break;
            }
        }

        if hit_cap {
            self.scan_truncated = true;
        }
    }

    /// Finalizes scanning and produces [`IngestMeta`] with unique key paths,
    /// top-20 largest field sizes, total `body_bytes`, and `scan_truncated`.
    #[must_use]
    pub fn finish(mut self) -> IngestMeta {
        if let LexerMode::InPrimitive {
            start_offset,
            field_idx,
        } = self.lexer
        {
            let size = self.scanned_bytes.saturating_sub(start_offset);
            self.add_field_size(field_idx, size);
            self.lexer = LexerMode::Normal;
        }

        let mut sized: Vec<FieldSize> = self
            .paths
            .iter()
            .zip(self.path_sizes.iter())
            .filter(|(_, bytes)| **bytes > 0)
            .map(|(path, bytes)| FieldSize {
                path: path.clone(),
                bytes: usize::try_from(*bytes).unwrap_or(usize::MAX),
            })
            .collect();

        sized.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.path.cmp(&b.path)));
        sized.truncate(MAX_FIELD_SIZES);

        IngestMeta {
            json_key_paths: self.paths,
            field_sizes: sized,
            body_bytes: self.total_body_bytes,
            scan_truncated: self.scan_truncated,
            ..IngestMeta::default()
        }
    }

    pub(super) fn add_field_size(&mut self, field_idx: Option<usize>, bytes: u64) {
        if let Some(idx) = field_idx
            && let Some(slot) = self.path_sizes.get_mut(idx)
        {
            *slot = slot.saturating_add(bytes);
        }
    }
}
