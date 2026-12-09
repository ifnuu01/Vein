//! Lexer and container state-machine transitions for [`super::JsonStreamScanner`].

use super::{
    ArrayState, ContainerFrame, ContainerKind, JsonStreamScanner, LexerMode, MAX_KEY_BYTES,
    MAX_NESTING_DEPTH, MAX_UNIQUE_PATHS, ObjectState,
};

impl JsonStreamScanner {
    pub(super) fn step(&mut self, byte: u8, offset: u64) {
        match self.lexer {
            LexerMode::InKeyString { escaped } => {
                self.step_key_string(byte, escaped);
            }
            LexerMode::InValueString {
                escaped,
                start_offset,
                field_idx,
            } => {
                self.step_value_string(byte, offset, escaped, start_offset, field_idx);
            }
            LexerMode::InPrimitive {
                start_offset,
                field_idx,
            } => {
                if is_primitive_delimiter(byte) {
                    let size = offset.saturating_sub(start_offset);
                    self.add_field_size(field_idx, size);
                    self.lexer = LexerMode::Normal;
                    self.mark_value_complete();
                    self.step_normal(byte, offset);
                }
            }
            LexerMode::Normal => {
                self.step_normal(byte, offset);
            }
        }
    }

    fn step_key_string(&mut self, byte: u8, escaped: bool) {
        if escaped {
            let unescaped = match byte {
                b'"' => b'"',
                b'\\' => b'\\',
                b'/' => b'/',
                b'b' => 0x08,
                b'f' => 0x0C,
                b'n' => b'\n',
                b'r' => b'\r',
                b't' => b'\t',
                other => other,
            };
            if self.pending_key_bytes.len() < MAX_KEY_BYTES {
                self.pending_key_bytes.push(unescaped);
            }
            self.lexer = LexerMode::InKeyString { escaped: false };
            return;
        }

        if byte == b'\\' {
            self.lexer = LexerMode::InKeyString { escaped: true };
            return;
        }

        if byte == b'"' {
            self.lexer = LexerMode::Normal;
            if let Some(ContainerFrame {
                kind: ContainerKind::Object(state),
                ..
            }) = self.stack.last_mut()
            {
                *state = ObjectState::Colon;
            } else {
                self.invalid = true;
            }
            return;
        }

        if self.pending_key_bytes.len() < MAX_KEY_BYTES {
            self.pending_key_bytes.push(byte);
        }
    }

    fn step_value_string(
        &mut self,
        byte: u8,
        offset: u64,
        escaped: bool,
        start_offset: u64,
        field_idx: Option<usize>,
    ) {
        if escaped {
            self.lexer = LexerMode::InValueString {
                escaped: false,
                start_offset,
                field_idx,
            };
            return;
        }

        if byte == b'\\' {
            self.lexer = LexerMode::InValueString {
                escaped: true,
                start_offset,
                field_idx,
            };
            return;
        }

        if byte == b'"' {
            let size = offset.saturating_add(1).saturating_sub(start_offset);
            self.add_field_size(field_idx, size);
            self.lexer = LexerMode::Normal;
            self.mark_value_complete();
        }
    }

    fn step_normal(&mut self, byte: u8, offset: u64) {
        if byte.is_ascii_whitespace() {
            return;
        }

        let Some(top_kind) = self.stack.last().map(|f| f.kind) else {
            if self.finished_root {
                self.invalid = true;
                return;
            }
            self.start_value(byte, offset, None);
            return;
        };

        match top_kind {
            ContainerKind::Object(obj_state) => self.step_object(obj_state, byte, offset),
            ContainerKind::Array(arr_state) => self.step_array(arr_state, byte, offset),
        }
    }

    fn step_object(&mut self, state: ObjectState, byte: u8, offset: u64) {
        match state {
            ObjectState::KeyOrClose => match byte {
                b'}' => self.close_container(offset),
                b'"' => {
                    self.pending_key_bytes.clear();
                    self.lexer = LexerMode::InKeyString { escaped: false };
                }
                _ => self.invalid = true,
            },
            ObjectState::Key => {
                if byte == b'"' {
                    self.pending_key_bytes.clear();
                    self.lexer = LexerMode::InKeyString { escaped: false };
                } else {
                    self.invalid = true;
                }
            }
            ObjectState::Colon => {
                if byte != b':' {
                    self.invalid = true;
                    return;
                }
                self.pending_field_idx = self.register_pending_key();
                if let Some(ContainerFrame {
                    kind: ContainerKind::Object(s),
                    ..
                }) = self.stack.last_mut()
                {
                    *s = ObjectState::Value;
                }
            }
            ObjectState::Value => {
                let field_idx = self.pending_field_idx.take();
                self.start_value(byte, offset, field_idx);
            }
            ObjectState::CommaOrClose => match byte {
                b',' => {
                    if let Some(ContainerFrame {
                        kind: ContainerKind::Object(s),
                        ..
                    }) = self.stack.last_mut()
                    {
                        *s = ObjectState::Key;
                    }
                }
                b'}' => self.close_container(offset),
                _ => self.invalid = true,
            },
        }
    }

    fn step_array(&mut self, state: ArrayState, byte: u8, offset: u64) {
        match state {
            ArrayState::ValueOrClose => match byte {
                b']' => self.close_container(offset),
                _ => self.start_value(byte, offset, None),
            },
            ArrayState::Value => {
                self.start_value(byte, offset, None);
            }
            ArrayState::CommaOrClose => match byte {
                b',' => {
                    if let Some(ContainerFrame {
                        kind: ContainerKind::Array(s),
                        ..
                    }) = self.stack.last_mut()
                    {
                        *s = ArrayState::Value;
                    }
                }
                b']' => self.close_container(offset),
                _ => self.invalid = true,
            },
        }
    }

    fn start_value(&mut self, byte: u8, offset: u64, field_idx: Option<usize>) {
        match byte {
            b'{' => {
                if self.stack.len() >= MAX_NESTING_DEPTH {
                    self.scan_truncated = true;
                    return;
                }
                let path_prefix = self.compute_child_container_prefix(field_idx, false);
                self.stack.push(ContainerFrame {
                    kind: ContainerKind::Object(ObjectState::KeyOrClose),
                    path_prefix,
                    field_path_idx: field_idx,
                    value_start_offset: offset,
                });
            }
            b'[' => {
                if self.stack.len() >= MAX_NESTING_DEPTH {
                    self.scan_truncated = true;
                    return;
                }
                let path_prefix = self.compute_child_container_prefix(field_idx, true);
                self.stack.push(ContainerFrame {
                    kind: ContainerKind::Array(ArrayState::ValueOrClose),
                    path_prefix,
                    field_path_idx: field_idx,
                    value_start_offset: offset,
                });
            }
            b'"' => {
                self.lexer = LexerMode::InValueString {
                    escaped: false,
                    start_offset: offset,
                    field_idx,
                };
            }
            b't' | b'f' | b'n' | b'-' | b'0'..=b'9' => {
                self.lexer = LexerMode::InPrimitive {
                    start_offset: offset,
                    field_idx,
                };
            }
            _ => {
                self.invalid = true;
            }
        }
    }

    fn compute_child_container_prefix(&self, field_idx: Option<usize>, is_array: bool) -> String {
        let base = if let Some(idx) = field_idx {
            self.paths.get(idx).map_or("", String::as_str)
        } else if let Some(parent) = self.stack.last() {
            parent.path_prefix.as_str()
        } else {
            ""
        };

        if is_array {
            let mut out = String::with_capacity(base.len() + 2);
            out.push_str(base);
            out.push_str("[]");
            out
        } else {
            base.to_owned()
        }
    }

    fn close_container(&mut self, offset: u64) {
        if let Some(frame) = self.stack.pop() {
            let size = offset
                .saturating_add(1)
                .saturating_sub(frame.value_start_offset);
            self.add_field_size(frame.field_path_idx, size);
            self.mark_value_complete();
        } else {
            self.invalid = true;
        }
    }

    fn mark_value_complete(&mut self) {
        match self.stack.last_mut() {
            Some(ContainerFrame {
                kind: ContainerKind::Object(state),
                ..
            }) => {
                *state = ObjectState::CommaOrClose;
            }
            Some(ContainerFrame {
                kind: ContainerKind::Array(state),
                ..
            }) => {
                *state = ArrayState::CommaOrClose;
            }
            None => {
                self.finished_root = true;
            }
        }
    }

    fn register_pending_key(&mut self) -> Option<usize> {
        let key = String::from_utf8_lossy(&self.pending_key_bytes);
        let parent_prefix = self
            .stack
            .last()
            .map_or("", |frame| frame.path_prefix.as_str());

        self.scratch_path.clear();
        if !parent_prefix.is_empty() {
            self.scratch_path.push_str(parent_prefix);
            self.scratch_path.push('.');
        }
        self.scratch_path.push_str(&key);

        if let Some(&existing_idx) = self.path_to_idx.get(self.scratch_path.as_str()) {
            return Some(existing_idx);
        }

        if self.paths.len() >= MAX_UNIQUE_PATHS {
            return None;
        }

        let idx = self.paths.len();
        let owned = self.scratch_path.clone();
        self.paths.push(owned.clone());
        self.path_sizes.push(0);
        self.path_to_idx.insert(owned, idx);
        Some(idx)
    }
}

const fn is_primitive_delimiter(byte: u8) -> bool {
    byte.is_ascii_whitespace() || matches!(byte, b',' | b'}' | b']')
}
