//! Bounded lexical preflight for source text, not an AttoLang parser.
//! No authority to certify types, effects, ownership or compiler acceptance.

pub const MAX_SOURCE_BYTES: usize = 1024 * 1024;
pub const MAX_COMMENT_DEPTH: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    SourceTooLarge,
    NulByte,
    UnterminatedBlockComment,
    BlockCommentTooDeep,
    UnterminatedLiteral,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Diagnostic {
    pub kind: Kind,
    /// Zero-based byte offset; an input-size boundary may bisect a UTF-8 scalar.
    pub byte_offset: usize,
    /// One-based line and byte column. LF terminates a line.
    pub line: usize,
    pub byte_column: usize,
}

fn diagnostic(source: &str, offset: usize, kind: Kind) -> Diagnostic {
    let prefix = &source.as_bytes()[..offset];
    let line = 1 + prefix.iter().filter(|&&b| b == b'\n').count();
    let byte_column = prefix
        .iter()
        .rposition(|&b| b == b'\n')
        .map_or(prefix.len() + 1, |last| prefix.len() - last);
    Diagnostic {
        kind,
        byte_offset: offset,
        line,
        byte_column,
    }
}

/// Checks bounded lexical containers; quoted strings and backticks are opaque.
/// Does not parse interpolation, identifiers, symbols, types or ownership.
/// Size then NUL checks precede container diagnostics deterministically.
pub fn preflight(source: &str) -> Result<(), Diagnostic> {
    if source.len() > MAX_SOURCE_BYTES {
        return Err(diagnostic(source, MAX_SOURCE_BYTES, Kind::SourceTooLarge));
    }
    let bytes = source.as_bytes();
    if let Some(offset) = bytes.iter().position(|&b| b == 0) {
        return Err(diagnostic(source, offset, Kind::NulByte));
    }

    let mut i = 0;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"//") {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if bytes[i..].starts_with(b"/*") {
            let start = i;
            let mut depth = 1;
            i += 2;
            while i < bytes.len() && depth > 0 {
                if bytes[i..].starts_with(b"/*") {
                    if depth == MAX_COMMENT_DEPTH {
                        return Err(diagnostic(source, i, Kind::BlockCommentTooDeep));
                    }
                    depth += 1;
                    i += 2;
                } else if bytes[i..].starts_with(b"*/") {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if depth != 0 {
                return Err(diagnostic(source, start, Kind::UnterminatedBlockComment));
            }
        } else if matches!(bytes[i], b'\'' | b'"' | b'\x60') {
            let start = i;
            let quote = bytes[i];
            let mut closed = false;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                } else if bytes[i] == quote {
                    i += 1;
                    closed = true;
                    break;
                } else {
                    i += 1;
                }
            }
            if !closed {
                return Err(diagnostic(source, start, Kind::UnterminatedLiteral));
            }
        } else {
            i += 1;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admits_ordinary_containers_without_claiming_grammar() {
        for source in [
            "pub pure fnc main(): int { return 5; }",
            "mtd (self: Counter) foo() -> int :: 5 end",
            "/* before /* nested */ after */ val x = \"/* not a comment */\";",
            "// /* only comment\nval z = \x60raw // and /*\x60",
            "#\"symbol with spaces\"",
            "val x = '\\\'';",
            "// final comment without LF",
        ] {
            assert_eq!(preflight(source), Ok(()), "{source}");
        }
    }

    #[test]
    fn deterministic_byte_spans_and_precedence() {
        assert_eq!(
            preflight("é\n/* outer /* inner */"),
            Err(Diagnostic {
                kind: Kind::UnterminatedBlockComment,
                byte_offset: 3,
                line: 2,
                byte_column: 1,
            })
        );
        assert_eq!(
            preflight("é \"not closed").unwrap_err(),
            Diagnostic {
                kind: Kind::UnterminatedLiteral,
                byte_offset: 3,
                line: 1,
                byte_column: 4,
            }
        );
        assert_eq!(preflight("abc\0def").unwrap_err().byte_offset, 3);
        for source in ["// ignored\0still rejected", "\"escaped \\\0\"", "/*\0"] {
            assert_eq!(preflight(source).unwrap_err().kind, Kind::NulByte);
        }
        for source in ["\"", "'", "\x60", "\"trailing\\"] {
            assert_eq!(
                preflight(source).unwrap_err().kind,
                Kind::UnterminatedLiteral
            );
        }
    }

    #[test]
    fn exact_size_boundary_and_multibyte_boundary() {
        let mut source = "x".repeat(MAX_SOURCE_BYTES);
        assert_eq!(preflight(&source), Ok(()));
        source.push('\0');
        assert_eq!(
            preflight(&source).unwrap_err().kind,
            Kind::SourceTooLarge
        );
        let source = format!("{}é", "x".repeat(MAX_SOURCE_BYTES - 1));
        assert_eq!(
            preflight(&source),
            Err(Diagnostic {
                kind: Kind::SourceTooLarge,
                byte_offset: MAX_SOURCE_BYTES,
                line: 1,
                byte_column: MAX_SOURCE_BYTES + 1,
            })
        );
    }

    #[test]
    fn exact_depth_boundary_and_first_rejected_opener() {
        let valid = format!(
            "{}{}",
            "/*".repeat(MAX_COMMENT_DEPTH),
            "*/".repeat(MAX_COMMENT_DEPTH)
        );
        assert_eq!(preflight(&valid), Ok(()));
        let invalid = format!(
            "{}{}",
            "/*".repeat(MAX_COMMENT_DEPTH + 1),
            "*/".repeat(MAX_COMMENT_DEPTH + 1)
        );
        assert_eq!(
            preflight(&invalid),
            Err(Diagnostic {
                kind: Kind::BlockCommentTooDeep,
                byte_offset: 2 * MAX_COMMENT_DEPTH,
                line: 1,
                byte_column: 2 * MAX_COMMENT_DEPTH + 1,
            })
        );
    }
}
