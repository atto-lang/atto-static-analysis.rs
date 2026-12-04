//! Bounded lexical preflight for source text, not an AttoLang parser.
//! No authority to certify types, effects, ownership or compiler acceptance.

pub const MAX_SOURCE_BYTES: usize = 1024 * 1024;
pub const MAX_COMMENT_DEPTH: usize = 1024;
pub const MAX_FINDINGS: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    SourceTooLarge,
    NulByte,
    UnterminatedBlockComment,
    BlockCommentTooDeep,
    UnterminatedLiteral,
    TooManyFindings,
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
    walk_visible(source, |_, _| {})
}

// Emit only complete UTF-8 spans outside opaque containers. A callback never
// grants parser authority; lexical errors invalidate all provisional findings.
fn walk_visible(source: &str, mut visible: impl FnMut(usize, &str)) -> Result<(), Diagnostic> {
    if source.len() > MAX_SOURCE_BYTES {
        return Err(diagnostic(source, MAX_SOURCE_BYTES, Kind::SourceTooLarge));
    }
    let bytes = source.as_bytes();
    if let Some(offset) = bytes.iter().position(|&b| b == 0) {
        return Err(diagnostic(source, offset, Kind::NulByte));
    }

    let mut i = 0;
    let mut visible_start = 0;
    while i < bytes.len() {
        let opaque = bytes[i..].starts_with(b"//")
            || bytes[i..].starts_with(b"/*")
            || matches!(bytes[i], b'\'' | b'"' | b'\x60');
        if opaque && visible_start < i {
            visible(visible_start, &source[visible_start..i]);
        }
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
        if opaque {
            visible_start = i;
        }
    }
    if visible_start < bytes.len() {
        visible(visible_start, &source[visible_start..]);
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Finding {
    pub byte_offset: usize,
    pub line: usize,
    pub byte_column: usize,
    pub scalar_column: usize,
    pub code: &'static str,
}

fn is_ident(ch: char) -> bool {
    ch == '_' || ch.is_alphanumeric()
}

fn skip_ident(text: &str, mut i: usize) -> usize {
    while i < text.len() {
        let ch = text[i..].chars().next().expect("scalar boundary");
        if !is_ident(ch) {
            break;
        }
        i += ch.len_utf8();
    }
    i
}

/// Bounded advisory preview, not a language lexer or a safety certificate.
/// Masks opaque containers and an immediately adjacent #identifier. Unicode
/// alphanumeric runs are conservative token boundaries, not the full grammar.
/// Malformed input takes precedence over the finding budget; no partial report.
pub fn scan_unsafe(source: &str) -> Result<Vec<Finding>, Diagnostic> {
    let mut offsets = Vec::new();
    let mut overflow = None;
    walk_visible(source, |base, text| {
        if overflow.is_some() {
            return;
        }
        let mut i = 0;
        while i < text.len() {
            let ch = text[i..].chars().next().expect("scalar boundary");
            if ch == '#' {
                i = skip_ident(text, i + 1);
            } else if is_ident(ch) {
                let start = i;
                i = skip_ident(text, i);
                if &text[start..i] == "unsafe" {
                    if offsets.len() == MAX_FINDINGS {
                        overflow = Some(base + start);
                        return;
                    }
                    offsets.push(base + start);
                }
            } else {
                i += ch.len_utf8();
            }
        }
    })?;
    if let Some(offset) = overflow {
        return Err(diagnostic(source, offset, Kind::TooManyFindings));
    }

    // Advance one cursor across the original source, including masked spans.
    // Each scalar is visited at most once; no per-finding prefix rescans.
    let mut cursor = 0;
    let mut line = 1;
    let mut byte_column = 1;
    let mut scalar_column = 1;
    let mut findings = Vec::with_capacity(offsets.len());
    for offset in offsets {
        for ch in source[cursor..offset].chars() {
            if ch == '\n' {
                line += 1;
                byte_column = 1;
                scalar_column = 1;
            } else {
                byte_column += ch.len_utf8();
                scalar_column += 1;
            }
        }
        findings.push(Finding {
            byte_offset: offset,
            line,
            byte_column,
            scalar_column,
            code: "ATTO001",
        });
        cursor = offset;
    }
    Ok(findings)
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
        assert_eq!(preflight(&source).unwrap_err().kind, Kind::SourceTooLarge);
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

    #[test]
    fn lint_preserves_original_controls_and_utf8_coordinates() {
        let source = "α unsafe;\n  unsafe\nunsafe_extra; αunsafe; 123unsafe";
        let findings = scan_unsafe(source).unwrap();
        assert_eq!(findings.len(), 2);
        assert_eq!(
            findings[0],
            Finding {
                byte_offset: 3,
                line: 1,
                byte_column: 4,
                scalar_column: 3,
                code: "ATTO001",
            }
        );
        assert_eq!(findings[1].line, 2);
        assert_eq!(findings[1].byte_column, 3);
        let source = "// unsafe\n/* outer unsafe /* nested unsafe */ still unsafe */\n\"unsafe\" 'unsafe' #unsafe #\"unsafe\" \x60unsafe\x60\nunsafe;";
        let findings = scan_unsafe(source).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line, 4);
        assert_eq!(findings[0].byte_column, 1);
        assert!(scan_unsafe("\"escaped \\\" unsafe\" /* unsafe */")
            .unwrap()
            .is_empty());
    }

    #[test]
    fn lint_budgets_and_invalid_container_precedence() {
        let exact = "unsafe ".repeat(MAX_FINDINGS);
        assert_eq!(scan_unsafe(&exact).unwrap().len(), MAX_FINDINGS);
        let excess = format!("{exact}unsafe");
        let error = scan_unsafe(&excess).unwrap_err();
        assert_eq!(error.kind, Kind::TooManyFindings);
        assert_eq!(error.byte_offset, exact.len());
        let malformed = format!("{excess} /*");
        assert_eq!(
            scan_unsafe(&malformed).unwrap_err().kind,
            Kind::UnterminatedBlockComment
        );
        assert_eq!(
            scan_unsafe(&format!("{excess}\0")).unwrap_err().kind,
            Kind::NulByte
        );
        assert_eq!(
            scan_unsafe(&"x".repeat(MAX_SOURCE_BYTES + 1))
                .unwrap_err()
                .kind,
            Kind::SourceTooLarge
        );
    }

    #[test]
    fn exhaustive_composition_of_opaque_and_visible_atoms() {
        // Independent construction oracle: only atom zero contains a finding.
        // A separating space makes each atom independent of its neighbors.
        let atoms = [
            "unsafe",
            "unsafe_extra",
            "αunsafe",
            "123unsafe",
            "#unsafe",
            "#\"unsafe\"",
            "/* unsafe /* unsafe */ */",
            "// unsafe\n",
            "\"escaped \\\" unsafe\"",
            "\x60unsafe\x60",
            "é\n",
        ];
        for mut case in 0..atoms.len().pow(4) {
            let mut source = String::new();
            let mut expected = Vec::new();
            for _ in 0..4 {
                let index = case % atoms.len();
                case /= atoms.len();
                if index == 0 {
                    expected.push(source.len());
                }
                source.push_str(atoms[index]);
                source.push(' ');
            }
            assert_eq!(preflight(&source), Ok(()));
            let findings = scan_unsafe(&source).unwrap();
            assert_eq!(
                findings.iter().map(|f| f.byte_offset).collect::<Vec<_>>(),
                expected,
                "{source:?}"
            );
            for finding in findings {
                let prefix = &source[..finding.byte_offset];
                let tail = prefix.rsplit('\n').next().unwrap();
                assert_eq!(
                    finding.line,
                    prefix.bytes().filter(|&b| b == b'\n').count() + 1
                );
                assert_eq!(finding.byte_column, tail.len() + 1);
                assert_eq!(finding.scalar_column, tail.chars().count() + 1);
            }
        }
    }
}
