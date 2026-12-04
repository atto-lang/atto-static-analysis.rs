# Bounded source preflight (advisory)

The `ores_analysis::source_preflight::preflight` library module checks UTF-8 source strings for size above 1 MiB, NUL, nested block comments deeper than 1,024 and unclosed quoted containers. It reports zero-based byte offsets and one-based LF-delimited line and byte columns. The size boundary may bisect a UTF-8 scalar; diagnostic computation is over bytes. Size and NUL validation precede scanning. Quoted containers are opaque; this is neither a full lexer nor a parser and cannot certify source acceptance, effects, ownership or placement. No source is executed.

PR #3 preserves the existing workspace, IR analyzers, locked dependencies and CI. The historical standalone source crate is not added as a second workspace. PR #2's lexical unsafe-token preview is separate and not yet integrated: it needs a shared bounded scanner, explicit diagnostic-coordinate conversion and bounded file reading/finding work before adoption. Do not interpret missing lint findings as safety evidence. Existing typed IR remains canonical.

Run `cargo test --locked -p ores-analysis source_preflight::tests` and the existing workspace gates. Prior isolated carrier tests cover only the historical module, not this forward-port or the current workspace.
