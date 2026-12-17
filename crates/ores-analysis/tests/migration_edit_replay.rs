//! Existing advisory source preflight, not a parser or ownership certificate.
//! Establish clean snapshots for a future incremental implementation.
use ores_analysis::source_preflight::{scan_unsafe, Kind};

#[test]
fn edit_replay_keeps_utf8_byte_and_scalar_offsets_distinct() {
    let snapshots = [
        ("unsafe", Some((0, 1, 1))),
        ("é unsafe", Some((3, 4, 3))),
        ("é /* unsafe */", None),
        ("é /* unsafe */\nunsafe", Some((16, 1, 1))),
        ("#unsafe", None),
    ];
    for (source, expected) in snapshots {
        let findings = scan_unsafe(source).unwrap();
        match expected {
            Some((byte, byte_column, scalar_column)) => {
                assert_eq!(findings.len(), 1, "{source}");
                assert_eq!((findings[0].byte_offset, findings[0].byte_column, findings[0].scalar_column),
                    (byte, byte_column, scalar_column));
            }
            None => assert!(findings.is_empty(), "{source}"),
        }
    }
}

#[test]
fn incomplete_edit_is_not_a_partial_report() {
    let good = "unsafe\n/* complete */";
    let bad = "unsafe\n/* incomplete";
    assert_eq!(scan_unsafe(good).unwrap().len(), 1);
    assert_eq!(scan_unsafe(bad).unwrap_err().kind, Kind::UnterminatedBlockComment);
    assert_eq!(scan_unsafe(good).unwrap(), scan_unsafe(good).unwrap());
}
