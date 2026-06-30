/// Integration tests for the binary intelligence pipeline.
/// Tests run the full parse → extract → detect chain on real or synthetic inputs.

use bin_intel::{detector, magic, parser, strings};

// ── Magic byte identification ─────────────────────────────────────────────────

#[test]
fn integration_identifies_elf_magic() {
    let data: &[u8] = b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00";
    assert_eq!(magic::identify(data), magic::FileFormat::Elf);
}

#[test]
fn integration_identifies_pe_magic() {
    let data: &[u8] = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff";
    assert_eq!(magic::identify(data), magic::FileFormat::Pe);
}

// ── String extraction end-to-end ──────────────────────────────────────────────

#[test]
fn integration_extracts_and_classifies_strings() {
    let payload = b"\x00https://c2.evil.example.com/stage2\x00\
                    \x00HKEY_LOCAL_MACHINE\\Software\\Backdoor\x00\
                    \x00shellcode_executor_v3\x00\
                    \x00C:\\Windows\\System32\\svchost.exe\x00\
                    \x00ordinary runtime message\x00";

    let strs = strings::extract_ascii(payload);

    assert!(
        strs.iter().any(|s| s.class == strings::StringClass::Url),
        "should find URL"
    );
    assert!(
        strs.iter().any(|s| s.class == strings::StringClass::RegistryKey),
        "should find registry key"
    );
    assert!(
        strs.iter().any(|s| s.class == strings::StringClass::SuspiciousKeyword),
        "should find suspicious keyword"
    );
    assert!(
        strs.iter().any(|s| s.class == strings::StringClass::WindowsPath),
        "should find Windows path"
    );
}

// ── Detector end-to-end with synthetic BinaryInfo ─────────────────────────────

#[test]
fn integration_packed_binary_scores_high() {
    use bin_intel::parser::{BinaryInfo, ImportEntry, SectionInfo};

    let binary = BinaryInfo {
        format: "PE32+".into(),
        arch: "x86-64".into(),
        entry_point: Some(0x1000),
        sections: vec![
            SectionInfo {
                name: ".upx0".into(),
                size: 65536,
                entropy: 7.85,
                virtual_addr: 0x1000,
            },
            SectionInfo {
                name: ".upx1".into(),
                size: 32768,
                entropy: 7.91,
                virtual_addr: 0x11000,
            },
        ],
        imports: vec![ImportEntry {
            library: "kernel32.dll".into(),
            functions: vec![
                "VirtualAlloc".into(),
                "WriteProcessMemory".into(),
                "CreateRemoteThread".into(),
            ],
        }],
        exports: vec![],
        is_stripped: true,
        has_debug_info: false,
        linked_libs: vec!["kernel32.dll".into()],
    };

    let sus_str = vec![strings::ExtractedString {
        value: "https://c2.attacker.net/payload".into(),
        class: strings::StringClass::Url,
        offset: 0,
    }];

    let triage = detector::analyze(&binary, &sus_str);
    assert!(
        triage.total_score >= 50,
        "packed+injection+network profile should score >= 50, got {}",
        triage.total_score
    );
    assert!(
        triage.indicators.iter().any(|i| i.label == "HIGH_ENTROPY_SECTION"),
        "should flag high entropy"
    );
    assert!(
        triage.indicators.iter().any(|i| i.label == "SUSPICIOUS_IMPORT"),
        "should flag suspicious imports"
    );
}

#[test]
fn integration_clean_binary_scores_low() {
    use bin_intel::parser::{BinaryInfo, ImportEntry, SectionInfo};

    let binary = BinaryInfo {
        format: "PE32+".into(),
        arch: "x86-64".into(),
        entry_point: Some(0x1000),
        sections: vec![
            SectionInfo {
                name: ".text".into(),
                size: 32768,
                entropy: 5.3,
                virtual_addr: 0x1000,
            },
            SectionInfo {
                name: ".rdata".into(),
                size: 8192,
                entropy: 4.1,
                virtual_addr: 0x9000,
            },
            SectionInfo {
                name: ".data".into(),
                size: 4096,
                entropy: 1.8,
                virtual_addr: 0xb000,
            },
        ],
        imports: vec![
            ImportEntry {
                library: "kernel32.dll".into(),
                functions: vec![
                    "CreateFileW".into(),
                    "ReadFile".into(),
                    "WriteFile".into(),
                    "CloseHandle".into(),
                    "GetLastError".into(),
                ],
            },
            ImportEntry {
                library: "user32.dll".into(),
                functions: vec!["MessageBoxW".into(), "CreateWindowExW".into()],
            },
        ],
        exports: vec![],
        is_stripped: false,
        has_debug_info: true,
        linked_libs: vec!["kernel32.dll".into(), "user32.dll".into()],
    };

    let plain_strs = vec![
        strings::ExtractedString {
            value: "Error opening configuration file".into(),
            class: strings::StringClass::Plain,
            offset: 0,
        },
        strings::ExtractedString {
            value: "C:\\ProgramData\\MyApp\\config.ini".into(),
            class: strings::StringClass::WindowsPath,
            offset: 100,
        },
    ];

    let triage = detector::analyze(&binary, &plain_strs);
    assert!(
        !triage.indicators.iter().any(|i| i.label == "HIGH_ENTROPY_SECTION"),
        "clean binary should not have high entropy"
    );
    assert!(
        !triage.indicators.iter().any(|i| i.label == "SUSPICIOUS_IMPORT"),
        "clean binary should not have suspicious imports"
    );
    // Path strings give +8 (REGISTRY_STRINGS)? No — WindowsPath doesn't score.
    // This should be LOW or CLEAN
    assert!(
        triage.total_score < 25,
        "clean binary score should be < 25, got {}",
        triage.total_score
    );
}

// ── Real binary smoke test (Windows only) ─────────────────────────────────────

#[test]
fn integration_parse_real_notepad_if_present() {
    let path = r"C:\Windows\System32\notepad.exe";
    if !std::path::Path::new(path).exists() {
        return; // Skip on non-Windows environments
    }

    let data = std::fs::read(path).expect("failed to read notepad.exe");
    assert!(!data.is_empty());

    let fmt = magic::identify(&data);
    assert_eq!(fmt, magic::FileFormat::Pe, "notepad.exe should be a PE");

    let binary = parser::parse(&data).expect("failed to parse notepad.exe");
    assert!(!binary.sections.is_empty(), "should have sections");
    assert!(!binary.imports.is_empty(), "notepad.exe should import DLLs");

    let strs = strings::extract_ascii(&data);
    let triage = detector::analyze(&binary, &strs);

    // Verify the pipeline completes and produces a valid report.
    // notepad.exe may score non-zero because it imports network APIs and has
    // compressed/encrypted resource sections with elevated entropy — both are
    // expected false-positive triggers that the README documents explicitly.
    assert!(binary.format.contains("PE"), "format should mention PE");
    assert!(!binary.sections.is_empty(), "should have at least one section");
    assert!(!binary.imports.is_empty(), "should have at least one import");
    // Score can be anything — we only verify the pipeline doesn't panic or error
    let _ = triage.total_score;
}
