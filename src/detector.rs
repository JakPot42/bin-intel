use crate::parser::BinaryInfo;
use crate::strings::{ExtractedString, StringClass};

/// A single suspicion indicator with its score contribution.
#[derive(Debug, Clone)]
pub struct Indicator {
    pub label: String,
    pub detail: String,
    pub score: u32,
}

pub struct TriageResult {
    pub indicators: Vec<Indicator>,
    pub total_score: u32,
    pub verdict: &'static str,
}

// Windows APIs commonly abused in shellcode / process injection / keylogging / C2.
const SUSPICIOUS_APIS: &[&str] = &[
    "VirtualAlloc",
    "VirtualProtect",
    "VirtualAllocEx",
    "WriteProcessMemory",
    "ReadProcessMemory",
    "CreateRemoteThread",
    "CreateRemoteThreadEx",
    "OpenProcess",
    "NtAllocateVirtualMemory",
    "NtWriteVirtualMemory",
    "RtlMoveMemory",
    "SetWindowsHookEx",
    "GetAsyncKeyState",
    "GetClipboardData",
    "BitBlt",
    "CryptEncrypt",
    "CryptDecrypt",
    "WinExec",
    "ShellExecuteA",
    "ShellExecuteW",
    "CreateProcessA",
    "CreateProcessW",
    "RegSetValueExA",
    "RegSetValueExW",
    "RegCreateKeyA",
    "RegCreateKeyW",
    "RegOpenKeyExA",
    "RegOpenKeyExW",
    "InternetOpenA",
    "InternetOpenW",
    "InternetConnectA",
    "InternetConnectW",
    "InternetOpenUrlA",
    "InternetOpenUrlW",
    "HttpSendRequestA",
    "HttpSendRequestW",
    "WSAStartup",
    "socket",
    "connect",
    "send",
    "recv",
    "URLDownloadToFileA",
    "URLDownloadToFileW",
];

pub fn score_to_verdict(score: u32) -> &'static str {
    if score >= 80 {
        "CRITICAL — multiple high-confidence indicators; warrants immediate deep analysis"
    } else if score >= 50 {
        "HIGH — significant indicators present; manual review strongly recommended"
    } else if score >= 25 {
        "MEDIUM — some indicators present; review in context of source and use case"
    } else if score >= 10 {
        "LOW — minimal indicators; likely benign but verify source"
    } else {
        "CLEAN — no significant indicators detected"
    }
}

pub fn analyze(binary: &BinaryInfo, strings: &[ExtractedString]) -> TriageResult {
    let mut indicators: Vec<Indicator> = Vec::new();

    // ── Entropy per section ───────────────────────────────────────────────────
    for sec in &binary.sections {
        if sec.size < 512 {
            continue; // Skip tiny sections (padding, alignment)
        }
        if sec.entropy >= 7.2 {
            indicators.push(Indicator {
                label: "HIGH_ENTROPY_SECTION".into(),
                detail: format!(
                    "Section '{}' ({} bytes) has entropy {:.2} bits/byte — \
                     strongly suggests packed or encrypted content",
                    sec.name, sec.size, sec.entropy
                ),
                score: 30,
            });
        } else if sec.entropy >= 6.5 {
            indicators.push(Indicator {
                label: "ELEVATED_ENTROPY_SECTION".into(),
                detail: format!(
                    "Section '{}' ({} bytes) has entropy {:.2} bits/byte — \
                     possible compression or encryption",
                    sec.name, sec.size, sec.entropy
                ),
                score: 15,
            });
        }
    }

    // ── Suspicious Windows API imports ────────────────────────────────────────
    let all_fns: Vec<&str> = binary
        .imports
        .iter()
        .flat_map(|e| e.functions.iter().map(String::as_str))
        .collect();

    for &api in SUSPICIOUS_APIS {
        if all_fns.iter().any(|&f| f.eq_ignore_ascii_case(api)) {
            indicators.push(Indicator {
                label: "SUSPICIOUS_IMPORT".into(),
                detail: format!(
                    "Imports '{api}' — associated with process injection, \
                     hooking, credential access, or network C2"
                ),
                score: 15,
            });
        }
    }

    // ── No imports: packed / manually resolving APIs ──────────────────────────
    if binary.imports.is_empty() || all_fns.is_empty() {
        indicators.push(Indicator {
            label: "NO_IMPORTS".into(),
            detail: "Binary has no detected imports — may be packed, statically linked, \
                     or using manual API resolution (LoadLibrary/GetProcAddress reflective loading)"
                .into(),
            score: 10,
        });
    }

    // ── Network-related strings ───────────────────────────────────────────────
    let urls: Vec<&str> = strings
        .iter()
        .filter(|s| s.class == StringClass::Url)
        .map(|s| s.value.as_str())
        .collect();
    if !urls.is_empty() {
        indicators.push(Indicator {
            label: "NETWORK_STRINGS".into(),
            detail: format!(
                "{} embedded URL(s) — e.g. '{}'",
                urls.len(),
                urls[0].chars().take(80).collect::<String>()
            ),
            score: 10,
        });
    }

    // ── Registry strings ──────────────────────────────────────────────────────
    let reg_strs: Vec<&str> = strings
        .iter()
        .filter(|s| s.class == StringClass::RegistryKey)
        .map(|s| s.value.as_str())
        .collect();
    if !reg_strs.is_empty() {
        indicators.push(Indicator {
            label: "REGISTRY_STRINGS".into(),
            detail: format!(
                "{} registry path(s) — e.g. '{}'",
                reg_strs.len(),
                reg_strs[0].chars().take(80).collect::<String>()
            ),
            score: 8,
        });
    }

    // ── Suspicious keyword strings ────────────────────────────────────────────
    let sus_strs: Vec<&str> = strings
        .iter()
        .filter(|s| s.class == StringClass::SuspiciousKeyword)
        .map(|s| s.value.as_str())
        .collect();
    if !sus_strs.is_empty() {
        indicators.push(Indicator {
            label: "SUSPICIOUS_STRINGS".into(),
            detail: format!(
                "{} string(s) containing offensive/evasion keywords — e.g. '{}'",
                sus_strs.len(),
                sus_strs[0].chars().take(80).collect::<String>()
            ),
            score: 12,
        });
    }

    // ── Stripped binary ───────────────────────────────────────────────────────
    if binary.is_stripped {
        indicators.push(Indicator {
            label: "STRIPPED_BINARY".into(),
            detail: "No debug symbols or exports — makes reverse engineering harder; \
                     normal for production builds but universal in malware"
                .into(),
            score: 5,
        });
    }

    let total_score: u32 = indicators.iter().map(|i| i.score).sum();
    let verdict = score_to_verdict(total_score);

    TriageResult { indicators, total_score, verdict }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::{BinaryInfo, ImportEntry, SectionInfo};
    use crate::strings::{ExtractedString, StringClass};

    fn empty_binary() -> BinaryInfo {
        BinaryInfo {
            format: "PE32+".into(),
            arch: "x86-64".into(),
            entry_point: Some(0x1000),
            sections: vec![],
            imports: vec![],
            exports: vec![],
            is_stripped: false,
            has_debug_info: false,
            linked_libs: vec![],
        }
    }

    #[test]
    fn flags_high_entropy_section() {
        let mut b = empty_binary();
        b.sections.push(SectionInfo {
            name: ".upx0".into(),
            size: 4096,
            entropy: 7.5,
            virtual_addr: 0x1000,
        });
        let r = analyze(&b, &[]);
        assert!(r.indicators.iter().any(|i| i.label == "HIGH_ENTROPY_SECTION"));
        assert!(r.total_score >= 30);
    }

    #[test]
    fn no_flag_for_normal_entropy() {
        let mut b = empty_binary();
        b.sections.push(SectionInfo {
            name: ".text".into(),
            size: 8192,
            entropy: 5.5,
            virtual_addr: 0x1000,
        });
        // Normal entropy section with imports to avoid NO_IMPORTS firing
        b.imports.push(ImportEntry {
            library: "kernel32.dll".into(),
            functions: vec!["CreateFileW".into()],
        });
        let r = analyze(&b, &[]);
        assert!(!r.indicators.iter().any(|i| i.label == "HIGH_ENTROPY_SECTION"));
        assert!(!r.indicators.iter().any(|i| i.label == "ELEVATED_ENTROPY_SECTION"));
    }

    #[test]
    fn tiny_section_skipped_for_entropy() {
        let mut b = empty_binary();
        b.sections.push(SectionInfo {
            name: ".hdr".into(),
            size: 100, // below 512 minimum
            entropy: 7.9,
            virtual_addr: 0x0,
        });
        b.imports.push(ImportEntry {
            library: "kernel32.dll".into(),
            functions: vec!["CreateFileW".into()],
        });
        let r = analyze(&b, &[]);
        assert!(!r.indicators.iter().any(|i| i.label == "HIGH_ENTROPY_SECTION"));
    }

    #[test]
    fn flags_suspicious_import() {
        let mut b = empty_binary();
        b.imports.push(ImportEntry {
            library: "kernel32.dll".into(),
            functions: vec!["VirtualAlloc".into(), "CreateRemoteThread".into()],
        });
        let r = analyze(&b, &[]);
        assert!(r.indicators.iter().any(|i| i.label == "SUSPICIOUS_IMPORT"));
        assert!(r.total_score >= 15);
    }

    #[test]
    fn benign_imports_not_flagged() {
        let mut b = empty_binary();
        b.imports.push(ImportEntry {
            library: "kernel32.dll".into(),
            functions: vec!["CreateFileW".into(), "ReadFile".into(), "CloseHandle".into()],
        });
        let r = analyze(&b, &[]);
        assert!(!r.indicators.iter().any(|i| i.label == "SUSPICIOUS_IMPORT"));
    }

    #[test]
    fn flags_no_imports() {
        let r = analyze(&empty_binary(), &[]);
        assert!(r.indicators.iter().any(|i| i.label == "NO_IMPORTS"));
    }

    #[test]
    fn flags_network_strings() {
        let mut b = empty_binary();
        b.imports.push(ImportEntry {
            library: "kernel32.dll".into(),
            functions: vec!["CreateFileW".into()],
        });
        let strs = vec![ExtractedString {
            value: "https://c2.evil.example.com/beacon".into(),
            class: StringClass::Url,
            offset: 0,
        }];
        let r = analyze(&b, &strs);
        assert!(r.indicators.iter().any(|i| i.label == "NETWORK_STRINGS"));
    }

    #[test]
    fn flags_suspicious_strings() {
        let mut b = empty_binary();
        b.imports.push(ImportEntry {
            library: "kernel32.dll".into(),
            functions: vec!["CreateFileW".into()],
        });
        let strs = vec![ExtractedString {
            value: "shellcode_loader_stage2".into(),
            class: StringClass::SuspiciousKeyword,
            offset: 0,
        }];
        let r = analyze(&b, &strs);
        assert!(r.indicators.iter().any(|i| i.label == "SUSPICIOUS_STRINGS"));
    }

    #[test]
    fn score_to_verdict_mapping() {
        assert!(score_to_verdict(80).starts_with("CRITICAL"));
        assert!(score_to_verdict(50).starts_with("HIGH"));
        assert!(score_to_verdict(25).starts_with("MEDIUM"));
        assert!(score_to_verdict(10).starts_with("LOW"));
        assert!(score_to_verdict(0).starts_with("CLEAN"));
        assert!(score_to_verdict(9).starts_with("CLEAN"));
    }

    #[test]
    fn high_score_malware_profile() {
        // Simulate a packed binary with suspicious imports and network strings
        let mut b = empty_binary();
        b.is_stripped = true;
        b.sections.push(SectionInfo {
            name: ".packed".into(),
            size: 8192,
            entropy: 7.8,
            virtual_addr: 0x1000,
        });
        b.imports.push(ImportEntry {
            library: "kernel32.dll".into(),
            functions: vec![
                "VirtualAlloc".into(),
                "WriteProcessMemory".into(),
                "CreateRemoteThread".into(),
            ],
        });
        let strs = vec![
            ExtractedString {
                value: "https://c2.attacker.net/stage2".into(),
                class: StringClass::Url,
                offset: 0,
            },
            ExtractedString {
                value: "shellcode_execute".into(),
                class: StringClass::SuspiciousKeyword,
                offset: 100,
            },
        ];
        let r = analyze(&b, &strs);
        assert!(r.total_score >= 50, "malware profile should score >= 50, got {}", r.total_score);
        assert!(!r.verdict.starts_with("CLEAN"));
    }
}
