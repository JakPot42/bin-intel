use colored::Colorize;
use serde::Serialize;

use crate::detector::TriageResult;
use crate::entropy;
use crate::magic::FileFormat;
use crate::parser::BinaryInfo;
use crate::strings::{ExtractedString, StringClass, StringsSummary};

// ── JSON output types ─────────────────────────────────────────────────────────

#[derive(Serialize)]
pub struct JsonReport<'a> {
    pub disclaimer: &'static str,
    pub file: &'a str,
    pub format: String,
    pub arch: &'a str,
    pub entry_point: Option<String>,
    pub sections: Vec<JsonSection<'a>>,
    pub imports: Vec<JsonImport<'a>>,
    pub strings_summary: JsonStringsSummary,
    pub suspicion_score: u32,
    pub verdict: &'a str,
    pub indicators: Vec<JsonIndicator<'a>>,
}

#[derive(Serialize)]
pub struct JsonSection<'a> {
    pub name: &'a str,
    pub size: usize,
    pub entropy: f64,
    pub entropy_class: &'static str,
}

#[derive(Serialize)]
pub struct JsonImport<'a> {
    pub library: &'a str,
    pub function_count: usize,
    pub functions: &'a [String],
}

#[derive(Serialize)]
pub struct JsonStringsSummary {
    pub total_extracted: usize,
    pub urls: usize,
    pub registry_keys: usize,
    pub windows_paths: usize,
    pub suspicious_keywords: usize,
}

#[derive(Serialize)]
pub struct JsonIndicator<'a> {
    pub label: &'a str,
    pub detail: &'a str,
    pub score: u32,
}

// ── Terminal output ───────────────────────────────────────────────────────────

const SEP: &str = "========================================================================";
const SUB: &str = "------------------------------------------------------------------------";

pub fn print_terminal(
    path: &str,
    _format: &FileFormat,
    binary: &BinaryInfo,
    strings: &[ExtractedString],
    triage: &TriageResult,
    max_strings: usize,
    all_imports: bool,
) {
    println!("{SEP}");
    println!("  BINARY FILE INTELLIGENCE EXTRACTOR");
    println!("  STATIC ANALYSIS ONLY — this tool never executes the binary");
    println!("  Output is a triage aid, NOT a definitive malware classification");
    println!("{SEP}");
    println!("  File   : {path}");
    println!("  Format : {}", binary.format);
    println!("  Arch   : {}", binary.arch);
    if let Some(ep) = binary.entry_point {
        println!("  Entry  : 0x{ep:x}");
    }
    println!();

    // ── Sections ──────────────────────────────────────────────────────────────
    if !binary.sections.is_empty() {
        println!("{SUB}");
        println!("  SECTIONS ({} total)", binary.sections.len());
        println!("{SUB}");
        for sec in &binary.sections {
            let e_class = entropy::classify(sec.entropy);
            let e_str = format!("{:.2}", sec.entropy);
            let e_colored = if sec.entropy >= 7.2 {
                e_str.red().bold()
            } else if sec.entropy >= 6.5 {
                e_str.yellow().bold()
            } else {
                e_str.green()
            };
            println!(
                "  {:<16} {:>8} B  |  Entropy: {} {}",
                sec.name,
                sec.size,
                e_colored,
                format!("({e_class})").dimmed()
            );
        }
        println!();
    }

    // ── Imports ───────────────────────────────────────────────────────────────
    let total_fns: usize = binary.imports.iter().map(|e| e.functions.len()).sum();
    if !binary.imports.is_empty() {
        println!("{SUB}");
        println!(
            "  IMPORTS ({} libraries, {} functions)",
            binary.imports.len(),
            total_fns
        );
        println!("{SUB}");
        for imp in &binary.imports {
            println!("  {}  ({} functions)", imp.library.bold(), imp.functions.len());
            let show: &[String] = if all_imports || imp.functions.len() <= 8 {
                &imp.functions
            } else {
                &imp.functions[..8]
            };
            for f in show {
                println!("    {f}");
            }
            if !all_imports && imp.functions.len() > 8 {
                println!(
                    "    {} (use --all-imports to show all)",
                    format!("... +{} more", imp.functions.len() - 8).dimmed()
                );
            }
        }
        println!();
    } else {
        println!("{SUB}");
        println!("  IMPORTS");
        println!("{SUB}");
        println!("  {}", "(none detected)".dimmed());
        println!();
    }

    // ── Strings ───────────────────────────────────────────────────────────────
    let summary = StringsSummary::new(strings);
    println!("{SUB}");
    println!(
        "  EXTRACTED STRINGS ({} total: {} URLs, {} registry, {} paths, {} suspicious)",
        strings.len(),
        summary.url_count(),
        summary.registry_count(),
        summary.path_count(),
        summary.suspicious_count(),
    );
    println!("{SUB}");
    if strings.is_empty() {
        println!("  {}", "(none extracted)".dimmed());
    } else {
        // Show interesting classes first, then plain
        let ordered: Vec<&ExtractedString> = strings
            .iter()
            .filter(|s| s.class != StringClass::Plain)
            .chain(strings.iter().filter(|s| s.class == StringClass::Plain))
            .take(if max_strings == 0 { usize::MAX } else { max_strings })
            .collect();
        for s in &ordered {
            let class_str = format!("[{}]", s.class);
            let colored_class = match s.class {
                StringClass::Url => class_str.cyan().bold(),
                StringClass::RegistryKey => class_str.yellow().bold(),
                StringClass::WindowsPath => class_str.blue().bold(),
                StringClass::SuspiciousKeyword => class_str.red().bold(),
                StringClass::Plain => class_str.normal(),
            };
            let val = s.value.chars().take(100).collect::<String>();
            println!("  {colored_class} {val}");
        }
        if strings.len() > ordered.len() {
            println!(
                "  {}",
                format!("... +{} more (use --max-strings 0 to show all)", strings.len() - ordered.len()).dimmed()
            );
        }
    }
    println!();

    // ── Suspicion indicators ──────────────────────────────────────────────────
    println!("{SUB}");
    let score_colored = if triage.total_score >= 80 {
        format!("SCORE: {} | {}", triage.total_score, verdict_short(triage.total_score))
            .red()
            .bold()
    } else if triage.total_score >= 50 {
        format!("SCORE: {} | {}", triage.total_score, verdict_short(triage.total_score))
            .red()
            .normal()
    } else if triage.total_score >= 25 {
        format!("SCORE: {} | {}", triage.total_score, verdict_short(triage.total_score))
            .yellow()
            .bold()
    } else if triage.total_score >= 10 {
        format!("SCORE: {} | {}", triage.total_score, verdict_short(triage.total_score))
            .yellow()
            .normal()
    } else {
        format!("SCORE: {} | {}", triage.total_score, verdict_short(triage.total_score))
            .green()
            .bold()
    };
    println!("  SUSPICION INDICATORS  [{}]", score_colored);
    println!("{SUB}");

    if triage.indicators.is_empty() {
        println!("  {}", "No significant indicators detected.".green());
    } else {
        for ind in &triage.indicators {
            let label = format!("{} (+{})", ind.label, ind.score);
            let colored_label = if ind.score >= 20 {
                label.red().bold()
            } else if ind.score >= 10 {
                label.yellow().bold()
            } else {
                label.normal()
            };
            println!("  {colored_label}");
            println!("    {}", ind.detail.dimmed());
        }
    }
    println!();
    println!("  {}", "DISCLAIMER: Statistical triage aid only. False positives are common.".dimmed());
    println!("  {}", "Verify findings independently. This tool never executes the analyzed binary.".dimmed());
    println!("{SEP}");
}

fn verdict_short(score: u32) -> &'static str {
    if score >= 80 {
        "CRITICAL"
    } else if score >= 50 {
        "HIGH"
    } else if score >= 25 {
        "MEDIUM"
    } else if score >= 10 {
        "LOW"
    } else {
        "CLEAN"
    }
}

// ── JSON output ───────────────────────────────────────────────────────────────

pub fn print_json(
    path: &str,
    _format: &FileFormat,
    binary: &BinaryInfo,
    strings: &[ExtractedString],
    triage: &TriageResult,
) {
    let summary = StringsSummary::new(strings);
    let report = JsonReport {
        disclaimer: "STATIC ANALYSIS ONLY. This tool never executes the binary. \
                     Output is a triage aid, not a definitive malware classification.",
        file: path,
        format: binary.format.clone(),
        arch: &binary.arch,
        entry_point: binary.entry_point.map(|ep| format!("0x{ep:x}")),
        sections: binary
            .sections
            .iter()
            .map(|s| JsonSection {
                name: &s.name,
                size: s.size,
                entropy: (s.entropy * 100.0).round() / 100.0,
                entropy_class: entropy::classify(s.entropy),
            })
            .collect(),
        imports: binary
            .imports
            .iter()
            .map(|e| JsonImport {
                library: &e.library,
                function_count: e.functions.len(),
                functions: &e.functions,
            })
            .collect(),
        strings_summary: JsonStringsSummary {
            total_extracted: strings.len(),
            urls: summary.url_count(),
            registry_keys: summary.registry_count(),
            windows_paths: summary.path_count(),
            suspicious_keywords: summary.suspicious_count(),
        },
        suspicion_score: triage.total_score,
        verdict: triage.verdict,
        indicators: triage
            .indicators
            .iter()
            .map(|i| JsonIndicator {
                label: &i.label,
                detail: &i.detail,
                score: i.score,
            })
            .collect(),
    };
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
}
