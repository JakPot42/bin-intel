use std::path::PathBuf;

use bin_intel::{detector, magic, parser, report, strings};
use clap::Parser;

#[derive(Parser)]
#[command(
    name = "bin-intel",
    about = "Binary File Intelligence Extractor\n\
             \n\
             STATIC ANALYSIS ONLY — this tool NEVER executes the binary it analyzes.\n\
             It reads and parses the file bytes; no code from the binary is ever run.\n\
             Output is a triage aid to decide whether deeper analysis is warranted,\n\
             NOT a definitive malware classifier. False positives are common.",
    version
)]
struct Cli {
    /// ELF, PE (Windows .exe/.dll), or Mach-O binary to analyze
    file: PathBuf,

    /// Emit structured JSON instead of the colored terminal report
    #[arg(long)]
    json: bool,

    /// Maximum strings to display in terminal mode (0 = show all)
    #[arg(long, default_value = "40")]
    max_strings: usize,

    /// Show all imported functions (default: first 8 per library)
    #[arg(long)]
    all_imports: bool,
}

fn main() {
    let cli = Cli::parse();

    #[cfg(windows)]
    let _ = colored::control::set_virtual_terminal(true);

    let data = match std::fs::read(&cli.file) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("error: cannot read '{}': {e}", cli.file.display());
            std::process::exit(1);
        }
    };

    if data.is_empty() {
        eprintln!("error: file is empty");
        std::process::exit(1);
    }

    let fmt = magic::identify(&data);
    let binary = match parser::parse(&data) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error: parse failed: {e}");
            std::process::exit(1);
        }
    };

    let ascii_strings = strings::extract_ascii(&data);
    let utf16_strings = strings::extract_utf16le(&data);
    let mut all_strings = ascii_strings;
    for s in utf16_strings {
        if !all_strings.iter().any(|a| a.value == s.value) {
            all_strings.push(s);
        }
    }
    all_strings.sort_by_key(|s| s.offset);

    let triage = detector::analyze(&binary, &all_strings);
    let path_str = cli.file.display().to_string();

    if cli.json {
        report::print_json(&path_str, &fmt, &binary, &all_strings, &triage);
    } else {
        report::print_terminal(
            &path_str,
            &fmt,
            &binary,
            &all_strings,
            &triage,
            cli.max_strings,
            cli.all_imports,
        );
    }
}
