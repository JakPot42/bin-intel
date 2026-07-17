# bin-intel

> **STATIC ANALYSIS ONLY.** This tool never executes any binary it analyzes.
> It reads and parses file bytes only. All analysis is offline — no network access,
> no sandboxing, no code execution. Output is a triage aid to decide whether deeper
> analysis is warranted, **not a definitive malware classifier.** False positives
> are common and expected.

**Binary File Intelligence Extractor** — a Rust CLI that parses ELF, PE (Windows), and Mach-O binaries and produces a structured triage report covering section entropy, imported APIs, extracted strings, and suspicion indicators. Designed for initial triage decisions, not attribution.

---

## What it does

1. **File format identification** via magic bytes — `\x7fELF`, `MZ`, Mach-O magic variants.

2. **Binary structure parsing** using the [`goblin`](https://github.com/m4b/goblin) crate — ELF section headers and dynamic symbols, PE section table and import directory, Mach-O segments and linked dylibs.

3. **Shannon entropy per section** — H = -Σ(p_i × log₂(p_i)) computed over raw section bytes. Sections with entropy ≥ 7.2 bits/byte are flagged as likely packed or encrypted; ≥ 6.5 as elevated.

4. **String extraction** — ASCII printable runs (≥ 6 chars) and UTF-16 LE strings from the full binary. Strings are classified into:
   - `URL` — `http://`, `https://`, `ftp://`
   - `REGISTRY` — `HKEY_*`, `\Software\`, `\CurrentControlSet\`
   - `PATH` — `C:\`, `%AppData%`, `%SystemRoot%`
   - `SUSPICIOUS` — `shellcode`, `inject`, `VirtualAlloc`, `base64`, `powershell`, `mimikatz`, etc.
   - `PLAIN` — everything else

5. **Imported API analysis** — matches against a list of 40+ Windows APIs commonly associated with process injection, hooking, credential access, and network C2.

6. **Suspicion scoring** — deterministic, auditable indicators with explicit point values:

| Indicator | Score | Description |
|---|---|---|
| `HIGH_ENTROPY_SECTION` | +30 | Section entropy ≥ 7.2 (likely packed/encrypted) |
| `SUSPICIOUS_IMPORT` | +15 each | Known offensive API imported |
| `SUSPICIOUS_STRINGS` | +12 | Offensive/evasion keyword strings found |
| `ELEVATED_ENTROPY_SECTION` | +15 | Section entropy 6.5–7.2 (possible packing) |
| `NETWORK_STRINGS` | +10 | Embedded URLs found |
| `NO_IMPORTS` | +10 | No imports detected (packed or manual API resolution) |
| `REGISTRY_STRINGS` | +8 | Registry key paths embedded in binary |
| `STRIPPED_BINARY` | +5 | No debug symbols or exports |

Verdict thresholds: **CLEAN** (<10), **LOW** (10–24), **MEDIUM** (25–49), **HIGH** (50–79), **CRITICAL** (≥80).

7. **Colored terminal output** or `--json` for pipeline integration.

---

## Demo

```bash
cargo build --release

# Analyze a clean Windows system binary
.\target\release\bin-intel.exe C:\Windows\System32\cmd.exe

# Analyze the tool's own binary (stripped Rust PE)
.\target\release\bin-intel.exe .\target\release\bin-intel.exe

# JSON output for scripting
.\target\release\bin-intel.exe C:\Windows\System32\notepad.exe --json | jq '.suspicion_score'

# Run the demo script
pwsh demo/run_demo.ps1
```

### Expected output (truncated)

```
========================================================================
  BINARY FILE INTELLIGENCE EXTRACTOR
  STATIC ANALYSIS ONLY — this tool never executes the binary
  Output is a triage aid, NOT a definitive malware classification
========================================================================
  File   : C:\Windows\System32\notepad.exe
  Format : PE32+ (64-bit)
  Arch   : x86-64
  Entry  : 0x19c0

------------------------------------------------------------------------
  SECTIONS (8 total)
------------------------------------------------------------------------
  .text              159744 B  |  Entropy: 6.24 (NORMAL)
  .rdata              45056 B  |  Entropy: 5.58 (NORMAL)
  .rsrc              126976 B  |  Entropy: 6.97 (ELEVATED (possible packing))
  ...

------------------------------------------------------------------------
  SUSPICION INDICATORS  [SCORE: 97 | CRITICAL]
------------------------------------------------------------------------
  ELEVATED_ENTROPY_SECTION (+15)
    Section '.rsrc' (126976 bytes) has entropy 6.97 bits/byte — possible compression
  SUSPICIOUS_IMPORT (+15)
    Imports 'CreateProcessW' — associated with process injection, hooking, ...
  ...

  DISCLAIMER: Statistical triage aid only. False positives are common.
  Verify findings independently. This tool never executes the analyzed binary.
========================================================================
```

**Why does `notepad.exe` score CRITICAL?** This is the expected false-positive behavior:
- `.rsrc` has entropy 6.97 because it contains compressed icon/bitmap resources
- `CreateProcessW` is used by notepad for printing (spawns a print process)
- `RegSetValueExW`/`RegOpenKeyExW` are used for storing user preferences
- This is the correct output — the tool tells you "review these APIs" and you confirm they're benign in context

The JSON output and `--json` flag are designed for integration with downstream scripts that apply additional context.

---

## Usage

```
bin-intel [OPTIONS] <FILE>

Arguments:
  <FILE>  ELF, PE (Windows .exe/.dll), or Mach-O binary to analyze

Options:
      --json              Emit structured JSON instead of the colored terminal report
      --max-strings <N>   Maximum strings to display in terminal mode [default: 40] (0 = all)
      --all-imports       Show all imported functions (default: first 8 per library)
  -h, --help              Print help
  -V, --version           Print version
```

**Examples:**

```bash
# Basic triage
bin-intel suspicious.exe

# Only show suspicious/URL/registry strings (limit plain)
bin-intel suspicious.exe --max-strings 20

# Full import list
bin-intel suspicious.exe --all-imports

# JSON for jq filtering
bin-intel suspicious.exe --json | jq '.indicators[] | select(.score >= 15)'

# Check all sections in JSON
bin-intel suspicious.exe --json | jq '.sections[] | {name, entropy}'
```

---

## Build

```bash
cargo build --release
# Binary at: target/release/bin-intel.exe (Windows) / target/release/bin-intel (Linux/Mac)
```

**Requirements:** Rust 1.85+ (edition 2024). No system dependencies beyond the Rust toolchain.

---

## Tests

```
cargo test
```

**35 tests total:**

| Module | Tests | Coverage |
|---|---|---|
| `entropy` | 5 | empty, constant, two-value, uniform-256, classify thresholds |
| `magic` | 6 | ELF64, PE/MZ, Mach-O LE/BE, fat binary, unknown, too-short |
| `strings` | 8 | ASCII extraction, min-length filter, URL/registry/path/suspicious/plain classification, UTF-16 LE |
| `detector` | 10 | High/normal/tiny-section entropy, suspicious/benign imports, no-imports, network strings, suspicious strings, verdict mapping, malware profile |
| Integration | 6 | ELF/PE magic, string classification pipeline, packed binary scores HIGH, clean binary scores LOW, real notepad.exe parse (Windows) |

---

## Architecture

```
src/
  magic.rs      Magic-byte file format identification (ELF/PE/Mach-O/unknown)
  entropy.rs    Shannon entropy calculation + classify() threshold labels
  strings.rs    ASCII + UTF-16 LE string extraction, 5-class classification
  parser.rs     goblin wrapper: section info, imports, exports, stripped/debug flags
  detector.rs   Suspicion scoring engine: 8 deterministic rules, score_to_verdict()
  report.rs     Colored terminal output (colored crate) + serde_json serialization
  main.rs       CLI entry point (clap v4 derive)
```

**Design decisions:**

- **goblin over ad-hoc parsing** — ELF/PE/Mach-O are complex formats with many variants. goblin handles 32/64-bit, endianness, optional headers, fat binaries, and archive formats cleanly. The portfolio story is the Shannon entropy math, string classification, and triage logic — not yet another PE parser.

- **Whole-file string extraction** — strings are extracted from the entire raw binary (not per-section). This catches strings in overlays, resources, or sections that aren't properly mapped.

- **Deterministic scoring** — every finding is a specific rule with a fixed point value. The final score is the sum. Nothing stochastic; the same binary always produces the same score.

- **False-positive transparency** — the disclaimer appears in terminal output, JSON output, `--help` text, and this README. Real-world executables (Chrome, Visual Studio, system DLLs) commonly score HIGH or CRITICAL because they genuinely use the same APIs as malware. Context matters.

---

## Defense angle

Triage in incident response is a throughput problem. An analyst receiving 200 binaries from a compromised host needs to quickly rank which ones warrant reverse engineering in IDA or Binary Ninja. This tool automates the first filter:

- **Entropy flagging** is the standard packed/encrypted detection that tools like PEID, ExeinfoPE, and Detect-It-Easy use. UPX-packed malware consistently shows entropy > 7.5 in the stub section.
- **Import analysis** is the foundation of behavioral classification. `VirtualAlloc` + `CreateRemoteThread` in the same binary is the canonical process injection pattern.
- **String extraction** recovers C2 URLs, registry persistence paths, and debug strings left in malware that wasn't fully stripped.

The JSON output is designed to feed YARA-based or MISP-integrated pipelines. The `--json` flag + `jq` lets analysts script batch triage across a directory of binaries.

---

## Limitations

- **No unpacking** — if a binary is packed (UPX, MPRESS, custom packer), the sections containing the real code are encrypted. Section entropy will flag it but import analysis will only see the packer stub's imports, not the unpacked payload.
- **No dynamic analysis** — only static features are observable. Obfuscated strings, runtime API resolution (IAT hooking, `GetProcAddress` chains), and packed shellcode are invisible until unpacked.
- **False-positive rate is high** — any production software that interacts with processes, network, or the registry will trigger indicators. This is a first-pass triage filter, not a verdict.
- **PE only on Windows** — Mach-O and ELF parsing works cross-platform but testing is Windows-first in this portfolio.

---

## Limitations of the scoring model

The specific API list and entropy thresholds are heuristics that will need tuning in production:
- A custom `SUSPICIOUS_APIS` list in `detector.rs` can be extended with environment-specific indicators
- The entropy threshold of 7.2 can be adjusted; some compression schemes (zlib) peak around 7.5
- The `NO_IMPORTS` indicator fires on statically linked Rust binaries — including this one

---

*One of several Rust projects in the portfolio, alongside the STIG Compliance Checker, the TLE Orbital Propagator, and the PCAP Network Anomaly Detector.*
