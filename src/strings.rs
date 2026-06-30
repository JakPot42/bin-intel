const MIN_LEN: usize = 6;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StringClass {
    Url,
    RegistryKey,
    WindowsPath,
    SuspiciousKeyword,
    Plain,
}

impl std::fmt::Display for StringClass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StringClass::Url => write!(f, "URL        "),
            StringClass::RegistryKey => write!(f, "REGISTRY   "),
            StringClass::WindowsPath => write!(f, "PATH       "),
            StringClass::SuspiciousKeyword => write!(f, "SUSPICIOUS "),
            StringClass::Plain => write!(f, "PLAIN      "),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ExtractedString {
    pub value: String,
    pub class: StringClass,
    pub offset: usize,
}

/// Extract ASCII printable runs of at least MIN_LEN characters.
pub fn extract_ascii(data: &[u8]) -> Vec<ExtractedString> {
    let mut result = Vec::new();
    let mut start: Option<usize> = None;

    for (i, &b) in data.iter().enumerate() {
        if b >= 0x20 && b <= 0x7e {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start.take() {
            let len = i - s;
            if len >= MIN_LEN {
                let val = String::from_utf8_lossy(&data[s..i]).into_owned();
                let class = classify_string(&val);
                result.push(ExtractedString { value: val, class, offset: s });
            }
        }
    }
    if let Some(s) = start {
        let len = data.len() - s;
        if len >= MIN_LEN {
            let val = String::from_utf8_lossy(&data[s..]).into_owned();
            let class = classify_string(&val);
            result.push(ExtractedString { value: val, class, offset: s });
        }
    }
    result
}

/// Extract UTF-16 LE strings (common in Windows PE files).
/// Detects runs where alternating bytes are 0x00 and printable ASCII.
pub fn extract_utf16le(data: &[u8]) -> Vec<ExtractedString> {
    let mut result = Vec::new();
    let mut start: Option<usize> = None;
    let mut buf: Vec<u8> = Vec::new();

    let mut i = 0;
    while i + 1 < data.len() {
        let lo = data[i];
        let hi = data[i + 1];
        if hi == 0x00 && lo >= 0x20 && lo <= 0x7e {
            if start.is_none() {
                start = Some(i);
            }
            buf.push(lo);
            i += 2;
        } else {
            if let Some(s) = start.take() {
                if buf.len() >= MIN_LEN {
                    let val = String::from_utf8(buf.clone()).unwrap_or_default();
                    let class = classify_string(&val);
                    result.push(ExtractedString { value: val, class, offset: s });
                }
                buf.clear();
            }
            i += 1;
        }
    }
    if let Some(s) = start {
        if buf.len() >= MIN_LEN {
            let val = String::from_utf8(buf).unwrap_or_default();
            let class = classify_string(&val);
            result.push(ExtractedString { value: val, class, offset: s });
        }
    }
    result
}

const SUSPICIOUS_KEYWORDS: &[&str] = &[
    "shellcode",
    "inject",
    "virtualalloc",
    "writeprocessmemory",
    "createremotethread",
    "base64",
    "powershell",
    "cmd.exe",
    "wscript",
    "cscript",
    "regsvr32",
    "mshta",
    "certutil",
    "bitsadmin",
    "mimikatz",
    "lsass",
    "keylog",
    "clipboard",
    "screenshot",
    "reverse_shell",
    "bind_shell",
    "payload",
    "stager",
    "dropper",
    "backdoor",
    "rootkit",
    "ransomware",
    "encryptor",
];

fn classify_string(s: &str) -> StringClass {
    let lower = s.to_lowercase();
    if lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("ftp://")
    {
        return StringClass::Url;
    }
    if lower.starts_with("hkey_")
        || lower.contains("\\software\\")
        || lower.contains("\\system\\currentcontrolset")
        || lower.contains("\\microsoft\\windows\\currentversion")
        || lower.starts_with("hklm\\")
        || lower.starts_with("hkcu\\")
    {
        return StringClass::RegistryKey;
    }
    if lower.starts_with("c:\\")
        || lower.starts_with("c:/")
        || lower.starts_with("%systemroot%")
        || lower.starts_with("%appdata%")
        || lower.starts_with("%temp%")
        || lower.starts_with("%windir%")
        || lower.starts_with("%programfiles%")
    {
        return StringClass::WindowsPath;
    }
    if SUSPICIOUS_KEYWORDS.iter().any(|kw| lower.contains(kw)) {
        return StringClass::SuspiciousKeyword;
    }
    StringClass::Plain
}

/// Summary counts for the triage report.
pub struct StringsSummary<'a> {
    pub all: &'a [ExtractedString],
}

impl<'a> StringsSummary<'a> {
    pub fn new(strs: &'a [ExtractedString]) -> Self {
        Self { all: strs }
    }
    pub fn url_count(&self) -> usize {
        self.all.iter().filter(|s| s.class == StringClass::Url).count()
    }
    pub fn registry_count(&self) -> usize {
        self.all.iter().filter(|s| s.class == StringClass::RegistryKey).count()
    }
    pub fn path_count(&self) -> usize {
        self.all.iter().filter(|s| s.class == StringClass::WindowsPath).count()
    }
    pub fn suspicious_count(&self) -> usize {
        self.all.iter().filter(|s| s.class == StringClass::SuspiciousKeyword).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_plain_string() {
        let data = b"\x00hello world from tests\x00";
        let strs = extract_ascii(data);
        assert!(strs.iter().any(|s| s.value.contains("hello world")));
    }

    #[test]
    fn filters_strings_below_min_len() {
        let data = b"\x00hi\x00yes\x00";
        let strs = extract_ascii(data);
        assert!(strs.is_empty(), "short strings should be filtered");
    }

    #[test]
    fn classifies_url() {
        let data = b"\x00https://evil.example.com/payload\x00";
        let strs = extract_ascii(data);
        let found = strs.iter().find(|s| s.value.contains("https://")).unwrap();
        assert_eq!(found.class, StringClass::Url);
    }

    #[test]
    fn classifies_registry_key() {
        let data = b"\x00HKEY_LOCAL_MACHINE\\Software\\evil\x00";
        let strs = extract_ascii(data);
        let found = strs.iter().find(|s| s.value.starts_with("HKEY")).unwrap();
        assert_eq!(found.class, StringClass::RegistryKey);
    }

    #[test]
    fn classifies_windows_path() {
        let data = b"\x00C:\\Windows\\System32\\cmd.exe\x00";
        let strs = extract_ascii(data);
        let found = strs.iter().find(|s| s.value.starts_with("C:\\")).unwrap();
        assert_eq!(found.class, StringClass::WindowsPath);
    }

    #[test]
    fn classifies_suspicious_keyword() {
        let data = b"\x00shellcode_loader_v2\x00";
        let strs = extract_ascii(data);
        let found = strs.iter().find(|s| s.value.contains("shellcode")).unwrap();
        assert_eq!(found.class, StringClass::SuspiciousKeyword);
    }

    #[test]
    fn classifies_plain_string() {
        let data = b"\x00ordinary text string here\x00";
        let strs = extract_ascii(data);
        let found = strs.iter().find(|s| s.value.contains("ordinary")).unwrap();
        assert_eq!(found.class, StringClass::Plain);
    }

    #[test]
    fn extracts_utf16le_string() {
        // UTF-16 LE encoding of "hello"
        let data: Vec<u8> = b"hello world!!\x00"
            .iter()
            .flat_map(|&b| [b, 0x00])
            .collect();
        let strs = extract_utf16le(&data);
        assert!(strs.iter().any(|s| s.value.contains("hello world")));
    }
}
