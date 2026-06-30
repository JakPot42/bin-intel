#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileFormat {
    Elf,
    Pe,
    MachO,
    MachOFat,
    Unknown(String),
}

impl std::fmt::Display for FileFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FileFormat::Elf => write!(f, "ELF"),
            FileFormat::Pe => write!(f, "PE (Windows Portable Executable)"),
            FileFormat::MachO => write!(f, "Mach-O"),
            FileFormat::MachOFat => write!(f, "Mach-O Fat (universal binary)"),
            FileFormat::Unknown(hex) => write!(f, "Unknown (magic: {hex})"),
        }
    }
}

/// Identify file format from the first bytes (magic bytes only).
/// Does not parse structure; call parser::parse() for full details.
pub fn identify(data: &[u8]) -> FileFormat {
    if data.len() < 4 {
        return FileFormat::Unknown("too short".into());
    }
    match &data[..4] {
        [0x7f, b'E', b'L', b'F'] => FileFormat::Elf,
        [b'M', b'Z', _, _] => FileFormat::Pe,
        // Mach-O: magic bytes for 32/64-bit, big/little endian
        [0xfe, 0xed, 0xfa, 0xce]   // 32-bit BE
        | [0xfe, 0xed, 0xfa, 0xcf] // 64-bit BE
        | [0xce, 0xfa, 0xed, 0xfe] // 32-bit LE
        | [0xcf, 0xfa, 0xed, 0xfe] // 64-bit LE
        => FileFormat::MachO,
        [0xca, 0xfe, 0xba, 0xbe] => FileFormat::MachOFat,
        _ => {
            let hex = data[..data.len().min(4)]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(" ");
            FileFormat::Unknown(hex)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifies_elf64() {
        let data = b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00";
        assert_eq!(identify(data), FileFormat::Elf);
    }

    #[test]
    fn identifies_pe() {
        let data = b"MZ\x90\x00\x03\x00\x00\x00";
        assert_eq!(identify(data), FileFormat::Pe);
    }

    #[test]
    fn identifies_macho_le_64() {
        let data = [0xcf, 0xfa, 0xed, 0xfe, 0x07, 0x00, 0x00, 0x01];
        assert_eq!(identify(&data), FileFormat::MachO);
    }

    #[test]
    fn identifies_macho_fat() {
        let data = [0xca, 0xfe, 0xba, 0xbe, 0x00, 0x00, 0x00, 0x02];
        assert_eq!(identify(&data), FileFormat::MachOFat);
    }

    #[test]
    fn identifies_unknown() {
        assert!(matches!(identify(b"PKWX"), FileFormat::Unknown(_)));
    }

    #[test]
    fn identifies_too_short() {
        assert!(matches!(identify(b"EL"), FileFormat::Unknown(_)));
    }
}
