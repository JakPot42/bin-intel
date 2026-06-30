use goblin::Object;
use thiserror::Error;

use crate::entropy;

#[derive(Error, Debug)]
pub enum ParseError {
    #[error("goblin parse error: {0}")]
    Goblin(#[from] goblin::error::Error),
}

#[derive(Debug, Clone)]
pub struct SectionInfo {
    pub name: String,
    pub size: usize,
    pub entropy: f64,
    pub virtual_addr: u64,
}

#[derive(Debug, Clone)]
pub struct ImportEntry {
    pub library: String,
    pub functions: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct BinaryInfo {
    pub format: String,
    pub arch: String,
    pub entry_point: Option<u64>,
    pub sections: Vec<SectionInfo>,
    pub imports: Vec<ImportEntry>,
    pub exports: Vec<String>,
    pub is_stripped: bool,
    pub has_debug_info: bool,
    pub linked_libs: Vec<String>,
}

pub fn parse(data: &[u8]) -> Result<BinaryInfo, ParseError> {
    match Object::parse(data)? {
        Object::Elf(elf) => Ok(parse_elf(&elf, data)),
        Object::PE(pe) => Ok(parse_pe(&pe, data)),
        Object::Mach(mach) => Ok(parse_mach(&mach, data)),
        Object::Archive(_) => Ok(BinaryInfo {
            format: "Archive (ar/lib)".into(),
            arch: "N/A".into(),
            entry_point: None,
            sections: vec![],
            imports: vec![],
            exports: vec![],
            is_stripped: false,
            has_debug_info: false,
            linked_libs: vec![],
        }),
        Object::Unknown(_) => Ok(BinaryInfo {
            format: "Unknown / Unparseable".into(),
            arch: "N/A".into(),
            entry_point: None,
            sections: vec![],
            imports: vec![],
            exports: vec![],
            is_stripped: false,
            has_debug_info: false,
            linked_libs: vec![],
        }),
        #[allow(unreachable_patterns)]
        _ => Ok(BinaryInfo {
            format: "Unrecognized".into(),
            arch: "N/A".into(),
            entry_point: None,
            sections: vec![],
            imports: vec![],
            exports: vec![],
            is_stripped: false,
            has_debug_info: false,
            linked_libs: vec![],
        }),
    }
}

fn parse_elf(elf: &goblin::elf::Elf, data: &[u8]) -> BinaryInfo {
    let arch = match elf.header.e_machine {
        goblin::elf::header::EM_X86_64 => "x86-64",
        goblin::elf::header::EM_386 => "x86-32",
        goblin::elf::header::EM_ARM => "ARM",
        goblin::elf::header::EM_AARCH64 => "AArch64",
        goblin::elf::header::EM_MIPS => "MIPS",
        goblin::elf::header::EM_PPC64 => "PowerPC64",
        goblin::elf::header::EM_RISCV => "RISC-V",
        _ => "Unknown",
    };

    let mut sections = Vec::new();
    for sh in &elf.section_headers {
        let name = elf.shdr_strtab.get_at(sh.sh_name).unwrap_or("?").to_string();
        let offset = sh.sh_offset as usize;
        let size = sh.sh_size as usize;
        // SHT_NOBITS (.bss) has no file data
        let sec_bytes = if sh.sh_type != goblin::elf::section_header::SHT_NOBITS
            && size > 0
            && offset + size <= data.len()
        {
            &data[offset..offset + size]
        } else {
            &[]
        };
        if !name.is_empty() && name != "?" {
            sections.push(SectionInfo {
                name,
                size,
                entropy: entropy::shannon(sec_bytes),
                virtual_addr: sh.sh_addr,
            });
        }
    }

    // Undefined dynsyms are external imports (SHN_UNDEF = 0)
    let import_funcs: Vec<String> = elf
        .dynsyms
        .iter()
        .filter(|sym| sym.st_shndx == 0 && sym.st_name != 0)
        .filter_map(|sym| elf.dynstrtab.get_at(sym.st_name).map(str::to_string))
        .filter(|s| !s.is_empty())
        .collect();

    let linked_libs: Vec<String> = elf.libraries.iter().map(|s| s.to_string()).collect();

    let imports = if import_funcs.is_empty() {
        vec![]
    } else {
        vec![ImportEntry {
            library: linked_libs.join(", "),
            functions: import_funcs,
        }]
    };

    let exports: Vec<String> = elf
        .dynsyms
        .iter()
        .filter(|sym| sym.st_shndx != 0 && sym.st_value != 0)
        .filter_map(|sym| elf.dynstrtab.get_at(sym.st_name).map(str::to_string))
        .filter(|s| !s.is_empty())
        .collect();

    let has_debug_info = sections
        .iter()
        .any(|s| s.name.starts_with(".debug") || s.name.starts_with(".zdebug"));
    let is_stripped = elf.syms.is_empty() && !has_debug_info;

    BinaryInfo {
        format: if elf.is_64 { "ELF-64" } else { "ELF-32" }.into(),
        arch: arch.into(),
        entry_point: Some(elf.entry),
        sections,
        imports,
        exports,
        is_stripped,
        has_debug_info,
        linked_libs,
    }
}

fn parse_pe(pe: &goblin::pe::PE, data: &[u8]) -> BinaryInfo {
    let arch = if pe.is_64 { "x86-64" } else { "x86-32" };

    let mut sections = Vec::new();
    for section in &pe.sections {
        let raw_name = &section.name;
        let name = String::from_utf8_lossy(raw_name)
            .trim_matches('\0')
            .trim()
            .to_string();
        let offset = section.pointer_to_raw_data as usize;
        let size = section.size_of_raw_data as usize;
        let sec_bytes = if offset > 0 && size > 0 && offset + size <= data.len() {
            &data[offset..offset + size]
        } else {
            &[]
        };
        sections.push(SectionInfo {
            name: if name.is_empty() { "(unnamed)".into() } else { name },
            size,
            entropy: entropy::shannon(sec_bytes),
            virtual_addr: section.virtual_address as u64,
        });
    }

    // Group imports by DLL
    let mut import_map: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();
    for imp in &pe.imports {
        import_map
            .entry(imp.dll.to_string())
            .or_default()
            .push(imp.name.to_string());
    }
    let imports: Vec<ImportEntry> = {
        let mut v: Vec<ImportEntry> = import_map
            .into_iter()
            .map(|(lib, fns)| ImportEntry { library: lib, functions: fns })
            .collect();
        v.sort_by(|a, b| a.library.cmp(&b.library));
        v
    };

    let linked_libs: Vec<String> = imports.iter().map(|e| e.library.clone()).collect();

    let exports: Vec<String> = pe
        .exports
        .iter()
        .filter_map(|e| e.name.map(str::to_string))
        .collect();

    let has_debug_info = pe.debug_data.is_some();
    let is_stripped = !has_debug_info && exports.is_empty();

    let entry = pe.entry as u64;

    BinaryInfo {
        format: if pe.is_64 {
            "PE32+ (64-bit)"
        } else {
            "PE32 (32-bit)"
        }
        .into(),
        arch: arch.into(),
        entry_point: Some(entry),
        sections,
        imports,
        exports,
        is_stripped,
        has_debug_info,
        linked_libs,
    }
}

fn parse_mach(mach: &goblin::mach::Mach, data: &[u8]) -> BinaryInfo {
    match mach {
        goblin::mach::Mach::Binary(macho) => parse_macho(macho, data),
        goblin::mach::Mach::Fat(fat) => {
            // Try to parse the first architecture slice
            if let Ok(arches) = fat.arches() {
                if let Some(arch_slice) = arches.first() {
                    let offset = arch_slice.offset as usize;
                    let size = arch_slice.size as usize;
                    if offset + size <= data.len() {
                        if let Ok(Object::Mach(goblin::mach::Mach::Binary(macho))) =
                            Object::parse(&data[offset..offset + size])
                        {
                            let mut info = parse_macho(&macho, &data[offset..offset + size]);
                            info.format = "Mach-O Fat (universal binary)".into();
                            return info;
                        }
                    }
                }
            }
            BinaryInfo {
                format: "Mach-O Fat (universal binary)".into(),
                arch: "Multiple".into(),
                entry_point: None,
                sections: vec![],
                imports: vec![],
                exports: vec![],
                is_stripped: false,
                has_debug_info: false,
                linked_libs: vec![],
            }
        }
    }
}

fn parse_macho(macho: &goblin::mach::MachO, _data: &[u8]) -> BinaryInfo {
    use goblin::mach::cputype;
    let arch = match macho.header.cputype() {
        cputype::CPU_TYPE_X86_64 => "x86-64",
        cputype::CPU_TYPE_ARM64 => "AArch64",
        cputype::CPU_TYPE_X86 => "x86-32",
        cputype::CPU_TYPE_ARM => "ARM",
        _ => "Unknown",
    };

    let mut sections = Vec::new();
    for seg in macho.segments.iter() {
        if let Ok(segs) = seg.sections() {
            for (sec, sec_bytes) in segs {
                let segname = std::str::from_utf8(&sec.segname)
                    .unwrap_or("?")
                    .trim_matches('\0');
                let sectname = std::str::from_utf8(&sec.sectname)
                    .unwrap_or("?")
                    .trim_matches('\0');
                let name = format!("{segname},{sectname}");
                sections.push(SectionInfo {
                    name,
                    size: sec_bytes.len(),
                    entropy: entropy::shannon(sec_bytes),
                    virtual_addr: sec.addr,
                });
            }
        }
    }

    // Linked dylibs
    let linked_libs: Vec<String> = macho
        .libs
        .iter()
        .filter(|&&lib| lib != "self")
        .map(|s| s.to_string())
        .collect();

    let imports: Vec<ImportEntry> = macho
        .libs
        .iter()
        .filter(|&&lib| lib != "self")
        .map(|lib| ImportEntry { library: lib.to_string(), functions: vec![] })
        .collect();

    let exports: Vec<String> = macho
        .exports()
        .unwrap_or_default()
        .iter()
        .map(|e| e.name.clone())
        .collect();

    let has_debug_info = sections
        .iter()
        .any(|s| s.name.contains("__DWARF") || s.name.to_lowercase().contains("debug"));
    let is_stripped = !has_debug_info && exports.is_empty();

    BinaryInfo {
        format: "Mach-O".into(),
        arch: arch.into(),
        entry_point: Some(macho.entry),
        sections,
        imports,
        exports,
        is_stripped,
        has_debug_info,
        linked_libs,
    }
}
