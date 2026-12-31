//! PE32+ executable writer (Windows x86-64, console subsystem).

use crate::ir::IrModule;
use crate::x64::{self, FixupTarget, Import, X64Object};
use std::collections::{BTreeMap, BTreeSet};

const FILE_ALIGNMENT: u32 = 0x200;
const SECTION_ALIGNMENT: u32 = 0x1000;
const PE_OFFSET: usize = 0x80;
const OPTIONAL_HEADER_SIZE: usize = 0xf0;
const HEADERS_SIZE: u32 = 2 * FILE_ALIGNMENT;
const READ_DATA: u32 = 0x4000_0040;

/// Directly emit a standalone Windows x86-64 PE32+ executable from an IR module.
///
/// Same preconditions as `x64::emit_module`.
pub fn emit_windows_exe(module: &IrModule) -> Result<Vec<u8>, String> {
    emit_pe_from_object(&x64::emit_module(module)?)
}

/// Lay out sections, build the import/unwind/resource/relocation data and apply all fixups.
pub fn emit_pe_from_object(object: &X64Object) -> Result<Vec<u8>, String> {
    if object.entry_offset as usize >= object.code.len() {
        return Err("PE entry offset is outside .text".into());
    }

    let code_rva = SECTION_ALIGNMENT;
    let rdata_rva = section_end(code_rva, object.code.len())?;
    let mut rdata = object.rdata.clone();
    let mut pdata = Vec::new();
    let mut previous_end = 0;
    for function in &object.unwind {
        if function.begin < previous_end
            || function.begin >= function.end
            || function.end as usize > object.code.len()
            || function.unwind_info.len() < 4
        {
            return Err("invalid x64 unwind record".into());
        }
        pad(&mut rdata, 4);
        pdata.extend_from_slice(&(code_rva + function.begin).to_le_bytes());
        pdata.extend_from_slice(&(code_rva + function.end).to_le_bytes());
        pdata.extend_from_slice(&section_end_unaligned(rdata_rva, rdata.len())?.to_le_bytes());
        rdata.extend_from_slice(&function.unwind_info);
        previous_end = function.end;
    }

    let imports = append_imports(object, &mut rdata, rdata_rva)?;
    let mut code = object.code.clone();
    for fixup in &object.fixups {
        let target = match fixup.target {
            FixupTarget::Rdata(offset) if (offset as usize) < object.rdata.len() => {
                rdata_rva + offset
            }
            FixupTarget::Rdata(_) => return Err("x64 fixup is outside .rdata".into()),
            FixupTarget::Import(import) => imports.slots[&import],
        };
        let offset = fixup.code_offset as usize;
        let field = code
            .get_mut(offset..offset + 4)
            .ok_or("x64 fixup is outside .text")?;
        let delta = i64::from(target) - (i64::from(code_rva) + offset as i64 + 4);
        let delta = i32::try_from(delta).map_err(|_| "x64 fixup is out of rel32 range")?;
        field.copy_from_slice(&delta.to_le_bytes());
    }

    let pdata_rva = section_end(rdata_rva, rdata.len())?;
    let rsrc_rva = section_end(pdata_rva, pdata.len())?;
    let rsrc = manifest_resource(rsrc_rva);
    let reloc_rva = section_end(rsrc_rva, rsrc.len())?;
    let mut reloc = vec![0; 12];
    // All generated code is position-independent. ABSOLUTE entries pad a valid relocation block.
    put32(&mut reloc, 0, code_rva);
    put32(&mut reloc, 4, 12);
    let image_size = section_end(reloc_rva, reloc.len())?;
    let directories = [
        (1, imports.directory_rva, imports.directory_size),
        (2, rsrc_rva, rsrc.len() as u32),
        (3, pdata_rva, pdata.len() as u32),
        (5, reloc_rva, reloc.len() as u32),
        (12, imports.iat_rva, imports.iat_size),
    ];
    let sections: [(&[u8], u32, Vec<u8>, u32); 5] = [
        (b".text", code_rva, code, 0x6000_0020),
        (b".rdata", rdata_rva, rdata, READ_DATA),
        (b".pdata", pdata_rva, pdata, READ_DATA),
        (b".rsrc", rsrc_rva, rsrc, READ_DATA),
        (b".reloc", reloc_rva, reloc, READ_DATA | 0x0200_0000),
    ];

    let mut image = vec![0; HEADERS_SIZE as usize];
    write_dos_header(&mut image);
    image[PE_OFFSET..PE_OFFSET + 4].copy_from_slice(b"PE\0\0");
    let coff = PE_OFFSET + 4;
    put16(&mut image, coff, 0x8664); // AMD64
    put16(&mut image, coff + 2, sections.len() as u16);
    put16(&mut image, coff + 16, OPTIONAL_HEADER_SIZE as u16);
    put16(&mut image, coff + 18, 0x0022); // Executable, large-address aware
    let optional = coff + 20;
    let header = &mut image[optional..optional + OPTIONAL_HEADER_SIZE];
    put16(header, 0, 0x20b);
    put32(header, 4, align(sections[0].2.len() as u32, FILE_ALIGNMENT));
    put32(
        header,
        8,
        sections[1..]
            .iter()
            .map(|(_, _, data, _)| align(data.len() as u32, FILE_ALIGNMENT))
            .sum(),
    );
    put32(header, 16, code_rva + object.entry_offset);
    put32(header, 20, code_rva);
    put64(header, 24, 0x1_4000_0000);
    put32(header, 32, SECTION_ALIGNMENT);
    put32(header, 36, FILE_ALIGNMENT);
    put16(header, 40, 6); // Minimum OS version
    put16(header, 48, 6); // Minimum subsystem version
    put32(header, 56, image_size);
    put32(header, 60, HEADERS_SIZE);
    put16(header, 68, 3); // Console
    put16(header, 70, 0x8160);
    put64(header, 72, 0x10_0000); // Stack reserve
    put64(header, 80, 0x1000); // Stack commit
    put64(header, 88, 0x10_0000); // Heap reserve
    put64(header, 96, 0x1000); // Heap commit
    put32(header, 108, 16);
    for (index, rva, size) in directories {
        if size != 0 {
            put32(header, 112 + 8 * index, rva);
            put32(header, 116 + 8 * index, size);
        }
    }

    for (index, (name, rva, data, flags)) in sections.into_iter().enumerate() {
        let raw_offset = image.len() as u32;
        let raw_size = align(data.len() as u32, FILE_ALIGNMENT);
        let offset = optional + OPTIONAL_HEADER_SIZE + 40 * index;
        let section_header = &mut image[offset..offset + 40];
        section_header[..name.len()].copy_from_slice(name);
        put32(section_header, 8, data.len() as u32);
        put32(section_header, 12, rva);
        put32(section_header, 16, raw_size);
        if raw_size != 0 {
            put32(section_header, 20, raw_offset);
        }
        put32(section_header, 36, flags);
        image.extend_from_slice(&data);
        pad(&mut image, FILE_ALIGNMENT as usize);
    }
    Ok(image)
}

struct Imports {
    slots: BTreeMap<Import, u32>,
    directory_rva: u32,
    directory_size: u32,
    iat_rva: u32,
    iat_size: u32,
}

fn append_imports(object: &X64Object, data: &mut Vec<u8>, rva: u32) -> Result<Imports, String> {
    let used: BTreeSet<_> = object
        .fixups
        .iter()
        .filter_map(|fixup| match fixup.target {
            FixupTarget::Import(import) => Some(import),
            FixupTarget::Rdata(_) => None,
        })
        .collect();
    let mut imports = Imports {
        slots: BTreeMap::new(),
        directory_rva: 0,
        directory_size: 0,
        iat_rva: 0,
        iat_size: 0,
    };
    if used.is_empty() {
        return Ok(imports);
    }
    pad(data, 8);
    let directory = data.len();
    let lookup = directory + 40;
    let thunk_size = 8 * (used.len() + 1);
    let iat = lookup + thunk_size;
    data.resize(iat + thunk_size, 0);
    let dll = section_end_unaligned(rva, data.len())?;
    data.extend_from_slice(b"kernel32.dll\0");
    imports.directory_rva = section_end_unaligned(rva, directory)?;
    imports.directory_size = 40;
    imports.iat_rva = section_end_unaligned(rva, iat)?;
    imports.iat_size = thunk_size as u32;
    put32(data, directory, section_end_unaligned(rva, lookup)?);
    put32(data, directory + 12, dll);
    put32(data, directory + 16, imports.iat_rva);
    for (index, import) in used.into_iter().enumerate() {
        pad(data, 2);
        let name_rva = section_end_unaligned(rva, data.len())?;
        data.extend_from_slice(&[0, 0]); // Hint
        let name = match import {
            Import::ExitProcess => "ExitProcess",
            Import::GetStdHandle => "GetStdHandle",
            Import::WriteFile => "WriteFile",
            Import::CreateFileW => "CreateFileW",
            Import::CloseHandle => "CloseHandle",
            Import::GetFileAttributesW => "GetFileAttributesW",
            Import::MultiByteToWideChar => "MultiByteToWideChar",
            Import::GetConsoleOutputCP => "GetConsoleOutputCP",
            Import::SetConsoleOutputCP => "SetConsoleOutputCP",
        };
        data.extend_from_slice(name.as_bytes());
        data.push(0);
        put64(data, lookup + 8 * index, u64::from(name_rva));
        put64(data, iat + 8 * index, u64::from(name_rva));
        imports
            .slots
            .insert(import, imports.iat_rva + 8 * index as u32);
    }
    Ok(imports)
}

fn manifest_resource(rva: u32) -> Vec<u8> {
    const MANIFEST: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity type="win32" name="Whit.Program" version="1.0.0.0" processorArchitecture="amd64"/>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security><requestedPrivileges>
    <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
  </requestedPrivileges></security></trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1"><application>
    <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
  </application></compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3"><windowsSettings>
    <activeCodePage xmlns="http://schemas.microsoft.com/SMI/2019/WindowsSettings">UTF-8</activeCodePage>
    <longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>
  </windowsSettings></application>
</assembly>
"#;
    let mut data = vec![0; 88];
    for (offset, id, target) in [
        (0, 24, 0x8000_0018), // RT_MANIFEST -> ID directory
        (24, 1, 0x8000_0030), // ID 1 -> language directory
        (48, 1033, 72),       // en-US -> data entry
    ] {
        put16(&mut data, offset + 14, 1);
        put32(&mut data, offset + 16, id);
        put32(&mut data, offset + 20, target);
    }
    put32(&mut data, 72, rva + 88);
    put32(&mut data, 76, MANIFEST.len() as u32);
    put32(&mut data, 80, 65001);
    data.extend_from_slice(MANIFEST.as_bytes());
    data
}

fn write_dos_header(image: &mut [u8]) {
    image[..2].copy_from_slice(b"MZ");
    put16(image, 2, PE_OFFSET as u16);
    put16(image, 4, 1);
    put16(image, 8, 4);
    put16(image, 0x0c, 0xffff);
    put16(image, 0x10, 0x00b8);
    put16(image, 0x18, 0x40);
    put32(image, 0x3c, PE_OFFSET as u32);
    let program = [
        0x0e, 0x1f, // push cs; pop ds
        0xba, 0x0e, 0x00, // mov dx, message
        0xb4, 0x09, 0xcd, 0x21, // print DOS string
        0xb8, 0x01, 0x4c, 0xcd, 0x21, // exit 1
    ];
    let offset = 0x40 + program.len();
    let message = b"This program requires Windows.\r\n$";
    image[0x40..offset].copy_from_slice(&program);
    image[offset..offset + message.len()].copy_from_slice(message);
}

fn section_end_unaligned(rva: u32, size: usize) -> Result<u32, String> {
    let size = u32::try_from(size).map_err(|_| "PE section is too large")?;
    rva.checked_add(size)
        .filter(|end| *end <= i32::MAX as u32 - SECTION_ALIGNMENT)
        .ok_or_else(|| "PE image is too large".into())
}

fn section_end(rva: u32, size: usize) -> Result<u32, String> {
    Ok(align(
        section_end_unaligned(rva, size.max(1))?,
        SECTION_ALIGNMENT,
    ))
}

fn align(value: u32, alignment: u32) -> u32 {
    (value + alignment - 1) & !(alignment - 1)
}

fn pad(bytes: &mut Vec<u8>, alignment: usize) {
    bytes.resize(bytes.len().next_multiple_of(alignment), 0);
}

fn put16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}
