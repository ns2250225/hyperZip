//! Minimal PE resource rewriting for SFX stubs: custom icon (RT_ICON /
//! RT_GROUP_ICON), version information (RT_VERSION) and PE checksum, plus a
//! helper to read the certificate-table directory of signed executables.
//!
//! The stub is left untouched unless an icon or version info is requested.
//! Existing numeric-ID resources (e.g. the common-controls / DPI manifest) are
//! preserved by copying them into a freshly built `.rsrc` section appended to
//! the executable.

use crate::error::{HyperError, HyperResult};
use crate::sfx::SfxVersionInfo;
use std::collections::BTreeMap;
use std::path::Path;

const RT_ICON: u32 = 3;
const RT_GROUP_ICON: u32 = 14;
const RT_VERSION: u32 = 16;
const RES_LANG: u32 = 0x0409;

const DIR_ENTRY_SUBDIR: u32 = 0x8000_0000;
const DIR_ENTRY_NAME: u32 = 0x8000_0000;

type ResourceTree = BTreeMap<u32, BTreeMap<u32, BTreeMap<u32, Vec<u8>>>>;

fn err(msg: impl Into<String>) -> HyperError {
    HyperError::InvalidArgument(msg.into())
}

fn rd16(b: &[u8], o: usize) -> HyperResult<u16> {
    b.get(o..o + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
        .ok_or_else(|| err("PE/resource file is truncated"))
}

fn rd32(b: &[u8], o: usize) -> HyperResult<u32> {
    b.get(o..o + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        .ok_or_else(|| err("PE/resource file is truncated"))
}

fn wr16(b: &mut [u8], o: usize, v: u16) -> HyperResult<()> {
    let slot = b
        .get_mut(o..o + 2)
        .ok_or_else(|| err("internal resource buffer overflow"))?;
    slot.copy_from_slice(&v.to_le_bytes());
    Ok(())
}

fn wr32(b: &mut [u8], o: usize, v: u32) -> HyperResult<()> {
    let slot = b
        .get_mut(o..o + 4)
        .ok_or_else(|| err("internal resource buffer overflow"))?;
    slot.copy_from_slice(&v.to_le_bytes());
    Ok(())
}

fn align_up(v: u64, align: u64) -> u64 {
    if align <= 1 {
        return v;
    }
    (v + align - 1) & !(align - 1)
}

#[derive(Debug, Clone)]
struct SectionInfo {
    name: [u8; 8],
    virtual_size: u32,
    virtual_address: u32,
    raw_size: u32,
    raw_ptr: u32,
}

#[allow(dead_code)]
struct PeLayout {
    lfanew: usize,
    num_sections: usize,
    opt_off: usize,
    opt_size: usize,
    magic: u16,
    section_align: u32,
    file_align: u32,
    size_of_image: u32,
    size_of_headers: u32,
    checksum_off: usize,
    dirs_off: usize,
    section_table_off: usize,
    sections: Vec<SectionInfo>,
}

impl PeLayout {
    fn parse(pe: &[u8]) -> HyperResult<Self> {
        if pe.len() < 0x40 || &pe[0..2] != b"MZ" {
            return Err(err("SFX stub must be a Windows PE executable (MZ header)"));
        }
        let lfanew = rd32(pe, 0x3c)? as usize;
        if lfanew.saturating_add(24) > pe.len() || &pe[lfanew..lfanew + 4] != b"PE\0\0" {
            return Err(err("SFX stub has an invalid PE header"));
        }
        let num_sections = rd16(pe, lfanew + 6)? as usize;
        let opt_size = rd16(pe, lfanew + 20)? as usize;
        let opt_off = lfanew + 24;
        if num_sections == 0 || num_sections > 96 || opt_off + opt_size > pe.len() {
            return Err(err("SFX stub has an invalid optional header"));
        }
        let magic = rd16(pe, opt_off)?;
        let (dirs_off, num_dirs_off) = match magic {
            0x10b => (opt_off + 96, opt_off + 92),
            0x20b => (opt_off + 112, opt_off + 108),
            _ => return Err(err("SFX stub uses an unsupported PE optional header")),
        };
        if dirs_off + 16 * 8 > opt_off + opt_size {
            return Err(err("SFX stub optional header has no data directories"));
        }
        let section_align = rd32(pe, opt_off + 32)?;
        let file_align = rd32(pe, opt_off + 36)?;
        let size_of_image = rd32(pe, opt_off + 56)?;
        let size_of_headers = rd32(pe, opt_off + 60)?;
        let opt_check = rd32(pe, num_dirs_off)?;
        if !(0x200..=0x10000).contains(&file_align)
            || !(0x1000..=0x1000000).contains(&section_align)
            || (section_align & (section_align - 1)) != 0
            || (file_align & (file_align - 1)) != 0
        {
            return Err(err("SFX stub has invalid PE alignment values"));
        }
        if opt_check < 16 {
            return Err(err("SFX stub optional header has too few data directories"));
        }
        let section_table_off = opt_off + opt_size;
        if section_table_off + num_sections * 40 > pe.len() {
            return Err(err("SFX stub has a truncated section table"));
        }
        let mut sections = Vec::with_capacity(num_sections);
        for i in 0..num_sections {
            let o = section_table_off + i * 40;
            let mut name = [0u8; 8];
            name.copy_from_slice(&pe[o..o + 8]);
            sections.push(SectionInfo {
                name,
                virtual_size: rd32(pe, o + 8)?,
                virtual_address: rd32(pe, o + 12)?,
                raw_size: rd32(pe, o + 16)?,
                raw_ptr: rd32(pe, o + 20)?,
            });
        }
        Ok(Self {
            lfanew,
            num_sections,
            opt_off,
            opt_size,
            magic,
            section_align,
            file_align,
            size_of_image,
            size_of_headers,
            checksum_off: opt_off + 64,
            dirs_off,
            section_table_off,
            sections,
        })
    }

    fn rva_to_offset(&self, rva: u32) -> Option<usize> {
        for sec in &self.sections {
            let span = sec.virtual_size.max(sec.raw_size);
            if rva >= sec.virtual_address && (rva as u64) < sec.virtual_address as u64 + span as u64
            {
                let delta = rva - sec.virtual_address;
                if delta >= sec.raw_size {
                    return None;
                }
                return Some(sec.raw_ptr as usize + delta as usize);
            }
        }
        None
    }

    fn resource_dir(&self, pe: &[u8]) -> HyperResult<(u32, u32)> {
        let off = self.dirs_off + 2 * 8;
        Ok((rd32(pe, off)?, rd32(pe, off + 4)?))
    }

    fn set_resource_dir(&self, pe: &mut [u8], rva: u32, size: u32) -> HyperResult<()> {
        let off = self.dirs_off + 2 * 8;
        wr32(pe, off, rva)?;
        wr32(pe, off + 4, size)
    }

    fn clear_security_dir(&self, pe: &mut [u8]) -> HyperResult<()> {
        let off = self.dirs_off + 4 * 8;
        wr32(pe, off, 0)?;
        wr32(pe, off + 4, 0)
    }
}

// ------------------------------ ICO parsing ------------------------------

struct IcoImage {
    width: u8,
    height: u8,
    color_count: u8,
    planes: u16,
    bit_count: u16,
    data: Vec<u8>,
}

fn parse_ico(bytes: &[u8]) -> HyperResult<Vec<IcoImage>> {
    if bytes.len() < 6 {
        return Err(err("ICO file is too small"));
    }
    let reserved = rd16(bytes, 0)?;
    let kind = rd16(bytes, 2)?;
    let count = rd16(bytes, 4)? as usize;
    if reserved != 0 || kind != 1 {
        return Err(err("Invalid .ico header (expected reserved=0, type=1)"));
    }
    if count == 0 || count > 64 {
        return Err(err(format!("Unsupported icon image count: {count}")));
    }
    let table_end = 6 + count * 16;
    if table_end > bytes.len() {
        return Err(err("Truncated .ico directory"));
    }
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let o = 6 + i * 16;
        let width = bytes[o];
        let height = bytes[o + 1];
        let color_count = bytes[o + 2];
        let planes = rd16(bytes, o + 4)?;
        let bit_count = rd16(bytes, o + 6)?;
        let size = rd32(bytes, o + 8)? as usize;
        let offset = rd32(bytes, o + 12)? as usize;
        let end = offset
            .checked_add(size)
            .ok_or_else(|| err("ICO image bounds overflow"))?;
        if size == 0 || end > bytes.len() {
            return Err(err("ICO image data is out of bounds"));
        }
        out.push(IcoImage {
            width,
            height,
            color_count,
            planes,
            bit_count,
            data: bytes[offset..end].to_vec(),
        });
    }
    Ok(out)
}

fn build_group_icon(images: &[IcoImage]) -> HyperResult<Vec<u8>> {
    let mut out = Vec::with_capacity(6 + 14 * images.len());
    out.extend_from_slice(&0u16.to_le_bytes()); // reserved
    out.extend_from_slice(&1u16.to_le_bytes()); // type = icon
    out.extend_from_slice(&(images.len() as u16).to_le_bytes());
    for (i, img) in images.iter().enumerate() {
        out.push(img.width);
        out.push(img.height);
        out.push(img.color_count);
        out.push(0); // reserved
        out.extend_from_slice(&img.planes.to_le_bytes());
        out.extend_from_slice(&img.bit_count.to_le_bytes());
        out.extend_from_slice(&(img.data.len() as u32).to_le_bytes());
        out.extend_from_slice(&((i + 1) as u16).to_le_bytes());
    }
    Ok(out)
}

// ------------------------------ Version info ------------------------------

fn utf16z(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity((s.len() + 1) * 2);
    for unit in s.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

struct VerNode {
    key: String,
    value: Vec<u8>,
    wtype: u16,
    value_len: u16,
    children: Vec<VerNode>,
}

impl VerNode {
    fn dir(key: &str, children: Vec<VerNode>) -> Self {
        Self {
            key: key.to_string(),
            value: Vec::new(),
            wtype: 0,
            value_len: 0,
            children,
        }
    }

    fn str_entry(key: &str, value: &str) -> Self {
        let bytes = utf16z(value);
        let units = (value.encode_utf16().count() + 1) as u16;
        Self {
            key: key.to_string(),
            value: bytes,
            wtype: 1,
            value_len: units,
            children: Vec::new(),
        }
    }

    fn serialize(&self) -> HyperResult<Vec<u8>> {
        let key = utf16z(&self.key);
        let value_start = {
            let raw = 6 + key.len();
            (raw + 3) & !3
        };
        let mut out = vec![0u8; value_start];
        out.extend_from_slice(&self.value);
        for child in &self.children {
            out.extend_from_slice(&child.serialize()?);
        }
        while out.len() % 4 != 0 {
            out.push(0);
        }
        if out.len() > u16::MAX as usize {
            return Err(err("Version resource block is too large"));
        }
        let block_len = out.len() as u16;
        wr16(&mut out, 0, block_len)?;
        wr16(&mut out, 2, self.value_len)?;
        wr16(&mut out, 4, self.wtype)?;
        out[6..6 + key.len()].copy_from_slice(&key);
        Ok(out)
    }
}

fn parse_version_quad(raw: Option<&str>, default: [u16; 4]) -> HyperResult<[u16; 4]> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(default);
    };
    let parts: Vec<&str> = s.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return Err(err(format!(
            "Invalid version '{s}' (expected up to 4 dot-separated numbers)"
        )));
    }
    let mut out = [0u16; 4];
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return Err(err(format!("Invalid version component in '{s}'")));
        }
        let n: u32 = part
            .parse()
            .map_err(|_| err(format!("Invalid version component in '{s}'")))?;
        if n > u16::MAX as u32 {
            return Err(err(format!("Version component out of range in '{s}'")));
        }
        out[i] = n as u16;
    }
    Ok(out)
}

fn build_version_resource(info: &SfxVersionInfo) -> HyperResult<Vec<u8>> {
    let default = [1u16, 0, 0, 0];
    let fv = parse_version_quad(info.file_version.as_deref(), default)?;
    let pv = parse_version_quad(
        info.product_version
            .as_deref()
            .or(info.file_version.as_deref()),
        fv,
    )?;

    let non_empty = |v: &Option<String>| {
        v.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };

    let mut fixed = Vec::with_capacity(52);
    fixed.extend_from_slice(&0xFEEF_04BDu32.to_le_bytes()); // signature
    fixed.extend_from_slice(&0x0001_0000u32.to_le_bytes()); // struc version
    fixed.extend_from_slice(&(((fv[0] as u32) << 16) | fv[1] as u32).to_le_bytes());
    fixed.extend_from_slice(&(((fv[2] as u32) << 16) | fv[3] as u32).to_le_bytes());
    fixed.extend_from_slice(&(((pv[0] as u32) << 16) | pv[1] as u32).to_le_bytes());
    fixed.extend_from_slice(&(((pv[2] as u32) << 16) | pv[3] as u32).to_le_bytes());
    fixed.extend_from_slice(&0x3Fu32.to_le_bytes()); // file flags mask
    fixed.extend_from_slice(&0u32.to_le_bytes()); // file flags
    fixed.extend_from_slice(&0x0004_0004u32.to_le_bytes()); // VOS_NT_WINDOWS32
    fixed.extend_from_slice(&1u32.to_le_bytes()); // VFT_APP
    fixed.extend_from_slice(&0u32.to_le_bytes()); // subtype
    fixed.extend_from_slice(&0u32.to_le_bytes()); // date MS
    fixed.extend_from_slice(&0u32.to_le_bytes()); // date LS

    let fmt_ver = |v: [u16; 4]| format!("{}.{}.{}.{}", v[0], v[1], v[2], v[3]);
    let file_ver_str = non_empty(&info.file_version).unwrap_or_else(|| fmt_ver(fv));
    let prod_ver_str = non_empty(&info.product_version)
        .or_else(|| non_empty(&info.file_version))
        .unwrap_or_else(|| fmt_ver(pv));

    let mut strings = vec![
        VerNode::str_entry("FileVersion", &file_ver_str),
        VerNode::str_entry("ProductVersion", &prod_ver_str),
    ];
    let optional_fields = [
        ("CompanyName", &info.company_name),
        ("FileDescription", &info.file_description),
        ("InternalName", &info.internal_name),
        ("LegalCopyright", &info.legal_copyright),
        ("OriginalFilename", &info.original_filename),
        ("ProductName", &info.product_name),
        ("Comments", &info.comments),
    ];
    for (key, val) in optional_fields {
        if let Some(text) = non_empty(val) {
            strings.push(VerNode::str_entry(key, &text));
        }
    }

    let string_table = VerNode::dir("040904b0", strings);
    let string_file_info = VerNode::dir("StringFileInfo", vec![string_table]);
    let translation = VerNode {
        key: "Translation".to_string(),
        value: vec![0x09, 0x04, 0xb0, 0x04],
        wtype: 0,
        value_len: 4,
        children: Vec::new(),
    };
    let var_info = VerNode::dir("VarFileInfo", vec![translation]);

    let root = VerNode {
        key: "VS_VERSION_INFO".to_string(),
        value: fixed,
        wtype: 0,
        value_len: 52,
        children: vec![string_file_info, var_info],
    };
    root.serialize()
}

// ------------------------------ Resource tree IO ------------------------------

#[allow(clippy::too_many_arguments)]
fn parse_resource_dir(
    pe: &[u8],
    layout: &PeLayout,
    res_base_off: usize,
    dir_offset: usize,
    level: usize,
    type_id: u32,
    name_id: u32,
    tree: &mut ResourceTree,
) -> HyperResult<()> {
    let off = res_base_off
        .checked_add(dir_offset)
        .ok_or_else(|| err("Resource directory offset overflow"))?;
    if off + 16 > pe.len() {
        return Err(err("Resource directory is out of bounds"));
    }
    let named = rd16(pe, off + 12)? as usize;
    let ids = rd16(pe, off + 14)? as usize;
    let total = named + ids;
    if total > 4096 {
        return Err(err("Resource directory has too many entries"));
    }
    let entries_off = off + 16;
    if entries_off + total * 8 > pe.len() {
        return Err(err("Truncated resource directory entries"));
    }
    for i in 0..total {
        let eo = entries_off + i * 8;
        let name_field = rd32(pe, eo)?;
        let data_field = rd32(pe, eo + 8 - 8 + 4)?;
        if name_field & DIR_ENTRY_NAME != 0 {
            // Named resources are not produced by rc for the stub and are skipped.
            continue;
        }
        let id = name_field & 0x7fff_ffff;
        if data_field & DIR_ENTRY_SUBDIR != 0 && level < 2 {
            let sub = (data_field & 0x7fff_ffff) as usize;
            let (next_type, next_name) = match level {
                0 => (id, name_id),
                1 => (type_id, id),
                _ => (type_id, name_id),
            };
            parse_resource_dir(
                pe,
                layout,
                res_base_off,
                sub,
                level + 1,
                next_type,
                next_name,
                tree,
            )?;
        } else if level == 2 {
            let de_off = res_base_off
                .checked_add(data_field as usize)
                .ok_or_else(|| err("Resource data entry offset overflow"))?;
            if de_off + 16 > pe.len() {
                return Err(err("Resource data entry is out of bounds"));
            }
            let rva = rd32(pe, de_off)?;
            let size = rd32(pe, de_off + 4)? as usize;
            if size > 64 * 1024 * 1024 {
                return Err(err("Resource entry is unreasonably large"));
            }
            let file_off = layout
                .rva_to_offset(rva)
                .ok_or_else(|| err("Resource data RVA does not map to a section"))?;
            let end = file_off
                .checked_add(size)
                .ok_or_else(|| err("Resource data bounds overflow"))?;
            if end > pe.len() {
                return Err(err("Resource data extends past end of file"));
            }
            tree.entry(type_id)
                .or_default()
                .entry(name_id)
                .or_default()
                .insert(id, pe[file_off..end].to_vec());
        }
    }
    Ok(())
}

fn read_resource_tree(pe: &[u8], layout: &PeLayout) -> HyperResult<ResourceTree> {
    let mut tree = ResourceTree::new();
    let (rva, size) = layout.resource_dir(pe)?;
    if rva == 0 || size == 0 {
        return Ok(tree);
    }
    let base_off = layout
        .rva_to_offset(rva)
        .ok_or_else(|| err("Resource directory RVA does not map to a section"))?;
    parse_resource_dir(pe, layout, base_off, 0, 0, 0, 0, &mut tree)?;
    Ok(tree)
}

fn build_resource_section(tree: &ResourceTree, base_rva: u32) -> HyperResult<Vec<u8>> {
    struct LangRec {
        lang: u32,
        entry_off: usize,
        data_off: usize,
        data_len: usize,
    }
    struct NameRec {
        name: u32,
        dir_off: usize,
        langs: Vec<LangRec>,
    }
    struct TypeRec {
        typ: u32,
        dir_off: usize,
        names: Vec<NameRec>,
    }

    let root_len = 16 + tree.len() * 8;
    let mut cursor = root_len;
    let mut types = Vec::with_capacity(tree.len());
    for (typ, names) in tree {
        let type_dir_off = cursor;
        cursor += 16 + names.len() * 8;
        let mut name_recs = Vec::with_capacity(names.len());
        for (name, langs) in names {
            let lang_dir_off = cursor;
            cursor += 16 + langs.len() * 8;
            let mut lang_recs = Vec::with_capacity(langs.len());
            for (lang, data) in langs {
                let entry_off = cursor;
                cursor += 16;
                lang_recs.push(LangRec {
                    lang: *lang,
                    entry_off,
                    data_off: 0,
                    data_len: data.len(),
                });
            }
            name_recs.push(NameRec {
                name: *name,
                dir_off: lang_dir_off,
                langs: lang_recs,
            });
        }
        types.push(TypeRec {
            typ: *typ,
            dir_off: type_dir_off,
            names: name_recs,
        });
    }

    cursor = (cursor + 3) & !3;
    for t in &mut types {
        for n in &mut t.names {
            for l in &mut n.langs {
                l.data_off = cursor;
                cursor += l.data_len;
                cursor = (cursor + 3) & !3;
            }
        }
    }
    if cursor > 16 * 1024 * 1024 {
        return Err(err("Embedded resource section is too large"));
    }
    if base_rva as u64 + cursor as u64 > u32::MAX as u64 {
        return Err(err("Embedded resource section exceeds 32-bit RVA space"));
    }

    let mut out = vec![0u8; cursor];
    let write_dir = |out: &mut [u8],
                     off: usize,
                     entries: &[(u32, u32)],
                     out_err: &dyn Fn(&str) -> HyperError|
     -> HyperResult<()> {
        wr32(out, off, 0)?;
        wr32(out, off + 4, 0)?;
        wr16(out, off + 8, 0)?;
        wr16(out, off + 10, 0)?;
        wr16(out, off + 12, 0)?;
        wr16(out, off + 14, entries.len() as u16)?;
        for (i, (name, data)) in entries.iter().enumerate() {
            let eo = off + 16 + i * 8;
            wr32(out, eo, *name).map_err(|_| out_err("resource dir name overflow"))?;
            wr32(out, eo + 4, *data)?;
        }
        Ok(())
    };
    let noop_err = |m: &str| err(m);

    let root_entries: Vec<(u32, u32)> = types
        .iter()
        .map(|t| (t.typ, DIR_ENTRY_SUBDIR | t.dir_off as u32))
        .collect();
    write_dir(&mut out, 0, &root_entries, &noop_err)?;

    for t in &types {
        let entries: Vec<(u32, u32)> = t
            .names
            .iter()
            .map(|n| (n.name, DIR_ENTRY_SUBDIR | n.dir_off as u32))
            .collect();
        write_dir(&mut out, t.dir_off, &entries, &noop_err)?;
        for n in &t.names {
            let entries: Vec<(u32, u32)> = n
                .langs
                .iter()
                .map(|l| (l.lang, l.entry_off as u32))
                .collect();
            write_dir(&mut out, n.dir_off, &entries, &noop_err)?;
            for (l, data) in n.langs.iter().zip(tree[&t.typ][&n.name].values()) {
                let rva = base_rva
                    .checked_add(l.data_off as u32)
                    .ok_or_else(|| err("Resource data RVA overflow"))?;
                wr32(&mut out, l.entry_off, rva)?;
                wr32(&mut out, l.entry_off + 4, l.data_len as u32)?;
                wr32(&mut out, l.entry_off + 8, 0)?;
                wr32(&mut out, l.entry_off + 12, 0)?;
                out[l.data_off..l.data_off + data.len()].copy_from_slice(data);
            }
        }
    }
    Ok(out)
}

fn compute_pe_checksum(data: &mut [u8], checksum_off: usize) -> HyperResult<()> {
    if checksum_off + 4 > data.len() {
        return Err(err("PE checksum offset out of bounds"));
    }
    data[checksum_off..checksum_off + 4].fill(0);
    let mut sum: u64 = 0;
    let mut i = 0usize;
    while i + 1 < data.len() {
        let word = u16::from_le_bytes([data[i], data[i + 1]]) as u64;
        sum += word;
        sum = (sum & 0xffff) + (sum >> 16);
        i += 2;
    }
    if i < data.len() {
        sum += data[i] as u64;
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum = (sum & 0xffff) + (sum >> 16);
    let checksum = (sum as u32).wrapping_add(data.len() as u32);
    data[checksum_off..checksum_off + 4].copy_from_slice(&checksum.to_le_bytes());
    Ok(())
}

/// Rewrite resources of a PE stub according to the requested icon/version info.
pub(crate) fn patch_stub_resources(
    stub: &[u8],
    icon: Option<&Path>,
    version: Option<&SfxVersionInfo>,
) -> HyperResult<Vec<u8>> {
    let version = version.filter(|v| !v.is_empty());
    if icon.is_none() && version.is_none() {
        return Ok(stub.to_vec());
    }

    let layout = PeLayout::parse(stub)?;
    let mut tree = read_resource_tree(stub, &layout)?;

    if let Some(icon_path) = icon {
        let ico_bytes = std::fs::read(icon_path).map_err(|e| {
            HyperError::InvalidArgument(format!(
                "Failed to read icon file {}: {e}",
                icon_path.display()
            ))
        })?;
        let images = parse_ico(&ico_bytes)?;
        tree.remove(&RT_ICON);
        tree.remove(&RT_GROUP_ICON);
        for (i, img) in images.iter().enumerate() {
            tree.entry(RT_ICON)
                .or_default()
                .entry((i + 1) as u32)
                .or_default()
                .insert(RES_LANG, img.data.clone());
        }
        let group = build_group_icon(&images)?;
        tree.entry(RT_GROUP_ICON)
            .or_default()
            .entry(1)
            .or_default()
            .insert(RES_LANG, group);
    }

    if let Some(info) = version {
        let blob = build_version_resource(info)?;
        tree.remove(&RT_VERSION);
        tree.entry(RT_VERSION)
            .or_default()
            .entry(1)
            .or_default()
            .insert(RES_LANG, blob);
    }

    let section_align = layout.section_align as u64;
    let file_align = layout.file_align as u64;

    // Preferred path: append a fresh section holding the rebuilt resource tree.
    let section_table_end = layout.section_table_off + layout.num_sections * 40;
    let first_raw = layout
        .sections
        .iter()
        .map(|s| s.raw_ptr as u64)
        .min()
        .unwrap_or(u64::MAX);
    let header_limit = (layout.size_of_headers as u64)
        .min(first_raw)
        .min(stub.len() as u64);
    let has_header_room = (section_table_end + 40) as u64 <= header_limit;

    if has_header_room {
        let mut max_end = 0u64;
        let mut used_names: Vec<[u8; 8]> = Vec::new();
        for sec in &layout.sections {
            used_names.push(sec.name);
            let span = sec.virtual_size.max(sec.raw_size) as u64;
            max_end = max_end.max(sec.virtual_address as u64 + span);
        }
        let new_va = align_up(max_end, section_align) as u32;
        let res = build_resource_section(&tree, new_va)?;
        let virtual_size = res.len() as u32;
        let raw_padded_len = align_up(res.len() as u64, file_align) as usize;
        let new_raw_ptr = align_up(stub.len() as u64, file_align) as usize;

        let mut out = stub.to_vec();
        out.resize(new_raw_ptr, 0);
        out.extend_from_slice(&res);
        out.resize(new_raw_ptr + raw_padded_len, 0);

        let mut sec_name = *b".rsrc\0\0\0";
        if used_names.contains(&sec_name) {
            sec_name = *b".rsrc2\0\0";
        }
        let sh = section_table_end;
        out[sh..sh + 8].copy_from_slice(&sec_name);
        wr32(&mut out, sh + 8, virtual_size)?; // VirtualSize
        wr32(&mut out, sh + 12, new_va)?; // VirtualAddress
        wr32(&mut out, sh + 16, raw_padded_len as u32)?; // SizeOfRawData
        wr32(&mut out, sh + 20, new_raw_ptr as u32)?; // PointerToRawData
        wr32(&mut out, sh + 24, 0)?;
        wr32(&mut out, sh + 28, 0)?;
        wr16(&mut out, sh + 32, 0)?;
        wr16(&mut out, sh + 34, 0)?;
        wr32(&mut out, sh + 36, 0x4000_0040)?; // CNT_INITIALIZED_DATA | MEM_READ

        wr16(
            &mut out,
            layout.lfanew + 6,
            (layout.num_sections + 1) as u16,
        )?;
        let new_size_of_image = align_up(new_va as u64 + virtual_size as u64, section_align) as u32;
        wr32(&mut out, layout.opt_off + 56, new_size_of_image)?;
        layout.set_resource_dir(&mut out, new_va, virtual_size)?;
        layout.clear_security_dir(&mut out)?;
        compute_pe_checksum(&mut out, layout.checksum_off)?;
        return Ok(out);
    }

    // Fallback: overwrite an existing .rsrc section in place when it fits.
    if let Some(sec) = layout
        .sections
        .iter()
        .find(|s| s.name.starts_with(b".rsrc"))
        .cloned()
    {
        let res = build_resource_section(&tree, sec.virtual_address)?;
        if res.len() as u64 <= sec.raw_size as u64 {
            let mut out = stub.to_vec();
            let start = sec.raw_ptr as usize;
            let end = start + sec.raw_size as usize;
            if end > out.len() {
                return Err(err("Existing .rsrc section extends past end of stub"));
            }
            out[start..end].fill(0);
            out[start..start + res.len()].copy_from_slice(&res);
            layout.set_resource_dir(&mut out, sec.virtual_address, res.len() as u32)?;
            layout.clear_security_dir(&mut out)?;
            compute_pe_checksum(&mut out, layout.checksum_off)?;
            return Ok(out);
        }
    }

    Err(err(
        "SFX stub PE has no header room for a new .rsrc section and its existing .rsrc is too small",
    ))
}

/// Read the Authenticode certificate-table directory from a PE file.
///
/// Returns `(file_offset, size)` where `file_offset` is the start of the
/// appended WIN_CERTIFICATE table (the Security data directory stores a file
/// offset rather than an RVA).
pub(crate) fn pe_security_directory_from_file(f: &mut std::fs::File) -> Option<(u64, u64)> {
    use std::io::{Read, Seek, SeekFrom};
    let file_len = f.metadata().ok()?.len();
    if file_len < 0x40 {
        return None;
    }
    f.seek(SeekFrom::Start(0)).ok()?;
    let mut dos = [0u8; 0x40];
    f.read_exact(&mut dos).ok()?;
    if &dos[0..2] != b"MZ" {
        return None;
    }
    let lfanew = u32::from_le_bytes([dos[0x3c], dos[0x3d], dos[0x3e], dos[0x3f]]) as u64;
    if lfanew.saturating_add(24) > file_len {
        return None;
    }
    f.seek(SeekFrom::Start(lfanew)).ok()?;
    let mut hdr = [0u8; 24];
    f.read_exact(&mut hdr).ok()?;
    if &hdr[0..4] != b"PE\0\0" {
        return None;
    }
    let opt_size = u16::from_le_bytes([hdr[20], hdr[21]]) as u64;
    if opt_size < 2 || lfanew + 24 + opt_size > file_len {
        return None;
    }
    f.seek(SeekFrom::Start(lfanew + 24)).ok()?;
    let mut opt = vec![0u8; opt_size as usize];
    f.read_exact(&mut opt).ok()?;
    let magic = u16::from_le_bytes([opt[0], opt[1]]);
    let dirs_off = match magic {
        0x10b => 96usize,
        0x20b => 112usize,
        _ => return None,
    };
    let sec_off = dirs_off + 4 * 8;
    if sec_off + 8 > opt.len() {
        return None;
    }
    let off = u32::from_le_bytes(opt[sec_off..sec_off + 4].try_into().ok()?) as u64;
    let size = u32::from_le_bytes(opt[sec_off + 4..sec_off + 8].try_into().ok()?) as u64;
    if off == 0 || size == 0 || off.checked_add(size)? > file_len {
        return None;
    }
    Some((off, size))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_pe_with_rsrc(manifest: Option<&[u8]>) -> Vec<u8> {
        // Minimal PE32+ image: one .text section + optional .rsrc section with
        // an RT_MANIFEST resource (type 24, id 1, lang 0x0409).
        let mut pe = vec![0u8; 0x400];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        let lf = 0x80usize;
        pe[lf..lf + 4].copy_from_slice(b"PE\0\0");
        wr16(&mut pe, lf + 4, 0x8664).unwrap();
        wr16(&mut pe, lf + 6, if manifest.is_some() { 2 } else { 1 }).unwrap();
        wr16(&mut pe, lf + 20, 240).unwrap();
        let opt = lf + 24;
        wr16(&mut pe, opt, 0x20b).unwrap();
        wr32(&mut pe, opt + 32, 0x1000).unwrap();
        wr32(&mut pe, opt + 36, 0x200).unwrap();
        wr32(&mut pe, opt + 60, 0x400).unwrap();
        let dirs = opt + 112;
        wr32(&mut pe, opt + 108, 16).unwrap();
        // Section 0: .text
        let sec0 = opt + 240;
        pe[sec0..sec0 + 8].copy_from_slice(b".text\0\0\0");
        wr32(&mut pe, sec0 + 8, 0x10).unwrap();
        wr32(&mut pe, sec0 + 12, 0x1000).unwrap();
        wr32(&mut pe, sec0 + 16, 0x200).unwrap();
        wr32(&mut pe, sec0 + 20, 0x400).unwrap();
        pe.resize(0x600, 0);

        if let Some(manifest) = manifest {
            let mut tree = ResourceTree::new();
            tree.entry(24)
                .or_default()
                .entry(1)
                .or_default()
                .insert(0x0409, manifest.to_vec());
            let rsrc_va = 0x2000u32;
            let res = build_resource_section(&tree, rsrc_va).unwrap();
            let raw_len = align_up(res.len() as u64, 0x200) as usize;
            let raw_ptr = 0x600usize;
            pe.resize(raw_ptr + raw_len, 0);
            pe[raw_ptr..raw_ptr + res.len()].copy_from_slice(&res);
            let sec1 = sec0 + 40;
            pe[sec1..sec1 + 8].copy_from_slice(b".rsrc\0\0\0");
            wr32(&mut pe, sec1 + 8, res.len() as u32).unwrap();
            wr32(&mut pe, sec1 + 12, rsrc_va).unwrap();
            wr32(&mut pe, sec1 + 16, raw_len as u32).unwrap();
            wr32(&mut pe, sec1 + 20, raw_ptr as u32).unwrap();
            wr32(&mut pe, sec1 + 36, 0x4000_0040).unwrap();
            wr32(&mut pe, opt + 56, 0x4000).unwrap();
            wr32(&mut pe, dirs + 2 * 8, rsrc_va).unwrap();
            wr32(&mut pe, dirs + 2 * 8 + 4, res.len() as u32).unwrap();
        }
        pe
    }

    fn fake_ico() -> Vec<u8> {
        let data = b"FAKEICONDATA";
        let mut ico = Vec::new();
        ico.extend_from_slice(&0u16.to_le_bytes());
        ico.extend_from_slice(&1u16.to_le_bytes());
        ico.extend_from_slice(&1u16.to_le_bytes());
        ico.push(16);
        ico.push(16);
        ico.push(0);
        ico.push(0);
        ico.extend_from_slice(&1u16.to_le_bytes());
        ico.extend_from_slice(&32u16.to_le_bytes());
        ico.extend_from_slice(&(data.len() as u32).to_le_bytes());
        ico.extend_from_slice(&22u32.to_le_bytes());
        ico.extend_from_slice(data);
        ico
    }

    #[test]
    fn patch_appends_icon_and_version_and_preserves_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let ico_path = dir.path().join("custom.ico");
        std::fs::write(&ico_path, fake_ico()).unwrap();
        let pe = fake_pe_with_rsrc(Some(b"<assembly/>"));
        let layout = PeLayout::parse(&pe).unwrap();
        assert!(layout.rva_to_offset(0x2000).is_some());

        let info = SfxVersionInfo {
            company_name: Some("Acme Corp".into()),
            product_name: Some("Widget".into()),
            file_version: Some("2.3.4.5".into()),
            ..Default::default()
        };
        let out = patch_stub_resources(&pe, Some(&ico_path), Some(&info)).unwrap();
        let new_layout = PeLayout::parse(&out).unwrap();
        assert_eq!(new_layout.num_sections, layout.num_sections + 1);
        let tree = read_resource_tree(&out, &new_layout).unwrap();
        assert!(tree.contains_key(&RT_ICON));
        assert!(tree.contains_key(&RT_GROUP_ICON));
        assert!(tree.contains_key(&RT_VERSION));
        assert_eq!(tree[&24][&1][&0x0409], b"<assembly/>");
        let version_blob = &tree[&RT_VERSION][&1][&RES_LANG];
        let needle: Vec<u8> = "Acme Corp"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        assert!(version_blob.windows(needle.len()).any(|w| w == needle));
        let needle2: Vec<u8> = "2.3.4.5"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        assert!(version_blob.windows(needle2.len()).any(|w| w == needle2));

        // Checksum must be non-zero after patching.
        let csum = rd32(&out, new_layout.checksum_off).unwrap();
        assert_ne!(csum, 0);
    }

    #[test]
    fn patch_without_options_is_identity() {
        let pe = fake_pe_with_rsrc(None);
        let out = patch_stub_resources(&pe, None, None).unwrap();
        assert_eq!(out, pe);
    }

    #[test]
    fn invalid_ico_is_rejected() {
        assert!(parse_ico(b"not an ico").is_err());
        assert!(parse_ico(&[0, 0, 1, 0, 0, 0]).is_err());
    }
}
