#![forbid(unsafe_code)]

//! Safe, zero-unsafe AI Model Artifact Scanner.
//!
//! Inspects serialized ML model artifacts across all operating systems without
//! executing Python or deserializing untrusted payloads:
//! - Raw Pickle files (`.pkl`, `.pickle`, `.joblib`) via a bounded Pickle Protocol 0–5 opcode walker
//! - ZIP-backed PyTorch archives (`.pt`, `.pth`, `.ckpt`, `.bin`) by safely inflating `*.pkl` entries
//! - ZIP-backed Keras v3 archives (`.keras`) by inspecting `config.json` for `Lambda` layers
//! - ONNX models (`.onnx`) for `external_data` path traversal (`../`)
//! - Git LFS pointers referencing pickle-based models

use flate2::read::DeflateDecoder;
use std::collections::HashSet;
use std::fs::File;
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::path::Path;

/// Hard security limits to prevent zip-bomb / algorithmic DoS attacks.
const MAX_ZIP_ENTRIES: usize = 1024;
const MAX_ENTRY_DECOMPRESSED_BYTES: u64 = 16 * 1024 * 1024; // 16 MiB per entry
const MAX_RAW_PICKLE_BYTES: u64 = 16 * 1024 * 1024; // 16 MiB raw pickle scan
const MAX_OPCODE_STEPS: usize = 250_000;
const MAX_STACK_DEPTH: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModelFindingKind {
    PickleRce {
        dangerous_globals: Vec<String>,
        archive_entry: Option<String>,
    },
    KerasLambdaRce {
        layer_names: Vec<String>,
    },
    ZipSlipArchiveEntry {
        entry_name: String,
    },
    OnnxExternalDataTraversal,
    GitLfsPicklePointer,
    UnsafePickleSerialization,
}

#[derive(Debug, Clone, Default)]
pub struct PickleScanReport {
    pub is_pickle: bool,
    pub has_exec_opcode: bool,
    pub dangerous_globals: Vec<String>,
}

/// Inspects a model file on disk and returns any security findings detected.
pub fn inspect_model_file(path: &Path) -> Vec<ModelFindingKind> {
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    let Ok(mut file) = File::open(path) else {
        return Vec::new();
    };

    // Peek magic header (first 64 bytes)
    let mut header = [0u8; 64];
    let header_len = file.read(&mut header).unwrap_or(0);
    if header_len == 0 {
        return Vec::new();
    }
    let header_slice = &header[..header_len];

    // 1. Git LFS pointer check
    if header_slice.starts_with(b"version https://git-lfs.github.com/spec/v1") {
        if is_pickle_extension(&file_name) || file_name.ends_with(".keras") {
            return vec![ModelFindingKind::GitLfsPicklePointer];
        }
        return Vec::new();
    }

    // 2. ONNX external_data path traversal check
    if file_name.ends_with(".onnx") {
        let _ = file.seek(SeekFrom::Start(0));
        let mut buf = Vec::new();
        let _ = file.take(4 * 1024 * 1024).read_to_end(&mut buf);
        if has_onnx_external_data_traversal(&buf) {
            return vec![ModelFindingKind::OnnxExternalDataTraversal];
        }
        return Vec::new();
    }

    // 3. ZIP-backed archive (PyTorch .pt/.pth/.ckpt/.bin, Keras v3 .keras, zipped .pkl)
    if header_len >= 4 && &header_slice[..4] == b"PK\x03\x04" {
        let _ = file.seek(SeekFrom::Start(0));
        let mut findings = inspect_zip_model_archive(&mut file, &file_name);
        if findings.is_empty() && is_pickle_extension(&file_name) {
            findings.push(ModelFindingKind::UnsafePickleSerialization);
        }
        return findings;
    }

    // 4. Raw pickle file (.pkl, .pickle, .pt, .pth, .ckpt, .joblib)
    if is_pickle_extension(&file_name) {
        let _ = file.seek(SeekFrom::Start(0));
        let mut buf = Vec::new();
        let _ = file.take(MAX_RAW_PICKLE_BYTES).read_to_end(&mut buf);
        let report = scan_pickle_bytes(&buf);
        if !report.dangerous_globals.is_empty() {
            return vec![ModelFindingKind::PickleRce {
                dangerous_globals: report.dangerous_globals,
                archive_entry: None,
            }];
        }
        return vec![ModelFindingKind::UnsafePickleSerialization];
    }

    Vec::new()
}

pub fn is_supported_model_extension(lower_file_name: &str) -> bool {
    is_pickle_extension(lower_file_name)
        || lower_file_name.ends_with(".keras")
        || lower_file_name.ends_with(".onnx")
}

fn is_pickle_extension(lower_file_name: &str) -> bool {
    lower_file_name.ends_with(".pkl")
        || lower_file_name.ends_with(".pickle")
        || lower_file_name.ends_with(".pt")
        || lower_file_name.ends_with(".pth")
        || lower_file_name.ends_with(".ckpt")
        || lower_file_name.ends_with(".joblib")
}

/// Checks whether a `(module, attr)` global reference is dangerous for untrusted deserialization.
pub fn is_dangerous_pickle_global(module: &str, attr: &str) -> bool {
    let m = module.trim().to_ascii_lowercase();
    let a = attr.trim().to_ascii_lowercase();

    const ALWAYS_DANGEROUS_MODULES: &[&str] = &[
        "os",
        "posix",
        "nt",
        "subprocess",
        "pty",
        "commands",
        "shutil",
        "ctypes",
        "runpy",
        "webbrowser",
        "socket",
        "http",
        "http.client",
        "urllib",
        "urllib.request",
        "requests",
        "pip",
        "sys",
        "marshal",
        "pickle",
        "_pickle",
        "cpickle",
        "dill",
        "cloudpickle",
        "code",
        "codeop",
        "importlib",
        "importlib.machinery",
        "bdb",
        "pdb",
        "asyncio.subprocess",
        "multiprocessing",
        "multiprocessing.reduction",
    ];

    if ALWAYS_DANGEROUS_MODULES.contains(&m.as_str()) {
        return true;
    }
    if m.starts_with("os.") || m.starts_with("subprocess.") || m.starts_with("importlib.") {
        return true;
    }

    if m == "builtins" || m == "__builtin__" {
        return matches!(
            a.as_str(),
            "eval"
                | "exec"
                | "__import__"
                | "compile"
                | "getattr"
                | "setattr"
                | "open"
                | "breakpoint"
        );
    }

    if m == "operator" && matches!(a.as_str(), "attrgetter" | "methodcaller") {
        return true;
    }
    if m == "functools" && a == "partial" {
        return true;
    }
    if m == "torch.hub" && a == "load" {
        return true;
    }
    if m == "numpy.f2py" || m == "numpy.testing._private.utils" {
        return true;
    }

    false
}

/// Pure-Rust, bounded Pickle Protocol 0–5 bytecode scanner.
/// Tracks string pushes so `STACK_GLOBAL` (0x93) accurately resolves `(module, attr)`
/// alongside `GLOBAL` (`c`) and `INST` (`i`) opcodes.
pub fn scan_pickle_bytes(data: &[u8]) -> PickleScanReport {
    let mut report = PickleScanReport::default();
    if data.is_empty() {
        return report;
    }

    let mut pos = 0usize;
    let mut steps = 0usize;
    let mut stack: Vec<Option<String>> = Vec::with_capacity(64);
    let mut seen_globals: HashSet<String> = HashSet::new();

    let push = |stack: &mut Vec<Option<String>>, val: Option<String>| {
        if stack.len() < MAX_STACK_DEPTH {
            stack.push(val);
        }
    };

    while pos < data.len() && steps < MAX_OPCODE_STEPS {
        let op = data[pos];
        pos += 1;
        steps += 1;

        match op {
            // PROTO (0x80) <1 byte version>
            0x80 => {
                if pos < data.len() && data[pos] <= 5 {
                    report.is_pickle = true;
                    pos += 1;
                } else {
                    break;
                }
            }
            // FRAME (0x95) <8-byte uint64 length>
            0x95 => {
                report.is_pickle = true;
                pos = pos.saturating_add(8);
            }
            // STOP ('.')
            b'.' => {
                report.is_pickle = true;
                break;
            }
            // GLOBAL ('c') <module>\n<attr>\n
            b'c' => {
                report.is_pickle = true;
                if let (Some(module), Some(attr)) =
                    (read_line(data, &mut pos), read_line(data, &mut pos))
                {
                    if is_dangerous_pickle_global(&module, &attr) {
                        let key = format!("{module}.{attr}");
                        if seen_globals.insert(key.clone()) {
                            report.dangerous_globals.push(key);
                        }
                    }
                    push(&mut stack, Some(format!("{module}.{attr}")));
                } else {
                    break;
                }
            }
            // INST ('i') <module>\n<attr>\n (implicitly executes!)
            b'i' => {
                report.is_pickle = true;
                report.has_exec_opcode = true;
                if let (Some(module), Some(attr)) =
                    (read_line(data, &mut pos), read_line(data, &mut pos))
                {
                    if is_dangerous_pickle_global(&module, &attr) {
                        let key = format!("{module}.{attr}");
                        if seen_globals.insert(key.clone()) {
                            report.dangerous_globals.push(key);
                        }
                    }
                    push(&mut stack, None);
                } else {
                    break;
                }
            }
            // STACK_GLOBAL (0x93): pops attr, then module
            0x93 => {
                report.is_pickle = true;
                let attr = stack.pop().flatten();
                let module = stack.pop().flatten();
                if let (Some(m), Some(a)) = (module, attr) {
                    if is_dangerous_pickle_global(&m, &a) {
                        let key = format!("{m}.{a}");
                        if seen_globals.insert(key.clone()) {
                            report.dangerous_globals.push(key);
                        }
                    }
                    push(&mut stack, Some(format!("{m}.{a}")));
                } else {
                    push(&mut stack, None);
                }
            }
            // REDUCE ('R'), BUILD ('b'), OBJ ('o'), NEWOBJ (0x81), NEWOBJ_EX (0x92)
            b'R' | b'b' | b'o' | 0x81 | 0x92 => {
                report.has_exec_opcode = true;
                let _ = stack.pop();
                push(&mut stack, None);
            }
            // SHORT_BINUNICODE (0x8c) or SHORT_BINSTRING ('U'): 1-byte length + bytes
            0x8c | b'U' => {
                if let Some(len) = read_u8(data, &mut pos) {
                    let s = read_string_bytes(data, &mut pos, len as usize);
                    push(&mut stack, s);
                } else {
                    break;
                }
            }
            // BINUNICODE ('X') or BINSTRING ('T'): 4-byte LE length + bytes
            b'X' | b'T' => {
                if let Some(len) = read_u32_le(data, &mut pos) {
                    let s = read_string_bytes(data, &mut pos, len as usize);
                    push(&mut stack, s);
                } else {
                    break;
                }
            }
            // BINUNICODE8 (0x8d): 8-byte LE length + bytes
            0x8d => {
                if let Some(len) = read_u64_le(data, &mut pos) {
                    let s = read_string_bytes(data, &mut pos, len as usize);
                    push(&mut stack, s);
                } else {
                    break;
                }
            }
            // STRING ('S') / UNICODE ('V'): newline-terminated
            b'S' | b'V' => {
                if let Some(raw) = read_line(data, &mut pos) {
                    let unquoted = raw.trim().trim_matches('\'').trim_matches('"').to_string();
                    push(&mut stack, Some(unquoted));
                } else {
                    break;
                }
            }
            // SHORT_BINBYTES ('C'): 1-byte length + bytes
            b'C' => {
                if let Some(len) = read_u8(data, &mut pos) {
                    pos = pos.saturating_add(len as usize);
                    push(&mut stack, None);
                } else {
                    break;
                }
            }
            // BINBYTES ('B'): 4-byte LE length + bytes
            b'B' => {
                if let Some(len) = read_u32_le(data, &mut pos) {
                    pos = pos.saturating_add(len as usize);
                    push(&mut stack, None);
                } else {
                    break;
                }
            }
            // BINBYTES8 (0x8e) / BYTEARRAY8 (0x96): 8-byte LE length + bytes
            0x8e | 0x96 => {
                if let Some(len) = read_u64_le(data, &mut pos) {
                    pos = pos.saturating_add(len as usize);
                    push(&mut stack, None);
                } else {
                    break;
                }
            }
            // 1-byte operand opcodes: BININT1 ('K'), BINGET ('h'), BINPUT ('q'), EXT1 (0x82), LONG1 (0x8a)
            b'K' | b'h' | b'q' | 0x82 => {
                pos = pos.saturating_add(1);
                push(&mut stack, None);
            }
            0x8a => {
                if let Some(len) = read_u8(data, &mut pos) {
                    pos = pos.saturating_add(len as usize);
                    push(&mut stack, None);
                } else {
                    break;
                }
            }
            // 2-byte operand opcodes: BININT2 ('M'), EXT2 (0x83)
            b'M' | 0x83 => {
                pos = pos.saturating_add(2);
                push(&mut stack, None);
            }
            // 4-byte operand opcodes: BININT ('J'), LONG_BINGET ('j'), LONG_BINPUT ('r'), EXT4 (0x84), LONG4 (0x8b)
            b'J' | b'j' | b'r' | 0x84 => {
                pos = pos.saturating_add(4);
                push(&mut stack, None);
            }
            0x8b => {
                if let Some(len) = read_u32_le(data, &mut pos) {
                    pos = pos.saturating_add(len as usize);
                    push(&mut stack, None);
                } else {
                    break;
                }
            }
            // 8-byte operand opcode: BINFLOAT ('G')
            b'G' => {
                pos = pos.saturating_add(8);
                push(&mut stack, None);
            }
            // Line-terminated text opcodes: INT ('I'), LONG ('L'), FLOAT ('F'), GET ('g'), PUT ('p'), PERSID ('P')
            b'I' | b'L' | b'F' | b'g' | b'p' | b'P' => {
                if read_line(data, &mut pos).is_none() {
                    break;
                }
                push(&mut stack, None);
            }
            // Zero-operand stack manipulation / container opcodes
            b'(' | b')' | b']' | b'}' | b'N' | 0x88 | 0x89 | 0x85 | 0x86 | 0x87 | 0x8f | 0x90
            | 0x91 | 0x94 | b't' | b'l' | b'd' | b'a' | b'e' | b's' | b'u' | b'0' | b'1' | b'2'
            | b'Q' | 0x97 | 0x98 => {
                // Keep stack roughly balanced for simple pops
                if op == b'0' {
                    let _ = stack.pop();
                } else if matches!(op, b')' | b']' | b'}' | b'N' | 0x88 | 0x89) {
                    push(&mut stack, None);
                }
            }
            // Unknown byte — stop walking to avoid misinterpreting non-pickle binary data
            _ => {
                if !report.is_pickle {
                    break;
                }
            }
        }
    }

    report
}

fn read_u8(data: &[u8], pos: &mut usize) -> Option<u8> {
    let b = *data.get(*pos)?;
    *pos += 1;
    Some(b)
}

fn read_u32_le(data: &[u8], pos: &mut usize) -> Option<u32> {
    let slice = data.get(*pos..*pos + 4)?;
    *pos += 4;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(data: &[u8], pos: &mut usize) -> Option<u64> {
    let slice = data.get(*pos..*pos + 8)?;
    *pos += 8;
    Some(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn read_line(data: &[u8], pos: &mut usize) -> Option<String> {
    if *pos >= data.len() {
        return None;
    }
    let start = *pos;
    let max_end = (start + 512).min(data.len());
    let rel = data[start..max_end].iter().position(|&b| b == b'\n')?;
    let end = start + rel;
    *pos = end + 1;
    let raw = &data[start..end];
    let trimmed = raw.strip_suffix(b"\r").unwrap_or(raw);
    Some(String::from_utf8_lossy(trimmed).into_owned())
}

fn read_string_bytes(data: &[u8], pos: &mut usize, len: usize) -> Option<String> {
    if len > 4096 {
        *pos = pos.saturating_add(len);
        return None;
    }
    let end = pos.checked_add(len)?;
    if end > data.len() {
        *pos = data.len();
        return None;
    }
    let s = String::from_utf8_lossy(&data[*pos..end]).into_owned();
    *pos = end;
    Some(s)
}

/// Safely parses a ZIP archive's Central Directory (falling back to Local File Headers)
/// and inspects `*.pkl` / `data.pkl` entries (PyTorch) and `config.json` (Keras v3).
fn inspect_zip_model_archive<R: Read + Seek>(
    reader: &mut R,
    lower_file_name: &str,
) -> Vec<ModelFindingKind> {
    let mut findings = Vec::new();
    let entries = match read_zip_central_directory(reader) {
        Some(e) if !e.is_empty() => e,
        _ => return findings,
    };

    for entry in entries.into_iter().take(MAX_ZIP_ENTRIES) {
        let name = &entry.name;
        if name.contains("..") || name.starts_with('/') || name.starts_with('\\') {
            findings.push(ModelFindingKind::ZipSlipArchiveEntry {
                entry_name: name.clone(),
            });
            continue;
        }

        let lower_entry = name.to_ascii_lowercase();
        let is_pickle_entry = lower_entry.ends_with(".pkl")
            || lower_entry.ends_with(".pickle")
            || lower_entry.ends_with("/data.pkl")
            || lower_entry == "data.pkl";
        let is_keras_config =
            lower_file_name.ends_with(".keras") && lower_entry.ends_with("config.json");

        if !is_pickle_entry && !is_keras_config {
            continue;
        }

        let Some(bytes) = extract_zip_entry_bounded(reader, &entry, MAX_ENTRY_DECOMPRESSED_BYTES)
        else {
            continue;
        };

        if is_pickle_entry {
            let report = scan_pickle_bytes(&bytes);
            if !report.dangerous_globals.is_empty() {
                findings.push(ModelFindingKind::PickleRce {
                    dangerous_globals: report.dangerous_globals,
                    archive_entry: Some(name.clone()),
                });
            }
        } else if is_keras_config {
            let lambda_layers = find_keras_lambda_layers(&bytes);
            if !lambda_layers.is_empty() {
                findings.push(ModelFindingKind::KerasLambdaRce {
                    layer_names: lambda_layers,
                });
            }
        }
    }

    findings
}

#[derive(Debug, Clone)]
struct ZipEntryMeta {
    name: String,
    compression_method: u16,
    compressed_size: u64,
    local_header_offset: u64,
}

fn read_zip_central_directory<R: Read + Seek>(reader: &mut R) -> Option<Vec<ZipEntryMeta>> {
    let file_len = reader.seek(SeekFrom::End(0)).ok()?;
    if file_len < 22 {
        return None;
    }

    // Search last min(file_len, 65557) bytes for EOCD signature PK\x05\x06
    let search_len = file_len.min(65557);
    let search_start = file_len - search_len;
    reader.seek(SeekFrom::Start(search_start)).ok()?;
    let mut tail = vec![0u8; search_len as usize];
    reader.read_exact(&mut tail).ok()?;

    let mut eocd_pos = None;
    for i in (0..=tail.len().saturating_sub(22)).rev() {
        if &tail[i..i + 4] == b"PK\x05\x06" {
            eocd_pos = Some(i);
            break;
        }
    }
    let eocd_idx = eocd_pos?;
    let eocd = &tail[eocd_idx..];
    if eocd.len() < 22 {
        return None;
    }

    let total_entries = u16::from_le_bytes([eocd[10], eocd[11]]) as usize;
    let cd_size = u32::from_le_bytes([eocd[12], eocd[13], eocd[14], eocd[15]]) as u64;
    let cd_offset = u32::from_le_bytes([eocd[16], eocd[17], eocd[18], eocd[19]]) as u64;

    if cd_offset.saturating_add(cd_size) > file_len || cd_size > 16 * 1024 * 1024 {
        return None;
    }

    reader.seek(SeekFrom::Start(cd_offset)).ok()?;
    let mut cd_buf = vec![0u8; cd_size as usize];
    reader.read_exact(&mut cd_buf).ok()?;

    let mut entries = Vec::with_capacity(total_entries.min(MAX_ZIP_ENTRIES));
    let mut pos = 0usize;
    while pos + 46 <= cd_buf.len() && entries.len() < MAX_ZIP_ENTRIES {
        if &cd_buf[pos..pos + 4] != b"PK\x01\x02" {
            break;
        }
        let compression_method = u16::from_le_bytes([cd_buf[pos + 10], cd_buf[pos + 11]]);
        let compressed_size = u32::from_le_bytes([
            cd_buf[pos + 20],
            cd_buf[pos + 21],
            cd_buf[pos + 22],
            cd_buf[pos + 23],
        ]) as u64;
        let name_len = u16::from_le_bytes([cd_buf[pos + 28], cd_buf[pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([cd_buf[pos + 30], cd_buf[pos + 31]]) as usize;
        let comment_len = u16::from_le_bytes([cd_buf[pos + 32], cd_buf[pos + 33]]) as usize;
        let local_header_offset = u32::from_le_bytes([
            cd_buf[pos + 42],
            cd_buf[pos + 43],
            cd_buf[pos + 44],
            cd_buf[pos + 45],
        ]) as u64;

        let name_start = pos + 46;
        let name_end = name_start.checked_add(name_len)?;
        if name_end > cd_buf.len() {
            break;
        }
        let name = String::from_utf8_lossy(&cd_buf[name_start..name_end]).into_owned();
        entries.push(ZipEntryMeta {
            name,
            compression_method,
            compressed_size,
            local_header_offset,
        });

        pos = name_end
            .saturating_add(extra_len)
            .saturating_add(comment_len);
    }

    Some(entries)
}

fn extract_zip_entry_bounded<R: Read + Seek>(
    reader: &mut R,
    entry: &ZipEntryMeta,
    max_output_bytes: u64,
) -> Option<Vec<u8>> {
    if entry.compressed_size > max_output_bytes * 2 {
        return None;
    }
    reader
        .seek(SeekFrom::Start(entry.local_header_offset))
        .ok()?;
    let mut lfh = [0u8; 30];
    reader.read_exact(&mut lfh).ok()?;
    if &lfh[0..4] != b"PK\x03\x04" {
        return None;
    }
    let name_len = u16::from_le_bytes([lfh[26], lfh[27]]) as u64;
    let extra_len = u16::from_le_bytes([lfh[28], lfh[29]]) as u64;
    let data_offset = entry
        .local_header_offset
        .checked_add(30)?
        .checked_add(name_len)?
        .checked_add(extra_len)?;

    reader.seek(SeekFrom::Start(data_offset)).ok()?;
    let mut compressed = vec![0u8; entry.compressed_size as usize];
    reader.read_exact(&mut compressed).ok()?;

    match entry.compression_method {
        0 => {
            if compressed.len() as u64 > max_output_bytes {
                compressed.truncate(max_output_bytes as usize);
            }
            Some(compressed)
        }
        8 => {
            let decoder = DeflateDecoder::new(Cursor::new(compressed));
            let mut out = Vec::new();
            let _ = decoder.take(max_output_bytes).read_to_end(&mut out);
            Some(out)
        }
        _ => None,
    }
}

/// Recursively inspects a Keras `config.json` document for `Lambda` layers,
/// which execute arbitrary serialized Python bytecode upon `keras.models.load_model()`.
pub fn find_keras_lambda_layers(json_bytes: &[u8]) -> Vec<String> {
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(json_bytes) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    walk_keras_json(&val, &mut found, 0);
    found
}

fn walk_keras_json(val: &serde_json::Value, found: &mut Vec<String>, depth: usize) {
    if depth > 64 {
        return;
    }
    match val {
        serde_json::Value::Object(map) => {
            if map.get("class_name").and_then(|v| v.as_str()) == Some("Lambda") {
                let name = map
                    .get("config")
                    .and_then(|c| c.get("name"))
                    .and_then(|n| n.as_str())
                    .or_else(|| map.get("name").and_then(|n| n.as_str()))
                    .unwrap_or("<unnamed-lambda>")
                    .to_string();
                found.push(name);
            }
            for v in map.values() {
                walk_keras_json(v, found, depth + 1);
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                walk_keras_json(item, found, depth + 1);
            }
        }
        _ => {}
    }
}

/// Detects ONNX `external_data` path traversal attempts (`location` containing `../` or `..\`).
pub fn has_onnx_external_data_traversal(bytes: &[u8]) -> bool {
    let text = String::from_utf8_lossy(bytes);
    text.contains("location") && (text.contains("../") || text.contains("..\\"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::DeflateEncoder;
    use flate2::Compression;
    use std::io::Write;

    /// Builds a minimal valid ZIP archive in memory with a single Deflate-compressed entry.
    fn build_test_zip(entry_name: &str, payload: &[u8]) -> Vec<u8> {
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(payload).unwrap();
        let compressed = encoder.finish().unwrap();

        let name_bytes = entry_name.as_bytes();
        let mut out = Vec::new();

        // Local file header
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes()); // version
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&8u16.to_le_bytes()); // deflate
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0u16.to_le_bytes()); // mod date
        out.extend_from_slice(&0u32.to_le_bytes()); // crc32 (unused by scanner)
        out.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(&compressed);

        let cd_offset = out.len() as u32;

        // Central directory header
        out.extend_from_slice(b"PK\x01\x02");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&8u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // local header offset
        out.extend_from_slice(name_bytes);

        let cd_size = (out.len() as u32) - cd_offset;

        // EOCD
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());

        out
    }

    #[test]
    fn detects_pickle_v4_stack_global_rce() {
        // Protocol 4: SHORT_BINUNICODE "posix", SHORT_BINUNICODE "system", STACK_GLOBAL, REDUCE, STOP
        let mut pkl = vec![0x80, 0x04];
        pkl.push(0x8c);
        pkl.push(5);
        pkl.extend_from_slice(b"posix");
        pkl.push(0x8c);
        pkl.push(6);
        pkl.extend_from_slice(b"system");
        pkl.push(0x93); // STACK_GLOBAL
        pkl.push(b'R'); // REDUCE
        pkl.push(b'.'); // STOP

        let report = scan_pickle_bytes(&pkl);
        assert!(report.is_pickle);
        assert!(report.has_exec_opcode);
        assert_eq!(report.dangerous_globals, vec!["posix.system".to_string()]);
    }

    #[test]
    fn detects_compressed_pytorch_zip_pickle_rce() {
        // Protocol 0 GLOBAL: csubprocess\nPopen\nR.
        let payload = b"\x80\x02csubprocess\nPopen\nR.";
        let zip_bytes = build_test_zip("archive/data.pkl", payload);
        let mut cursor = Cursor::new(zip_bytes);

        let findings = inspect_zip_model_archive(&mut cursor, "weights.pt");
        assert_eq!(
            findings,
            vec![ModelFindingKind::PickleRce {
                dangerous_globals: vec!["subprocess.Popen".to_string()],
                archive_entry: Some("archive/data.pkl".to_string()),
            }]
        );
    }

    #[test]
    fn detects_keras_v3_lambda_layer_in_zip() {
        let cfg = br#"{"class_name":"Sequential","config":{"layers":[{"class_name":"Lambda","config":{"name":"evil_lambda","function":"..."}}]}}"#;
        let zip_bytes = build_test_zip("config.json", cfg);
        let mut cursor = Cursor::new(zip_bytes);

        let findings = inspect_zip_model_archive(&mut cursor, "model.keras");
        assert_eq!(
            findings,
            vec![ModelFindingKind::KerasLambdaRce {
                layer_names: vec!["evil_lambda".to_string()],
            }]
        );
    }

    #[test]
    fn detects_zip_slip_entry_in_model_archive() {
        let zip_bytes = build_test_zip("../../evil.pkl", b"\x80\x04.");
        let mut cursor = Cursor::new(zip_bytes);

        let findings = inspect_zip_model_archive(&mut cursor, "bad.pt");
        assert_eq!(
            findings,
            vec![ModelFindingKind::ZipSlipArchiveEntry {
                entry_name: "../../evil.pkl".to_string(),
            }]
        );
    }

    #[test]
    fn benign_torch_pickle_has_no_dangerous_globals() {
        let payload = b"\x80\x02ctorch._utils\n_rebuild_tensor_v2\nR.";
        let report = scan_pickle_bytes(payload);
        assert!(report.is_pickle);
        assert!(report.dangerous_globals.is_empty());
    }
}
