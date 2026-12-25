//! Encrypted `.moe` translation containers.
//!
//! A `.moe` file is a block-aligned encrypted container holding fixed-size
//! text records. This module implements only the container and cipher boundary:
//! no key, no translation data, and no vendor secret is bundled here. A host
//! that is entitled to read a container supplies a [`MoeCipher`] at session
//! start, so supporting a format never requires redistributing its contents.
//!
//! The block geometry below is derived from observing a container on disk:
//! blocks are 16 bytes, the payload is the block-aligned prefix, and any
//! remainder is a short trailer. Repeated identical blocks in long runs are
//! the signature of ECB-style encryption over zero-filled record padding;
//! they say nothing about the key and are used here only for diagnostics.

use std::collections::HashMap;

use crate::nls::Nls;

/// Cipher block size of the observed containers.
pub const MOE_BLOCK_SIZE: usize = 16;

/// Errors from container parsing. Kept separate from [`crate::AssetError`] so
/// hosts can report a missing or declined cipher without an asset lookup
/// failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MoeError {
    /// Fewer bytes than one cipher block.
    TooShort { len: usize },
    /// The supplied cipher refused the payload.
    Cipher(&'static str),
    /// The schema does not fit the decrypted payload.
    Schema(&'static str),
    /// The LZ body stream is malformed or uses an unsupported variant.
    Lz(&'static str),
    /// A table file is missing, truncated, or fails its integrity check.
    Table(&'static str),
}

/// Supplied by the host. Implementations own any key material; this crate
/// never stores, derives, or ships one.
///
/// `data` is always a multiple of [`MOE_BLOCK_SIZE`] bytes and `first_block`
/// is the index of `data[0]` within the container, for ciphers that bind each
/// block to its position.
pub trait MoeCipher {
    fn decrypt_in_place(&self, data: &mut [u8], first_block: u64) -> Result<(), MoeError>;
}

/// Geometry of a container's ciphertext.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MoeLayout {
    pub block_size: usize,
    pub payload_len: usize,
    pub trailer_len: usize,
}

impl MoeLayout {
    pub fn of(len: usize) -> Self {
        let payload_len = len & !(MOE_BLOCK_SIZE - 1);
        Self {
            block_size: MOE_BLOCK_SIZE,
            payload_len,
            trailer_len: len - payload_len,
        }
    }
}

/// Describes how records are laid out after decryption. Supplied by the host
/// rather than hardcoded, because the record layout is a property of the
/// container the host chose to open, not of the engine.
#[derive(Clone, Copy, Debug)]
pub struct MoeSchema {
    /// Bytes before the first record.
    pub header_len: usize,
    /// Stride between records, including padding.
    pub record_size: usize,
    pub key_offset: usize,
    pub key_len: usize,
    pub text_offset: usize,
    pub text_len: usize,
    /// Encoding of both the key and the text fields.
    pub nls: Nls,
}

impl MoeSchema {
    fn field<'a>(&self, record: &'a [u8], offset: usize, len: usize) -> &'a [u8] {
        let end = offset.saturating_add(len).min(record.len());
        if offset >= end {
            return &[];
        }
        let bytes = &record[offset..end];
        let nul = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
        &bytes[..nul]
    }
}

/// One text record after decryption.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MoeRecord {
    pub key: String,
    pub text: String,
}

/// A decrypted container, ready to be read through a [`MoeSchema`].
#[derive(Clone, Debug)]
pub struct MoeArchive {
    payload: Vec<u8>,
    layout: MoeLayout,
    trailer: Vec<u8>,
}

impl MoeArchive {
    /// Decrypts the block-aligned payload. The trailer is preserved verbatim;
    /// it is not interpreted, since its meaning is not established.
    pub fn open(bytes: &[u8], cipher: &dyn MoeCipher) -> Result<Self, MoeError> {
        if bytes.len() < MOE_BLOCK_SIZE {
            return Err(MoeError::TooShort { len: bytes.len() });
        }
        let layout = MoeLayout::of(bytes.len());
        let mut payload = bytes[..layout.payload_len].to_vec();
        cipher.decrypt_in_place(&mut payload, 0)?;
        Ok(Self {
            payload,
            layout,
            trailer: bytes[layout.payload_len..].to_vec(),
        })
    }

    pub fn layout(&self) -> MoeLayout {
        self.layout
    }

    pub fn trailer(&self) -> &[u8] {
        &self.trailer
    }

    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// Reads fixed-size records. Malformed encodings are skipped rather than
    /// failing the whole container, so one bad record cannot block a game boot.
    pub fn records(&self, schema: &MoeSchema) -> Result<Vec<MoeRecord>, MoeError> {
        if schema.record_size == 0 {
            return Err(MoeError::Schema("record_size must be nonzero"));
        }
        if schema.header_len > self.payload.len() {
            return Err(MoeError::Schema("header exceeds payload"));
        }
        if schema.key_offset.saturating_add(schema.key_len) > schema.record_size
            || schema.text_offset.saturating_add(schema.text_len) > schema.record_size
        {
            return Err(MoeError::Schema("field exceeds record stride"));
        }
        let mut out = Vec::new();
        let mut offset = schema.header_len;
        while offset + schema.record_size <= self.payload.len() {
            let record = &self.payload[offset..offset + schema.record_size];
            offset += schema.record_size;
            let key_bytes = schema.field(record, schema.key_offset, schema.key_len);
            let text_bytes = schema.field(record, schema.text_offset, schema.text_len);
            if key_bytes.is_empty() || text_bytes.is_empty() {
                continue;
            }
            let key = schema.nls.decode(key_bytes);
            let text = schema.nls.decode(text_bytes);
            if let (Ok(key), Ok(text)) = (key, text) {
                out.push(MoeRecord { key, text });
            }
        }
        Ok(out)
    }

    pub fn text_table(&self, schema: &MoeSchema) -> Result<MoeTextTable, MoeError> {
        Ok(MoeTextTable::from_records(self.records(schema)?))
    }
}

/// Lookup table for the text renderer. A miss leaves the original string
/// untouched, so a partial container still runs the game.
#[derive(Clone, Debug, Default)]
pub struct MoeTextTable {
    entries: HashMap<String, String>,
}

impl MoeTextTable {
    pub fn from_records(records: Vec<MoeRecord>) -> Self {
        let mut entries = HashMap::with_capacity(records.len());
        for record in records {
            entries.insert(record.key, record.text);
        }
        Self { entries }
    }

    pub fn lookup(&self, key: &str) -> Option<&str> {
        self.entries.get(key).map(String::as_str)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Structural diagnostics for a container, without attempting to decrypt it.
/// Useful for confirming that two files share a format or for locating record
/// padding regions while reverse engineering the layout.
#[derive(Clone, Debug)]
pub struct MoeProbe {
    pub len: usize,
    pub layout: MoeLayout,
    /// Shannon entropy in bits per byte over the first 2 MiB of the payload.
    pub entropy_bits_per_byte: f64,
    /// Distinct 16-byte blocks that occur more than once.
    pub repeated_blocks: usize,
    /// Copies beyond the first of those blocks.
    pub repeated_copies: usize,
    /// Runs of at least two consecutive identical blocks.
    pub constant_runs: usize,
    /// Bytes covered by those runs.
    pub constant_run_bytes: usize,
}

pub fn probe(bytes: &[u8]) -> MoeProbe {
    let layout = MoeLayout::of(bytes.len());
    let sample = &bytes[..layout.payload_len.min(2 * 1024 * 1024)];
    let mut histogram = [0u64; 256];
    for byte in sample {
        histogram[*byte as usize] += 1;
    }
    let total = sample.len() as f64;
    let entropy = histogram
        .iter()
        .filter(|count| **count > 0)
        .map(|count| {
            let p = *count as f64 / total;
            -p * p.log2()
        })
        .sum::<f64>();

    let mut counts: HashMap<[u8; MOE_BLOCK_SIZE], usize> = HashMap::new();
    let blocks = sample.len() / MOE_BLOCK_SIZE;
    for index in 0..blocks {
        let start = index * MOE_BLOCK_SIZE;
        let mut block = [0u8; MOE_BLOCK_SIZE];
        block.copy_from_slice(&sample[start..start + MOE_BLOCK_SIZE]);
        *counts.entry(block).or_insert(0) += 1;
    }
    let repeated: Vec<usize> = counts.values().copied().filter(|n| *n > 1).collect();

    let mut constant_runs = 0usize;
    let mut constant_run_bytes = 0usize;
    let mut index = 0usize;
    while index < blocks {
        let start = index * MOE_BLOCK_SIZE;
        let block = &sample[start..start + MOE_BLOCK_SIZE];
        let mut end = index + 1;
        while end < blocks && &sample[end * MOE_BLOCK_SIZE..(end + 1) * MOE_BLOCK_SIZE] == block {
            end += 1;
        }
        if end - index > 1 {
            constant_runs += 1;
            constant_run_bytes += (end - index) * MOE_BLOCK_SIZE;
        }
        index = end.max(index + 1);
    }

    MoeProbe {
        len: bytes.len(),
        layout,
        entropy_bits_per_byte: entropy,
        repeated_blocks: repeated.len(),
        repeated_copies: repeated.iter().sum::<usize>() - repeated.len(),
        constant_runs,
        constant_run_bytes,
    }
}

/// Magic of a decrypted `.moe` header.
pub const MOE_MAGIC: [u8; 4] = *b"XMOE";
/// Size of the encrypted file header, and of every entry's fixed prefix.
pub const MOE_HEADER_SIZE: usize = 24;
/// Code page used by the runtime's text path.
pub const MOE_TEXT_CODEPAGE: u16 = 936;
/// Magic of a standalone table file exported by the user.
pub const MOE_TABLE_MAGIC: [u8; 8] = *b"XMOETBL\0";
pub const MOE_TABLE_VERSION: u32 = 1;
const MOE_TABLE_HEADER_LEN: usize = 8 + 5 * 4;

/// The three constant tables of the container cipher. A host supplies these
/// from its own copy of the patch; this crate intentionally ships no table
/// bytes, so supporting the format never redistributes the patch's data.
#[derive(Clone, Debug)]
pub struct MoeTables {
    /// 256-byte substitution table for the file header.
    pub sbox: Vec<u8>,
    /// 16-entry nibble table used by the index stream.
    pub nibble: Vec<u8>,
    /// Key dwords, indexed by `byte_index / 8` within a segment.
    pub keys: Vec<u32>,
}

impl MoeTables {
    pub fn validate(&self) -> Result<(), MoeError> {
        if self.sbox.len() < MOE_HEADER_SIZE {
            return Err(MoeError::Schema("sbox shorter than the 24-byte header"));
        }
        if self.nibble.len() < 16 {
            return Err(MoeError::Schema("nibble table shorter than 16 bytes"));
        }
        if self.keys.is_empty() {
            return Err(MoeError::Schema("no key dwords"));
        }
        Ok(())
    }

    fn checksum(&self) -> u32 {
        let mut sum = 0u32;
        for byte in self.sbox.iter().chain(self.nibble.iter()) {
            sum = sum.wrapping_add(*byte as u32);
        }
        for key in &self.keys {
            for byte in key.to_le_bytes() {
                sum = sum.wrapping_add(byte as u32);
            }
        }
        sum
    }

    /// Serialises the tables into the standalone file format. The file holds
    /// algorithm constants only; the caller decides where to keep it.
    pub fn encode(&self) -> Result<Vec<u8>, MoeError> {
        self.validate()?;
        let capacity = MOE_TABLE_HEADER_LEN
            .saturating_add(self.sbox.len())
            .saturating_add(self.nibble.len())
            .saturating_add(self.keys.len().saturating_mul(4));
        let mut out = Vec::with_capacity(capacity);
        out.extend_from_slice(&MOE_TABLE_MAGIC);
        out.extend_from_slice(&MOE_TABLE_VERSION.to_le_bytes());
        out.extend_from_slice(&(self.sbox.len() as u32).to_le_bytes());
        out.extend_from_slice(&(self.nibble.len() as u32).to_le_bytes());
        out.extend_from_slice(&(self.keys.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.checksum().to_le_bytes());
        out.extend_from_slice(&self.sbox);
        out.extend_from_slice(&self.nibble);
        for key in &self.keys {
            out.extend_from_slice(&key.to_le_bytes());
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, MoeError> {
        if bytes.len() < MOE_TABLE_HEADER_LEN {
            return Err(MoeError::Table("truncated table header"));
        }
        if bytes[..8] != MOE_TABLE_MAGIC[..] {
            return Err(MoeError::Table("bad table magic"));
        }
        let word = |at: usize| {
            u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
        };
        if word(8) != MOE_TABLE_VERSION {
            return Err(MoeError::Table("unsupported table version"));
        }
        let sbox_len = word(12) as usize;
        let nibble_len = word(16) as usize;
        let key_count = word(20) as usize;
        let checksum = word(24);
        let expected = MOE_TABLE_HEADER_LEN
            .saturating_add(sbox_len)
            .saturating_add(nibble_len)
            .saturating_add(key_count.saturating_mul(4));
        if bytes.len() != expected {
            return Err(MoeError::Table("table length mismatch"));
        }
        let mut pos = MOE_TABLE_HEADER_LEN;
        let sbox = bytes[pos..pos + sbox_len].to_vec();
        pos += sbox_len;
        let nibble = bytes[pos..pos + nibble_len].to_vec();
        pos += nibble_len;
        let mut keys = Vec::with_capacity(key_count);
        for _ in 0..key_count {
            keys.push(u32::from_le_bytes([
                bytes[pos],
                bytes[pos + 1],
                bytes[pos + 2],
                bytes[pos + 3],
            ]));
            pos += 4;
        }
        let tables = Self { sbox, nibble, keys };
        tables.validate()?;
        if tables.checksum() != checksum {
            return Err(MoeError::Table("table checksum mismatch"));
        }
        Ok(tables)
    }

    pub fn read(path: &std::path::Path) -> Result<Self, MoeError> {
        let bytes = std::fs::read(path).map_err(|_| MoeError::Table("cannot read table file"))?;
        Self::decode(&bytes)
    }

    pub fn write(&self, path: &std::path::Path) -> Result<(), MoeError> {
        std::fs::write(path, self.encode()?)
            .map_err(|_| MoeError::Table("cannot write table file"))
    }
}

/// Magic of a standalone compiler-constants file exported by the user.
pub const MOE_COMPILER_TABLE_MAGIC: [u8; 8] = *b"XMOECMP\0";
pub const MOE_COMPILER_TABLE_VERSION: u32 = 1;
const MOE_COMPILER_TABLE_HEADER_LEN: usize = 8 + 4 * 4;
/// Length of the hash table used by the record length/key derivation.
pub const MOE_COMPILER_HASH_LEN: usize = 512;
/// Number of constant dwords baked into the generated key-transform stubs.
pub const MOE_COMPILER_STUB_CONSTANTS: usize = 1024;

/// The two constant tables the runtime compiler (`XmoeCompiler.dll`) uses to
/// frame and decrypt the `Sena.bin` text records. Like [`MoeTables`], these
/// are supplied by the host from its own copy of the patch; the crate ships
/// no table bytes.
#[derive(Clone, Debug)]
pub struct MoeCompilerTables {
    /// 512-byte hash table at RVA `0x2E838` (dump offset `0x2D838`). The
    /// four byte lookups over it give `H(v)`: `H(B) ^ A` is a record's payload
    /// length and `H(!B) ^ C` is its lookup key.
    pub hash_table: Vec<u8>,
    /// 1024 dwords at RVA `0x2D838` read by the generated key-transform
    /// stubs as opaque constants.
    pub stub_constants: Vec<u32>,
}

impl MoeCompilerTables {
    pub fn validate(&self) -> Result<(), MoeError> {
        if self.hash_table.len() != MOE_COMPILER_HASH_LEN {
            return Err(MoeError::Schema("compiler hash table must be 512 bytes"));
        }
        if self.stub_constants.len() != MOE_COMPILER_STUB_CONSTANTS {
            return Err(MoeError::Schema("compiler stub constants must be 1024 dwords"));
        }
        Ok(())
    }

    fn checksum(&self) -> u32 {
        let mut sum = 0u32;
        for byte in &self.hash_table {
            sum = sum.wrapping_add(*byte as u32);
        }
        for word in &self.stub_constants {
            for byte in word.to_le_bytes() {
                sum = sum.wrapping_add(byte as u32);
            }
        }
        sum
    }

    pub fn encode(&self) -> Result<Vec<u8>, MoeError> {
        self.validate()?;
        let mut out = Vec::with_capacity(
            MOE_COMPILER_TABLE_HEADER_LEN
                + self.hash_table.len()
                + self.stub_constants.len() * 4,
        );
        out.extend_from_slice(&MOE_COMPILER_TABLE_MAGIC);
        out.extend_from_slice(&MOE_COMPILER_TABLE_VERSION.to_le_bytes());
        out.extend_from_slice(&(self.hash_table.len() as u32).to_le_bytes());
        out.extend_from_slice(&(self.stub_constants.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.checksum().to_le_bytes());
        out.extend_from_slice(&self.hash_table);
        for word in &self.stub_constants {
            out.extend_from_slice(&word.to_le_bytes());
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, MoeError> {
        if bytes.len() < MOE_COMPILER_TABLE_HEADER_LEN {
            return Err(MoeError::Table("truncated compiler table header"));
        }
        if bytes[..8] != MOE_COMPILER_TABLE_MAGIC[..] {
            return Err(MoeError::Table("bad compiler table magic"));
        }
        let word = |at: usize| {
            u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
        };
        if word(8) != MOE_COMPILER_TABLE_VERSION {
            return Err(MoeError::Table("unsupported compiler table version"));
        }
        let hash_len = word(12) as usize;
        let const_count = word(16) as usize;
        let checksum = word(20);
        let expected = MOE_COMPILER_TABLE_HEADER_LEN
            .saturating_add(hash_len)
            .saturating_add(const_count.saturating_mul(4));
        if bytes.len() != expected {
            return Err(MoeError::Table("compiler table length mismatch"));
        }
        let mut pos = MOE_COMPILER_TABLE_HEADER_LEN;
        let hash_table = bytes[pos..pos + hash_len].to_vec();
        pos += hash_len;
        let mut stub_constants = Vec::with_capacity(const_count);
        for _ in 0..const_count {
            stub_constants.push(u32::from_le_bytes([
                bytes[pos],
                bytes[pos + 1],
                bytes[pos + 2],
                bytes[pos + 3],
            ]));
            pos += 4;
        }
        let tables = Self {
            hash_table,
            stub_constants,
        };
        tables.validate()?;
        if tables.checksum() != checksum {
            return Err(MoeError::Table("compiler table checksum mismatch"));
        }
        Ok(tables)
    }

    pub fn read(path: &std::path::Path) -> Result<Self, MoeError> {
        let bytes =
            std::fs::read(path).map_err(|_| MoeError::Table("cannot read compiler table file"))?;
        Self::decode(&bytes)
    }

    pub fn write(&self, path: &std::path::Path) -> Result<(), MoeError> {
        std::fs::write(path, self.encode()?)
            .map_err(|_| MoeError::Table("cannot write compiler table file"))
    }
}

/// The decrypted 24-byte file header. Only the magic, the entry count and the
/// payload length have an established meaning; the last three words are kept
/// opaque until native evidence identifies them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MoeHeader {
    pub magic: [u8; 4],
    pub entry_count: u32,
    /// Length of the payload region counted from the start of the file.
    pub payload_len: u32,
    /// Length of the index region after LZ expansion (V2: 5,903).
    pub index_expanded_len: u32,
    /// Length of the trailing encrypted index region (V2: 3,293).
    /// `file_len - payload_len == index_len` on the V2 container.
    pub index_len: u32,
    /// Remaining header word; meaning not established (V2: 27,227).
    pub reserved: u32,
}

impl MoeHeader {
    pub fn decrypt(bytes: &[u8], tables: &MoeTables) -> Result<Self, MoeError> {
        tables.validate()?;
        if bytes.len() < MOE_HEADER_SIZE {
            return Err(MoeError::TooShort { len: bytes.len() });
        }
        let mut head = [0u8; MOE_HEADER_SIZE];
        for (index, slot) in head.iter_mut().enumerate() {
            *slot = bytes[index] ^ tables.sbox[index];
        }
        if head[..4] != MOE_MAGIC[..] {
            return Err(MoeError::Schema("bad XMOE magic"));
        }
        let word = |at: usize| {
            u32::from_le_bytes([head[at], head[at + 1], head[at + 2], head[at + 3]])
        };
        Ok(Self {
            magic: MOE_MAGIC,
            entry_count: word(4),
            payload_len: word(8),
            index_expanded_len: word(12),
            index_len: word(16),
            reserved: word(20),
        })
    }
}

/// Decrypts the trailing index region. Verified against the V2 container:
/// its key stream starts at index zero, independent of the region's absolute
/// file offset, and yields structural data (NUL-terminated resource names and
/// zero-filled records) rather than high-entropy ciphertext.
pub fn decrypt_index(
    raw: &[u8],
    header: &MoeHeader,
    tables: &MoeTables,
) -> Result<Vec<u8>, MoeError> {
    let len = header.index_len as usize;
    if len == 0 || len > raw.len() {
        return Err(MoeError::Schema("index length out of range"));
    }
    let start = raw.len() - len;
    let mut index = raw[start..].to_vec();
    let cipher = XmoeCipher::new(tables);
    cipher.decrypt_in_place(&mut index, 0)?;
    Ok(index)
}

/// Cipher for the block-aligned index region. The runtime refreshes its key
/// state at segment boundaries; `segment_len` lets a host reproduce that.
/// Resource bodies are LZ-compressed after this layer and are not handled here.
pub struct XmoeCipher<'a> {
    tables: &'a MoeTables,
    /// Zero means one continuous stream (used by the tests and by callers that
    /// already know the index region fits in a single segment).
    pub segment_len: usize,
}

impl<'a> XmoeCipher<'a> {
    pub fn new(tables: &'a MoeTables) -> Self {
        Self { tables, segment_len: 0 }
    }

    fn stream_byte(&self, index: usize) -> u8 {
        let keys = &self.tables.keys;
        let key = keys[(index >> 3) % keys.len()];
        let nibble = ((key >> ((index & 7) * 4)) & 0xF) as usize;
        let high = ((key ^ 0x9896_EEA7) >> ((index & 3) * 8)) as u8;
        self.tables.nibble[nibble] ^ high
    }
}

impl<'a> MoeCipher for XmoeCipher<'a> {
    fn decrypt_in_place(&self, data: &mut [u8], first_block: u64) -> Result<(), MoeError> {
        self.tables.validate()?;
        let base = (first_block as usize).saturating_mul(MOE_BLOCK_SIZE);
        for (offset, byte) in data.iter_mut().enumerate() {
            let position = base + offset;
            let index = if self.segment_len > 0 {
                position % self.segment_len
            } else {
                position
            };
            *byte ^= self.stream_byte(index);
        }
        Ok(())
    }
}

/// One entry in the decrypted index region: a 24-byte fixed prefix followed by
/// a NUL-terminated name. The prefix carries the body length and type, whose
/// field offsets are not yet confirmed, so they are exposed as raw bytes.
#[derive(Clone, Copy, Debug)]
pub struct MoeEntry<'a> {
    pub fixed: &'a [u8],
    pub name: &'a [u8],
    pub body_offset: usize,
}

impl<'a> MoeEntry<'a> {
    /// Dispatch selector used by the runtime's two LZ decoders.
    pub fn kind(&self) -> u8 {
        self.fixed.first().map_or(0, |byte| (*byte >> 5) + 1)
    }
}

/// Reads one entry at `offset`. The caller advances using the length field in
/// `fixed` once its offset is confirmed.
pub fn read_entry<'a>(data: &'a [u8], offset: usize) -> Option<MoeEntry<'a>> {
    if offset + MOE_HEADER_SIZE > data.len() {
        return None;
    }
    let fixed = &data[offset..offset + MOE_HEADER_SIZE];
    let name_start = offset + MOE_HEADER_SIZE;
    let end = data[name_start..].iter().position(|byte| *byte == 0)? + name_start;
    Some(MoeEntry {
        fixed,
        name: &data[name_start..end],
        body_offset: end + 1,
    })
}

/// PJW/ELF hash used by the runtime to index entries by name.
pub fn name_hash(name: &[u8]) -> u32 {
    let mut hash = 0u32;
    for byte in name {
        hash = (hash << 4).wrapping_add(*byte as u32);
        let high = hash & 0xF000_0000;
        if high != 0 {
            hash ^= high >> 24;
        }
        hash &= !high;
    }
    hash
}

fn take(input: &[u8], pos: &mut usize) -> Result<u8, MoeError> {
    let byte = *input.get(*pos).ok_or(MoeError::Lz("truncated body stream"))?;
    *pos += 1;
    Ok(byte)
}

/// Decodes an LZ77/LZSS stream. The first byte carries the decoder variant in
/// its top three bits (`kind = (byte >> 5) + 1`) and the initial control byte
/// in its low five bits; data starts at byte one, and every token is followed
/// by the next control byte.
///
/// - control `< 0x20`: literal run of `control + 1` bytes;
/// - otherwise: `extra = (control >> 5) - 1`, a second byte extends the
///   back-reference distance, and the match length is `extra + 3`. A distance
///   of one repeats the last output byte (RLE).
///
/// Variant 2 extends `extra == 6` through a `0xFF` terminator chain, and a
/// `0xFF` distance byte with `control & 0x1F == 0x1F` switches to a 16-bit
/// big-endian distance biased by `0x1FFF`.
///
/// This framing was verified against the V2 container's trailing index:
/// 3,293 encrypted bytes expand to exactly 5,903 bytes, matching the header.
/// Resource bodies have an additional layer and are not decoded here.
pub fn lz_decode(input: &[u8], expected_len: usize) -> Result<Vec<u8>, MoeError> {
    let first = *input.first().ok_or(MoeError::Lz("empty body stream"))?;
    let kind = (first >> 5) + 1;
    if kind != 1 && kind != 2 {
        return Err(MoeError::Lz("unsupported body codec"));
    }
    let mut control = first & 0x1F;
    let mut pos = 1usize;
    let mut out: Vec<u8> = Vec::with_capacity(expected_len);

    while pos < input.len() && out.len() < expected_len {
        if control < 0x20 {
            let count = control as usize + 1;
            if out.len() + count > expected_len || pos + count > input.len() {
                return Err(MoeError::Lz("literal run exceeds output or input"));
            }
            out.extend_from_slice(&input[pos..pos + count]);
            pos += count;
        } else {
            let mut extra = (control >> 5) as usize - 1;
            if extra == 6 {
                if kind == 1 {
                    extra = take(input, &mut pos)? as usize + 6;
                } else {
                    extra = 6;
                    loop {
                        let byte = take(input, &mut pos)?;
                        extra += byte as usize;
                        if byte != 0xFF {
                            break;
                        }
                    }
                }
            }

            let low = take(input, &mut pos)?;
            let mut distance = ((control & 0x1F) as usize) << 8 | low as usize;
            distance += 1;
            if kind == 2 && low == 0xFF && (control & 0x1F) == 0x1F {
                let high = take(input, &mut pos)? as usize;
                let low2 = take(input, &mut pos)? as usize;
                distance = (high << 8 | low2) + 0x1FFF + 1;
            }

            let total = extra + 3;
            if out.len() + total > expected_len {
                return Err(MoeError::Lz("match exceeds expected output length"));
            }
            if distance == 1 {
                let byte = *out.last().ok_or(MoeError::Lz("RLE without history"))?;
                out.resize(out.len() + total, byte);
            } else {
                if distance > out.len() {
                    return Err(MoeError::Lz("back-reference before output start"));
                }
                for _ in 0..total {
                    let byte = out[out.len() - distance];
                    out.push(byte);
                }
            }
        }
        if pos < input.len() {
            control = take(input, &mut pos)?;
        } else {
            break;
        }
    }
    Ok(out)
}

/// Decrypts an LZ4 block-format stream, as produced by the compiler path for
/// `Sena.bin`.
///
/// The routine at `koikake_chs.dll` RVA `0x4030` is a standard LZ4 block
/// decoder: a token byte holds a literal length in its high nibble and a match
/// length in its low nibble (both extended by `0xFF` chains when the nibble is
/// 15), literals are followed by a 16-bit little-endian back-reference offset
/// and a match length of `nibble + 4`. The output must reach `expected_len`
/// exactly; the `Sena.bin` record's `unpacked_size` gives that bound.
pub fn lz4_decode(input: &[u8], expected_len: usize) -> Result<Vec<u8>, MoeError> {
    let mut out: Vec<u8> = Vec::with_capacity(expected_len);
    let mut pos = 0usize;
    while pos < input.len() {
        let token = input[pos];
        pos += 1;
        let mut literals = (token >> 4) as usize;
        if literals == 15 {
            loop {
                let byte = take(input, &mut pos)?;
                literals = literals
                    .checked_add(byte as usize)
                    .ok_or(MoeError::Lz("LZ4 literal length overflow"))?;
                if byte != 0xFF {
                    break;
                }
            }
        }
        if pos + literals > input.len() {
            return Err(MoeError::Lz("LZ4 literal run truncated"));
        }
        if out.len() + literals > expected_len {
            return Err(MoeError::Lz("LZ4 literal run exceeds expected length"));
        }
        out.extend_from_slice(&input[pos..pos + literals]);
        pos += literals;
        if pos == input.len() {
            break;
        }
        if pos + 2 > input.len() {
            return Err(MoeError::Lz("LZ4 offset truncated"));
        }
        let offset = u16::from_le_bytes([input[pos], input[pos + 1]]) as usize;
        pos += 2;
        let mut match_len = (token & 0x0F) as usize + 4;
        if (token & 0x0F) == 15 {
            loop {
                let byte = take(input, &mut pos)?;
                match_len = match_len
                    .checked_add(byte as usize)
                    .ok_or(MoeError::Lz("LZ4 match length overflow"))?;
                if byte != 0xFF {
                    break;
                }
            }
        }
        if offset == 0 || offset > out.len() {
            return Err(MoeError::Lz("LZ4 offset outside output"));
        }
        if out.len() + match_len > expected_len {
            return Err(MoeError::Lz("LZ4 match exceeds expected length"));
        }
        for _ in 0..match_len {
            let byte = out[out.len() - offset];
            out.push(byte);
        }
    }
    if out.len() != expected_len {
        return Err(MoeError::Lz("LZ4 expansion length mismatch"));
    }
    Ok(out)
}

/// Decrypts a packed resource body in place.
///
/// The index cipher only protects the header and the trailing index; bodies
/// use this separate self-synchronising stream cipher. Every eight bytes are
/// transformed with two rolling 32-bit states, each seeded from the record's
/// seed word and the packed length. Verified byte for byte against two live
/// Frida captures of the running patch.
///
/// Only whole eight-byte groups are transformed (`packed_size / 8` of them),
/// so a trailing 1..7 bytes stay untouched, as in the native loop.
///
/// Every resource body uses this layer. Image bodies are then bitmaps; the
/// `Sena.bin` text resource (`unpacked_size < packed_size`) is an LZ4 block
/// stream (see [`lz4_decode`]) that expands to the compiler's record list.
pub fn decrypt_resource_body(body: &mut [u8], packed_size: u32, seed_word: u32) {
    const STATE: u32 = 0xA73C_5F9D;
    const STEP: u32 = 0x31DB_0ADD;
    const SEED_XOR: u32 = 0xFEC9_753E;

    let seed = seed_word.wrapping_add(packed_size) ^ SEED_XOR;
    let mut left = STATE;
    let mut right = STATE;
    let mut prev_left = seed;
    let mut prev_right = seed;
    for chunk in body.chunks_exact_mut(8) {
        left = left.wrapping_sub(STEP) ^ prev_left;
        right = right.wrapping_sub(STEP) ^ prev_right;
        let cipher_left = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        let cipher_right = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
        let plain_left = left ^ cipher_left;
        let plain_right = right ^ cipher_right;
        chunk[..4].copy_from_slice(&plain_left.to_le_bytes());
        chunk[4..8].copy_from_slice(&plain_right.to_le_bytes());
        prev_left = plain_left;
        prev_right = plain_right;
    }
}

/// One resource described by the expanded index. Field names follow the
/// correlations verified on the V2 container: 141/141 name lengths match,
/// and 140/140 packed sizes equal the gap to the next record's offset.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MoeResource {
    pub name: String,
    /// Expanded (uncompressed) size.
    pub unpacked_size: u32,
    /// Size of the stored, packed bytes.
    pub packed_size: u32,
    /// Constant 1 on the V2 container; treated as a type/flag word.
    pub flags: u32,
    /// Absolute offset of the packed bytes in the container.
    pub offset: u32,
    /// Per-resource decode seed. Combined with `packed_size` it initialises
    /// the body cipher; verified against two live runtime captures.
    pub seed: u32,
}

/// Walks `24-byte prefix + NUL-terminated name` records in an expanded index.
pub fn parse_index_records(index: &[u8], count: u32) -> Result<Vec<MoeResource>, MoeError> {
    let mut out = Vec::with_capacity(count as usize);
    let mut offset = 0usize;
    for _ in 0..count {
        if offset + MOE_HEADER_SIZE > index.len() {
            return Err(MoeError::Schema("index record prefix truncated"));
        }
        let word = |at: usize| {
            u32::from_le_bytes([index[at], index[at + 1], index[at + 2], index[at + 3]])
        };
        let base = offset;
        let name_len = word(base + 20) as usize;
        let name_start = offset + MOE_HEADER_SIZE;
        let name_end = name_start.saturating_add(name_len);
        if name_end >= index.len() || index[name_end] != 0 {
            return Err(MoeError::Schema("index record name missing NUL"));
        }
        out.push(MoeResource {
            name: String::from_utf8_lossy(&index[name_start..name_end]).into_owned(),
            unpacked_size: word(base),
            packed_size: word(base + 4),
            flags: word(base + 8),
            offset: word(base + 12),
            seed: word(base + 16),
        });
        offset = name_end + 1;
    }
    Ok(out)
}

/// A container header plus its fully expanded resource index.
#[derive(Clone, Debug)]
pub struct MoeIndex {
    pub header: MoeHeader,
    pub resources: Vec<MoeResource>,
}

impl MoeIndex {
    /// Decrypts the header, decrypts and LZ-expands the trailing index, then
    /// parses its records. Verified end to end against the V2 container.
    pub fn open(raw: &[u8], tables: &MoeTables) -> Result<Self, MoeError> {
        let header = MoeHeader::decrypt(raw, tables)?;
        let encrypted_index = decrypt_index(raw, &header, tables)?;
        let expanded = lz_decode(&encrypted_index, header.index_expanded_len as usize)?;
        if expanded.len() != header.index_expanded_len as usize {
            return Err(MoeError::Lz("index expansion length mismatch"));
        }
        let resources = parse_index_records(&expanded, header.entry_count)?;
        Ok(Self { header, resources })
    }
}

// ---------------------------------------------------------------------------
// Sena.bin text table: record framing, key transform and payload keystream
// ---------------------------------------------------------------------------

/// LCG parameters used by the native stub generator (`rand()` from the MSVC
/// runtime): `state = state * A + C`.
const KEYGEN_LCG_A: u32 = 0x41C6_4E6D;
const KEYGEN_LCG_C: u32 = 0x3039;
/// Preferred-base address of the constant table baked into the generated
/// stubs. Only the bytes of the generated code depend on it; the interpreter
/// treats it as an opaque base for the constant-table loads.
const KEYGEN_TABLE_ADDR: u32 = 0x6684_D838;
const KEYGEN_STUB_CAPACITY: usize = 0x80;

struct StubGen {
    buf: [u8; KEYGEN_STUB_CAPACITY],
    cur: usize,
    state: u32,
    table_addr: u32,
}

impl StubGen {
    fn new() -> Self {
        Self {
            buf: [0u8; KEYGEN_STUB_CAPACITY],
            cur: 0,
            state: 0,
            table_addr: KEYGEN_TABLE_ADDR,
        }
    }

    fn step(&mut self) -> (u32, u32) {
        let old = self.state;
        let new = old.wrapping_mul(KEYGEN_LCG_A).wrapping_add(KEYGEN_LCG_C);
        self.state = new;
        (old, new)
    }

    fn bit(&mut self) -> bool {
        let (old, new) = self.step();
        (((old >> 16) ^ new) & 1) != 0
    }

    fn idx6(&mut self) -> usize {
        let (old, new) = self.step();
        (((old >> 16) ^ (old << 16) ^ new) % 6) as usize
    }

    fn idx8(&mut self) -> usize {
        let (old, new) = self.step();
        (((old >> 16) ^ new) & 7) as usize
    }

    fn idx3(&mut self) -> usize {
        let (old, new) = self.step();
        (((old >> 16) ^ (old << 16) ^ new) % 3) as usize
    }

    fn rnd32(&mut self) -> u32 {
        let (old, new) = self.step();
        (old >> 16) ^ (old << 16) ^ new
    }

    /// Mirrors the native emitter: room is checked before any byte is written.
    fn emit(&mut self, data: &[u8]) -> bool {
        if self.cur + data.len() > KEYGEN_STUB_CAPACITY {
            return false;
        }
        self.buf[self.cur..self.cur + data.len()].copy_from_slice(data);
        self.cur += data.len();
        true
    }

    /// Leaf expression (`0x88b0`).
    fn leaf(&mut self) -> bool {
        match self.idx3() {
            0 => {
                if !self.emit(&[0xBE]) {
                    return false;
                }
                if !self.emit(&self.table_addr.to_le_bytes()) {
                    return false;
                }
                if !self.emit(&[0x8B, 0x86]) {
                    return false;
                }
                let (old, new) = self.step();
                let disp = ((new << 2) ^ (old >> 14)) & 0xFFC;
                self.emit(&disp.to_le_bytes())
            }
            1 => {
                if !self.emit(&[0xB8]) {
                    return false;
                }
                let imm = self.rnd32();
                self.emit(&imm.to_le_bytes())
            }
            _ => self.emit(&[0x8B, 0xC7]),
        }
    }

    /// Binary expression node (`0x8290`): `push ebx; A; mov ebx,eax; B; op; pop ebx`.
    fn gen_8290(&mut self, depth: usize) -> bool {
        if depth == 1 {
            return self.leaf();
        }
        if !self.emit(&[0x53]) {
            return false;
        }
        let ok = if self.bit() {
            self.gen_8290(depth - 1)
        } else {
            self.gen_8500(depth - 1)
        };
        if !ok {
            return false;
        }
        if !self.emit(&[0x89, 0xC3]) {
            return false;
        }
        let ok = if self.bit() {
            self.gen_8290(depth - 1)
        } else {
            self.gen_8500(depth - 1)
        };
        if !ok {
            return false;
        }
        const BLOCKS: [&[u8]; 6] = [
            &[0x01, 0xD8],
            &[0xF7, 0xD8, 0x01, 0xD8],
            &[0x0F, 0xAF, 0xC3],
            &[0x51, 0x89, 0xD9, 0x83, 0xE1, 0x0F, 0xD3, 0xE8, 0x59],
            &[0x51, 0x89, 0xD9, 0x83, 0xE1, 0x0F, 0xD3, 0xE0, 0x59],
            &[0x29, 0xD8],
        ];
        let block = BLOCKS[self.idx6()];
        if !self.emit(block) {
            return false;
        }
        self.emit(&[0x5B])
    }

    /// Unary expression node (`0x8500`).
    fn gen_8500(&mut self, depth: usize) -> bool {
        if depth == 1 {
            return self.leaf();
        }
        let ok = if self.bit() {
            self.gen_8290(depth - 1)
        } else {
            self.gen_8500(depth - 1)
        };
        if !ok {
            return false;
        }
        match self.idx8() {
            0 => {
                let op = if self.bit() { 0x05 } else { 0x2D };
                if !self.emit(&[op]) {
                    return false;
                }
                let imm = self.rnd32();
                self.emit(&imm.to_le_bytes())
            }
            1 => self.emit(&[0xF7, 0xD8]),
            2 => self.emit(&[0x40]),
            3 => {
                if !self.emit(&[0x35]) {
                    return false;
                }
                let imm = self.rnd32();
                self.emit(&imm.to_le_bytes())
            }
            4 => self.emit(&[0x48]),
            5 => self.emit(&[0xF7, 0xD0]),
            6 => self.emit(&[
                0x53, 0x89, 0xC3, 0x81, 0xE3, 0xAA, 0xAA, 0xAA, 0xAA, 0x25, 0x55, 0x55, 0x55,
                0x55, 0xD1, 0xEB, 0xD1, 0xE0, 0x09, 0xD8, 0x5B,
            ]),
            _ => {
                let mut block = Vec::with_capacity(13);
                block.push(0xBE);
                block.extend_from_slice(&self.table_addr.to_le_bytes());
                block.push(0x25);
                block.extend_from_slice(&0x3FFu32.to_le_bytes());
                block.extend_from_slice(&[0x8B, 0x04, 0x86]);
                self.emit(&block)
            }
        }
    }

    /// Generates the stub for slot `idx` (`0x8a10`): try depth 5, shrink on
    /// overflow, keeping the same LCG stream across retries.
    fn gen_stub(&mut self, idx: u32) -> Option<Vec<u8>> {
        self.state = idx;
        let mut depth = 5usize;
        loop {
            self.cur = 0;
            let mut ok = self.emit(&[0x57, 0x56, 0x53, 0x51, 0x52, 0x8B, 0xF9, 0x8B, 0xC0]);
            if ok {
                ok = self.gen_8290(depth);
            }
            if ok {
                ok = self.emit(&[0x5A, 0x59, 0x5B, 0x5E, 0x5F]);
            }
            if ok && self.emit(&[0xC3]) {
                return Some(self.buf[..self.cur].to_vec());
            }
            depth = depth.checked_sub(1)?;
            if depth == 0 {
                return None;
            }
        }
    }
}

/// Generates the 512 key-transform stubs exactly like the native generator.
pub fn generate_key_stubs(compiler: &MoeCompilerTables) -> Result<Vec<Vec<u8>>, MoeError> {
    compiler.validate()?;
    let mut gen = StubGen::new();
    let mut stubs = Vec::with_capacity(512);
    for idx in 0..512u32 {
        let stub = gen
            .gen_stub(idx)
            .ok_or(MoeError::Schema("key stub generation failed"))?;
        stubs.push(stub);
    }
    Ok(stubs)
}

/// Interprets one generated stub with the given `ecx` argument.
pub fn run_key_stub(
    code: &[u8],
    arg: u32,
    constants: &[u32],
) -> Result<u32, MoeError> {
    let bad = || MoeError::Schema("malformed key stub");
    let mut eax = 0u32;
    let mut ebx = 0u32;
    let mut ecx = arg;
    let mut edx = 0u32;
    let mut esi = 0u32;
    let mut edi = 0u32;
    let mut stack: Vec<u32> = Vec::new();
    let mut pc = 0usize;
    let word = |code: &[u8], at: usize| -> Result<u32, MoeError> {
        let bytes = code.get(at..at + 4).ok_or_else(bad)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    };
    while pc < code.len() {
        let op = code[pc];
        match op {
            0x57 => {
                stack.push(edi);
                pc += 1;
            }
            0x56 => {
                stack.push(esi);
                pc += 1;
            }
            0x53 => {
                stack.push(ebx);
                pc += 1;
            }
            0x51 => {
                stack.push(ecx);
                pc += 1;
            }
            0x52 => {
                stack.push(edx);
                pc += 1;
            }
            0x5F => {
                edi = stack.pop().ok_or_else(bad)?;
                pc += 1;
            }
            0x5E => {
                esi = stack.pop().ok_or_else(bad)?;
                pc += 1;
            }
            0x5B => {
                ebx = stack.pop().ok_or_else(bad)?;
                pc += 1;
            }
            0x59 => {
                ecx = stack.pop().ok_or_else(bad)?;
                pc += 1;
            }
            0x5A => {
                edx = stack.pop().ok_or_else(bad)?;
                pc += 1;
            }
            0xC3 => return Ok(eax),
            0x8B => {
                let next = *code.get(pc + 1).ok_or_else(bad)?;
                match next {
                    0xF9 => {
                        edi = ecx;
                        pc += 2;
                    }
                    0xC0 => {
                        // mov eax, eax (no-op)
                        pc += 2;
                    }
                    0xC7 => {
                        eax = edi;
                        pc += 2;
                    }
                    0x86 => {
                        let disp = word(code, pc + 2)? as usize;
                        if disp % 4 != 0 || disp >= 4096 {
                            return Err(bad());
                        }
                        eax = *constants.get(disp / 4).ok_or_else(bad)?;
                        pc += 6;
                    }
                    0x04 => {
                        if *code.get(pc + 2).ok_or_else(bad)? != 0x86 {
                            return Err(bad());
                        }
                        eax = *constants.get((eax & 0x3FF) as usize).ok_or_else(bad)?;
                        pc += 3;
                    }
                    _ => return Err(bad()),
                }
            }
            0x89 => {
                let next = *code.get(pc + 1).ok_or_else(bad)?;
                match next {
                    0xC3 => {
                        ebx = eax;
                        pc += 2;
                    }
                    0xD9 => {
                        ecx = ebx;
                        pc += 2;
                    }
                    _ => return Err(bad()),
                }
            }
            0x83 => {
                if *code.get(pc + 1).ok_or_else(bad)? != 0xE1 {
                    return Err(bad());
                }
                ecx &= *code.get(pc + 2).ok_or_else(bad)? as u32;
                pc += 3;
            }
            0xD3 => {
                let next = *code.get(pc + 1).ok_or_else(bad)?;
                let shift = ecx & 31;
                match next {
                    0xE0 => eax = eax.wrapping_shl(shift),
                    0xE8 => eax = eax.wrapping_shr(shift),
                    _ => return Err(bad()),
                }
                pc += 2;
            }
            0x0F => {
                if code.get(pc + 1..pc + 3) != Some(&[0xAF, 0xC3][..]) {
                    return Err(bad());
                }
                eax = eax.wrapping_mul(ebx);
                pc += 3;
            }
            0xF7 => {
                let next = *code.get(pc + 1).ok_or_else(bad)?;
                match next {
                    0xD8 => eax = eax.wrapping_neg(),
                    0xD0 => eax = !eax,
                    _ => return Err(bad()),
                }
                pc += 2;
            }
            0x01 => {
                if *code.get(pc + 1).ok_or_else(bad)? != 0xD8 {
                    return Err(bad());
                }
                eax = eax.wrapping_add(ebx);
                pc += 2;
            }
            0x29 => {
                if *code.get(pc + 1).ok_or_else(bad)? != 0xD8 {
                    return Err(bad());
                }
                eax = eax.wrapping_sub(ebx);
                pc += 2;
            }
            0x40 => {
                eax = eax.wrapping_add(1);
                pc += 1;
            }
            0x48 => {
                eax = eax.wrapping_sub(1);
                pc += 1;
            }
            0xBE => {
                esi = word(code, pc + 1)?;
                pc += 5;
            }
            0xB8 => {
                eax = word(code, pc + 1)?;
                pc += 5;
            }
            0x35 => {
                eax ^= word(code, pc + 1)?;
                pc += 5;
            }
            0x05 => {
                eax = eax.wrapping_add(word(code, pc + 1)?);
                pc += 5;
            }
            0x2D => {
                eax = eax.wrapping_sub(word(code, pc + 1)?);
                pc += 5;
            }
            0x25 => {
                eax &= word(code, pc + 1)?;
                pc += 5;
            }
            0x81 => {
                if *code.get(pc + 1).ok_or_else(bad)? != 0xE3 {
                    return Err(bad());
                }
                ebx &= word(code, pc + 2)?;
                pc += 6;
            }
            0xD1 => {
                let next = *code.get(pc + 1).ok_or_else(bad)?;
                match next {
                    0xEB => ebx >>= 1,
                    0xE0 => eax = eax.wrapping_shl(1),
                    _ => return Err(bad()),
                }
                pc += 2;
            }
            0x09 => {
                if *code.get(pc + 1).ok_or_else(bad)? != 0xD8 {
                    return Err(bad());
                }
                eax |= ebx;
                pc += 2;
            }
            _ => return Err(bad()),
        }
    }
    Err(bad())
}

// ---- modified BLAKE2b keystream (XmoeCompiler RVA 0x1530) ----

const BLAKE2B_IV: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

const BLAKE2B_SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

fn blake2b_g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

fn blake2b_compress(
    h: &[u64; 8],
    block: &[u8; 128],
    t0: u64,
    t1: u64,
    f0: u64,
    f1: u64,
) -> [u64; 8] {
    let mut m = [0u64; 16];
    for (i, word) in m.iter_mut().enumerate() {
        let bytes = &block[i * 8..i * 8 + 8];
        *word = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
    }
    let mut v = [0u64; 16];
    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&BLAKE2B_IV);
    v[12] ^= t0;
    v[13] ^= t1;
    v[14] ^= f0;
    v[15] ^= f1;
    for round in 0..12 {
        let s = &BLAKE2B_SIGMA[round % 10];
        blake2b_g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        blake2b_g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        blake2b_g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        blake2b_g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        blake2b_g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        blake2b_g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        blake2b_g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        blake2b_g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    let mut out = [0u64; 8];
    for i in 0..8 {
        out[i] = h[i] ^ v[i] ^ v[i + 8];
    }
    out
}

fn blake2b_state(param: [u64; 8]) -> [u64; 8] {
    let mut h = BLAKE2B_IV;
    for i in 0..8 {
        h[i] ^= param[i];
    }
    h
}

fn write_digest(dst: &mut [u8], digest: &[u64; 8]) {
    for (i, word) in digest.iter().enumerate() {
        dst[i * 8..i * 8 + 8].copy_from_slice(&word.to_le_bytes());
    }
}

/// Precomputed state for the `Sena.bin` text cipher: the 512 generated
/// key-transform stubs, the hash table and the constant BLAKE2b digests.
pub struct MoeTextCrypto {
    stubs: Vec<Vec<u8>>,
    constants: Vec<u32>,
    hash_table: Vec<u8>,
    slot0_state: [u64; 8],
    outer_state: [u64; 8],
    empty_digests: [[u64; 8]; 3],
}

impl MoeTextCrypto {
    pub fn new(compiler: &MoeCompilerTables) -> Result<Self, MoeError> {
        compiler.validate()?;
        let stubs = generate_key_stubs(compiler)?;
        let slot0_state = blake2b_state([0x204_0040, 0, 0x4000, 0, 0, 0, 0, 0]);
        let outer_state = blake2b_state([0x204_0040, 0, 0x4001, 0, 0, 0, 0, 0]);
        let mut empty_digests = [[0u64; 8]; 3];
        for (index, digest) in empty_digests.iter_mut().enumerate() {
            let slot = (index + 1) as u64;
            let state = blake2b_state([0x204_0040, slot, 0x4000, 0, 0, 0, 0, 0]);
            let f1 = if slot == 3 { u64::MAX } else { 0 };
            *digest = blake2b_compress(&state, &[0u8; 128], 0, 0, u64::MAX, f1);
        }
        Ok(Self {
            stubs,
            constants: compiler.stub_constants.clone(),
            hash_table: compiler.hash_table.clone(),
            slot0_state,
            outer_state,
            empty_digests,
        })
    }

    /// The four-lookup hash `H(v)` over the 512-byte compiler table.
    pub fn hash_word(&self, value: u32) -> u32 {
        let table = &self.hash_table;
        let b0 = table[(value & 0xFF) as usize] as u32;
        let b1 = table[(((value >> 3) << 2) & 0x1FF) as usize] as u32;
        let b2 = table[((value.wrapping_mul(6) ^ 0xFFFF_FF42) & 0x1FF) as usize] as u32;
        let b3 = table[(value & 0x1FF) as usize] as u32;
        b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)
    }

    /// Runs the two-stub key transform (`0x81e0`): returns `(k1, k2)` where
    /// `k1` is the value written back through the key pointer (with its
    /// zero-low-byte fix) and `k2` is the return value (with its high/low
    /// word equality fix).
    pub fn key_pair(&self, key: u32) -> Result<(u32, u32), MoeError> {
        let idx = (key & 0x1FF) as usize;
        let stub = self.stubs.get(idx).ok_or(MoeError::Schema("key stub missing"))?;
        let mut k1 = run_key_stub(stub, key >> 7, &self.constants)?;
        if k1 & 0xFF == 0 {
            k1 = k1.wrapping_add(1);
        }
        let mut k2 = run_key_stub(stub, !(key >> 7), &self.constants)?;
        let hi = k2 >> 16;
        let lo = k2 & 0xFFFF;
        if hi == lo {
            k2 = (hi << 16) | ((lo + 1) & 0xFFFF);
        }
        Ok((k1, k2))
    }

    /// The 64-byte keystream block for `(k1, id)`.
    pub fn keystream(&self, k1: u32, ident: u32) -> [u8; 64] {
        let mut block0 = [0u8; 128];
        block0[..4].copy_from_slice(&k1.to_le_bytes());
        block0[4..8].copy_from_slice(&ident.to_le_bytes());
        let h0 = blake2b_compress(&self.slot0_state, &block0, 8, 0, u64::MAX, 0);

        let mut b1 = [0u8; 128];
        write_digest(&mut b1[..64], &h0);
        write_digest(&mut b1[64..], &self.empty_digests[0]);
        let ho = blake2b_compress(&self.outer_state, &b1, 0x80, 0, 0, 0);

        let mut b2 = [0u8; 128];
        write_digest(&mut b2[..64], &self.empty_digests[1]);
        write_digest(&mut b2[64..], &self.empty_digests[2]);
        let ho = blake2b_compress(&ho, &b2, 0x100, 0, u64::MAX, u64::MAX);

        let mut out = [0u8; 64];
        write_digest(&mut out, &ho);
        out
    }

    /// Decrypts (or re-encrypts: every step is XOR) a record payload in place.
    pub fn decrypt_payload(&self, payload: &mut [u8], key: u32, ident: u32) -> Result<(), MoeError> {
        let (k1, k2) = self.key_pair(key)?;
        let ks = self.keystream(k1, ident);
        let c = (k1 & 0xFF) as u8;
        for (i, byte) in payload.iter_mut().enumerate() {
            *byte ^= c ^ ks[i & 63];
        }
        let idx1 = (k2 & 0xFFFF) as usize;
        if idx1 < payload.len() {
            payload[idx1] ^= ((k1 >> 16) & 0xFF) as u8;
        }
        let idx2 = (k2 >> 16) as usize;
        if idx2 < payload.len() {
            payload[idx2] ^= ((k1 >> 8) & 0xFF) as u8;
        }
        Ok(())
    }
}

/// Decoded `Sena.bin` text table: lookup key (the runtime text id) to GBK text.
#[derive(Clone, Debug, Default)]
pub struct MoeSenaTable {
    entries: HashMap<u32, String>,
}

impl MoeSenaTable {
    /// Decodes `Sena.bin` from a `.moe` container end to end: index lookup,
    /// body cipher, LZ4 expansion, record framing and payload decryption.
    pub fn open(
        raw: &[u8],
        tables: &MoeTables,
        compiler: &MoeCompilerTables,
    ) -> Result<Self, MoeError> {
        let index = MoeIndex::open(raw, tables)?;
        let resource = index
            .resources
            .iter()
            .find(|resource| resource.name == "Sena.bin")
            .ok_or(MoeError::Schema("Sena.bin resource missing"))?;
        let start = resource.offset as usize;
        let end = start
            .checked_add(resource.packed_size as usize)
            .filter(|end| *end <= raw.len())
            .ok_or(MoeError::Schema("Sena.bin body out of range"))?;
        let mut body = raw[start..end].to_vec();
        decrypt_resource_body(&mut body, resource.packed_size, resource.seed);
        let plain = lz4_decode(&body, resource.unpacked_size as usize)?;
        Self::parse(&plain, compiler)
    }

    /// Parses the expanded compiler input: a 4-byte header followed by
    /// records `[A, B, C, payload]`, with `len = H(B) ^ A` and key
    /// `C ^ H(!B)`.
    pub fn parse(plain: &[u8], compiler: &MoeCompilerTables) -> Result<Self, MoeError> {
        let crypto = MoeTextCrypto::new(compiler)?;
        if plain.len() < 4 {
            return Err(MoeError::Schema("Sena.bin input shorter than its header"));
        }
        let mut entries = HashMap::new();
        let mut pos = 4usize;
        while pos < plain.len() {
            if pos + 12 > plain.len() {
                return Err(MoeError::Schema("Sena.bin record header truncated"));
            }
            let word = |at: usize| {
                u32::from_le_bytes([plain[at], plain[at + 1], plain[at + 2], plain[at + 3]])
            };
            let a = word(pos);
            let b = word(pos + 4);
            let c = word(pos + 8);
            let len = (crypto.hash_word(b) ^ a) as usize;
            let payload_start = pos + 12;
            let payload_end = payload_start
                .checked_add(len)
                .filter(|end| *end <= plain.len())
                .ok_or(MoeError::Schema("Sena.bin payload exceeds input"))?;
            let key = c ^ crypto.hash_word(!b);
            let mut payload = plain[payload_start..payload_end].to_vec();
            crypto.decrypt_payload(&mut payload, b, key)?;
            if let Ok(text) = Nls::Gbk.decode(&payload) {
                entries.insert(key, text);
            }
            pos = payload_end;
        }
        Ok(Self { entries })
    }

    pub fn lookup(&self, id: u32) -> Option<&str> {
        self.entries.get(&id).map(String::as_str)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a variant-1 stream made only of literal runs.
    fn literal_lz(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut pos = 0usize;
        while pos < data.len() {
            let count = (data.len() - pos).min(32);
            out.push((count - 1) as u8);
            out.extend_from_slice(&data[pos..pos + count]);
            pos += count;
        }
        out
    }

    /// Test-only toy cipher. It is deliberately unrelated to any shipped
    /// container and exists only to exercise the container boundary.
    struct XorCipher(u8);

    impl MoeCipher for XorCipher {
        fn decrypt_in_place(&self, data: &mut [u8], _first_block: u64) -> Result<(), MoeError> {
            for byte in data.iter_mut() {
                *byte ^= self.0;
            }
            Ok(())
        }
    }

    struct RefusingCipher;

    impl MoeCipher for RefusingCipher {
        fn decrypt_in_place(&self, _: &mut [u8], _: u64) -> Result<(), MoeError> {
            Err(MoeError::Cipher("no key configured"))
        }
    }

    fn schema() -> MoeSchema {
        MoeSchema {
            header_len: 0,
            record_size: 32,
            key_offset: 0,
            key_len: 8,
            text_offset: 8,
            text_len: 16,
            nls: Nls::Utf8,
        }
    }

    fn encrypted_container() -> Vec<u8> {
        let mut plain = vec![0u8; 64];
        plain[..4].copy_from_slice(b"key1");
        plain[8..15].copy_from_slice(b"first  ");
        plain[32..36].copy_from_slice(b"key2");
        plain[40..46].copy_from_slice(b"second");
        plain.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]);
        plain.iter_mut().take(64).for_each(|b| *b ^= 0x5A);
        plain
    }

    #[test]
    fn layout_keeps_the_unaligned_trailer() {
        let layout = MoeLayout::of(68);
        assert_eq!(layout.block_size, 16);
        assert_eq!(layout.payload_len, 64);
        assert_eq!(layout.trailer_len, 4);
    }

    #[test]
    fn open_decrypts_payload_and_preserves_trailer() {
        let bytes = encrypted_container();
        let archive = MoeArchive::open(&bytes, &XorCipher(0x5A)).unwrap();
        assert_eq!(archive.trailer(), &[0xAA, 0xBB, 0xCC, 0xDD][..]);
        assert_eq!(&archive.payload()[..4], &b"key1"[..]);
        assert_eq!(archive.layout().payload_len, 64);
    }

    #[test]
    fn a_declined_cipher_is_reported_before_any_parse() {
        let err = MoeArchive::open(&encrypted_container(), &RefusingCipher).unwrap_err();
        assert_eq!(err, MoeError::Cipher("no key configured"));
    }

    #[test]
    fn records_and_lookup_read_fixed_stride_records() {
        let archive = MoeArchive::open(&encrypted_container(), &XorCipher(0x5A)).unwrap();
        let records = archive.records(&schema()).unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].key, "key1");
        assert_eq!(records[0].text, "first  ");
        let table = archive.text_table(&schema()).unwrap();
        assert_eq!(table.len(), 2);
        assert_eq!(table.lookup("key2"), Some("second"));
        assert_eq!(table.lookup("missing"), None);
    }

    #[test]
    fn probe_detects_ecb_style_padding_runs() {
        let mut bytes = vec![0u8; 16 * 12];
        for i in 0..8 {
            bytes[i * 16..(i + 1) * 16].copy_from_slice(&[0x11; 16]);
        }
        for i in 8..12 {
            bytes[i * 16..(i + 1) * 16].copy_from_slice(&[(i as u8); 16]);
        }
        let report = probe(&bytes);
        assert_eq!(report.layout.payload_len, 16 * 12);
        assert_eq!(report.repeated_blocks, 1);
        assert_eq!(report.constant_runs, 1);
        assert_eq!(report.constant_run_bytes, 8 * 16);
    }

    #[test]
    fn short_input_is_rejected() {
        assert_eq!(
            MoeArchive::open(&[0u8; 4], &XorCipher(0)).unwrap_err(),
            MoeError::TooShort { len: 4 }
        );
    }

    /// Synthetic tables. No byte here comes from a shipped patch.
    fn test_tables() -> MoeTables {
        MoeTables {
            sbox: (0..=255u8).collect(),
            nibble: (0..16u8).collect(),
            keys: vec![0x1122_3344, 0x5566_7788],
        }
    }

    #[test]
    fn xmoe_header_decrypts_and_checks_magic() {
        let tables = test_tables();
        let mut plain = [0u8; MOE_HEADER_SIZE];
        plain[..4].copy_from_slice(&MOE_MAGIC);
        plain[4..8].copy_from_slice(&141u32.to_le_bytes());
        plain[8..12].copy_from_slice(&38_689_815u32.to_le_bytes());
        let encrypted: Vec<u8> = plain
            .iter()
            .enumerate()
            .map(|(index, byte)| byte ^ tables.sbox[index])
            .collect();
        let header = MoeHeader::decrypt(&encrypted, &tables).unwrap();
        assert_eq!(header.magic, MOE_MAGIC);
        assert_eq!(header.entry_count, 141);
        assert_eq!(header.payload_len, 38_689_815);
        let mut broken = encrypted.clone();
        broken[0] ^= 1;
        assert_eq!(
            MoeHeader::decrypt(&broken, &tables).unwrap_err(),
            MoeError::Schema("bad XMOE magic")
        );
    }

    #[test]
    fn index_stream_is_reversible() {
        let tables = test_tables();
        let cipher = XmoeCipher::new(&tables);
        let original: Vec<u8> = (0..64u8).collect();
        let mut data = original.clone();
        cipher.decrypt_in_place(&mut data, 0).unwrap();
        assert_ne!(data, original);
        cipher.decrypt_in_place(&mut data, 0).unwrap();
        assert_eq!(data, original);
    }

    #[test]
    fn segment_length_restarts_the_stream() {
        let tables = test_tables();
        let mut cipher = XmoeCipher::new(&tables);
        cipher.segment_len = MOE_BLOCK_SIZE;
        let mut first = vec![0u8; MOE_BLOCK_SIZE];
        let mut second = vec![0u8; MOE_BLOCK_SIZE];
        cipher.decrypt_in_place(&mut first, 0).unwrap();
        cipher.decrypt_in_place(&mut second, 1).unwrap();
        assert_eq!(first, second);
    }

    #[test]
    fn entries_are_a_fixed_header_plus_a_name() {
        let mut data = vec![0u8; MOE_HEADER_SIZE];
        data[0] = 0x20;
        data.extend_from_slice(b"scene01\0");
        data.extend_from_slice(&[0xAA, 0xBB]);
        let entry = read_entry(&data, 0).unwrap();
        assert_eq!(entry.name, &b"scene01"[..]);
        assert_eq!(entry.body_offset, MOE_HEADER_SIZE + 8);
        assert_eq!(entry.kind(), 2);
        assert!(read_entry(&data, data.len()).is_none());
    }

    #[test]
    fn name_hash_matches_pjw() {
        assert_eq!(name_hash(b""), 0);
        assert_eq!(name_hash(b"a"), 97);
    }

    #[test]
    fn lz_decodes_a_literal_run() {
        assert_eq!(
            lz_decode(&[0x02, b'a', b'b', b'c'], 3).unwrap().as_slice(),
            &b"abc"[..]
        );
    }

    #[test]
    fn lz_decodes_an_overlapping_back_reference() {
        let input = [0x02, b'a', b'b', b'c', 0x20, 0x02];
        assert_eq!(lz_decode(&input, 6).unwrap().as_slice(), &b"abcabc"[..]);
    }

    #[test]
    fn lz_distance_one_repeats_the_last_byte() {
        let input = [0x00, b'x', 0x20, 0x00];
        assert_eq!(lz_decode(&input, 4).unwrap().as_slice(), &b"xxxx"[..]);
    }

    #[test]
    fn lz_variant_two_extends_the_match_length() {
        // First byte 0x22 selects variant 2 and an initial 3-byte literal.
        // 0xE0 sets extra to 6, which variant 2 extends through a chain;
        // the 0x02 byte terminates it and adds 2, giving an 11-byte match.
        let input = [0x22, b'a', b'b', b'c', 0xE0, 0x02, 0x02];
        let out = lz_decode(&input, 14).unwrap();
        assert_eq!(out.len(), 14);
        assert_eq!(&out[..6], &b"abcabc"[..]);
    }

    #[test]
    fn lz_rejects_unknown_variants_and_truncated_streams() {
        assert_eq!(
            lz_decode(&[0xE0], 0).unwrap_err(),
            MoeError::Lz("unsupported body codec")
        );
        assert!(lz_decode(&[0x05, 0x41], 10).is_err());
        assert!(lz_decode(&[0x02, b'a', b'b', b'c', 0x40, 0x20], 10).is_err());
    }

    #[test]
    fn table_file_round_trips() {
        let tables = test_tables();
        let bytes = tables.encode().unwrap();
        assert_eq!(&bytes[..8], &MOE_TABLE_MAGIC[..]);
        let decoded = MoeTables::decode(&bytes).unwrap();
        assert_eq!(decoded.sbox, tables.sbox);
        assert_eq!(decoded.nibble, tables.nibble);
        assert_eq!(decoded.keys, tables.keys);
    }

    #[test]
    fn table_file_rejects_corruption_and_short_input() {
        let bytes = test_tables().encode().unwrap();
        assert_eq!(
            MoeTables::decode(b"short").unwrap_err(),
            MoeError::Table("truncated table header")
        );
        let mut bad_magic = bytes.clone();
        bad_magic[0] ^= 1;
        assert_eq!(
            MoeTables::decode(&bad_magic).unwrap_err(),
            MoeError::Table("bad table magic")
        );
        let mut bad_sum = bytes.clone();
        bad_sum[MOE_TABLE_HEADER_LEN + 3] ^= 1;
        assert_eq!(
            MoeTables::decode(&bad_sum).unwrap_err(),
            MoeError::Table("table checksum mismatch")
        );
    }

    #[test]
    fn trailing_index_decrypts_from_its_own_stream_start() {
        let tables = test_tables();
        let cipher = XmoeCipher::new(&tables);
        let plain_index = b"name_one\0name_two\0".to_vec();
        let mut encrypted = plain_index.clone();
        cipher.decrypt_in_place(&mut encrypted, 0).unwrap();
        let mut head = [0u8; MOE_HEADER_SIZE];
        head[..4].copy_from_slice(&MOE_MAGIC);
        head[4..8].copy_from_slice(&2u32.to_le_bytes());
        head[16..20].copy_from_slice(&(encrypted.len() as u32).to_le_bytes());
        let mut raw: Vec<u8> = head
            .iter()
            .enumerate()
            .map(|(i, byte)| *byte ^ tables.sbox[i])
            .collect();
        raw.extend(vec![0u8; 64]);
        raw.extend_from_slice(&encrypted);
        let header = MoeHeader::decrypt(&raw, &tables).unwrap();
        assert_eq!(header.index_len as usize, plain_index.len());
        let index = decrypt_index(&raw, &header, &tables).unwrap();
        assert_eq!(index.as_slice(), plain_index.as_slice());
    }

    #[test]
    fn moe_index_opens_end_to_end() {
        let tables = test_tables();
        let name = b"BGM_TEST.bmp";
        let mut expanded = Vec::new();
        expanded.extend_from_slice(&3_686_456u32.to_le_bytes());
        expanded.extend_from_slice(&1_563_134u32.to_le_bytes());
        expanded.extend_from_slice(&1u32.to_le_bytes());
        expanded.extend_from_slice(&24u32.to_le_bytes());
        expanded.extend_from_slice(&0x1234_5678u32.to_le_bytes());
        expanded.extend_from_slice(&(name.len() as u32).to_le_bytes());
        expanded.extend_from_slice(name);
        expanded.push(0);

        let mut encrypted_index = literal_lz(&expanded);
        let cipher = XmoeCipher::new(&tables);
        cipher.decrypt_in_place(&mut encrypted_index, 0).unwrap();

        let mut head = [0u8; MOE_HEADER_SIZE];
        head[..4].copy_from_slice(&MOE_MAGIC);
        head[4..8].copy_from_slice(&1u32.to_le_bytes());
        head[8..12].copy_from_slice(&(MOE_HEADER_SIZE as u32 + 64).to_le_bytes());
        head[12..16].copy_from_slice(&(expanded.len() as u32).to_le_bytes());
        head[16..20].copy_from_slice(&(encrypted_index.len() as u32).to_le_bytes());
        let mut raw: Vec<u8> = head
            .iter()
            .enumerate()
            .map(|(i, byte)| *byte ^ tables.sbox[i])
            .collect();
        raw.extend(vec![0u8; 64]);
        raw.extend_from_slice(&encrypted_index);

        let index = MoeIndex::open(&raw, &tables).unwrap();
        assert_eq!(index.header.entry_count, 1);
        assert_eq!(index.header.index_expanded_len as usize, expanded.len());
        assert_eq!(index.resources.len(), 1);
        assert_eq!(index.resources[0].name, "BGM_TEST.bmp");
        assert_eq!(index.resources[0].offset, 24);
        assert_eq!(index.resources[0].packed_size, 1_563_134);
    }

    /// Ciphertext/plaintext pairs captured from the running patch with Frida.
    /// These are structural bytes only (a container header), not game text.
    #[test]
    fn resource_body_cipher_matches_live_captures() {
        const PLAIN: [u8; 32] = [
            0x60, 0x42, 0x4d, 0x38, 0x30, 0x2a, 0x00, 0x01, 0x00, 0x50, 0x36, 0x00, 0x00,
            0x00, 0x28, 0x09, 0x00, 0xa0, 0x05, 0x00, 0x00, 0xd0, 0x02, 0x00, 0x00, 0x01,
            0x00, 0x18, 0x0e, 0x00, 0x81, 0x00,
        ];
        const CIPHER_A: [u8; 32] = [
            0x90, 0x83, 0x36, 0xbb, 0xc0, 0xeb, 0x7b, 0x82, 0x73, 0xa5, 0xdb, 0x69, 0x23,
            0x9d, 0x88, 0x59, 0x96, 0x1a, 0x21, 0x38, 0x46, 0x42, 0xef, 0x17, 0xb9, 0x0e,
            0x4c, 0x1e, 0x67, 0x57, 0x91, 0xe6,
        ];
        const CIPHER_B: [u8; 32] = [
            0x78, 0xa9, 0x2c, 0xbb, 0x28, 0xc1, 0x61, 0x82, 0x5b, 0xf2, 0xfd, 0x69, 0x0b,
            0xca, 0xae, 0x59, 0x7e, 0x67, 0xc3, 0x37, 0x2e, 0x6f, 0x81, 0x17, 0xa1, 0x1d,
            0xee, 0x1d, 0x5f, 0x64, 0x2b, 0xe5,
        ];
        for (cipher, packed_size, seed) in [
            (CIPHER_A, 1_238_798u32, 0x08C0_F900u32),
            (CIPHER_B, 1_036_774u32, 0x08B9_F900u32),
        ] {
            let mut body = cipher.to_vec();
            decrypt_resource_body(&mut body, packed_size, seed);
            assert_eq!(body.as_slice(), &PLAIN[..]);
        }
    }

    /// Synthetic compiler constants: no byte comes from the shipped patch.
    fn test_compiler_tables() -> MoeCompilerTables {
        MoeCompilerTables {
            hash_table: (0..MOE_COMPILER_HASH_LEN)
                .map(|i| (i * 37 + 11) as u8)
                .collect(),
            stub_constants: (0..MOE_COMPILER_STUB_CONSTANTS)
                .map(|i| (i as u32).wrapping_mul(2_654_435_761) ^ 0x9E37_79B9)
                .collect(),
        }
    }

    /// Minimal LZ4 literal-only encoder for building test streams.
    fn literal_lz4(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        if data.len() < 15 {
            out.push((data.len() as u8) << 4);
            out.extend_from_slice(data);
            return out;
        }
        out.push(0xF0);
        let mut rest = data.len() - 15;
        while rest >= 255 {
            out.push(255);
            rest -= 255;
        }
        out.push(rest as u8);
        out.extend_from_slice(data);
        out
    }

    /// Inverse of [`decrypt_resource_body`] for synthetic fixtures.
    fn encrypt_resource_body(plain: &mut [u8], packed_size: u32, seed_word: u32) {
        const STATE: u32 = 0xA73C_5F9D;
        const STEP: u32 = 0x31DB_0ADD;
        const SEED_XOR: u32 = 0xFEC9_753E;
        let seed = seed_word.wrapping_add(packed_size) ^ SEED_XOR;
        let mut left = STATE;
        let mut right = STATE;
        let mut prev_left = seed;
        let mut prev_right = seed;
        for chunk in plain.chunks_exact_mut(8) {
            left = left.wrapping_sub(STEP) ^ prev_left;
            right = right.wrapping_sub(STEP) ^ prev_right;
            let p0 = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            let p1 = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
            chunk[..4].copy_from_slice(&(left ^ p0).to_le_bytes());
            chunk[4..8].copy_from_slice(&(right ^ p1).to_le_bytes());
            prev_left = p0;
            prev_right = p1;
        }
    }

    #[test]
    fn lz4_decodes_literals_and_overlapping_matches() {
        assert_eq!(
            lz4_decode(&[0x30, b'a', b'b', b'c'], 3).unwrap().as_slice(),
            &b"abc"[..]
        );
        let input = [0x32, b'a', b'b', b'c', 0x03, 0x00];
        assert_eq!(
            lz4_decode(&input, 9).unwrap().as_slice(),
            &b"abcabcabc"[..]
        );
    }

    #[test]
    fn lz4_decodes_extended_literal_lengths() {
        let data: Vec<u8> = (0..300u32).map(|i| (i % 251) as u8).collect();
        let encoded = literal_lz4(&data);
        assert_eq!(lz4_decode(&encoded, data.len()).unwrap(), data);
    }

    #[test]
    fn lz4_rejects_bad_offsets_truncation_and_length_mismatch() {
        assert!(lz4_decode(&[0x32, b'a', b'b', b'c', 0x00, 0x00], 9).is_err());
        assert!(lz4_decode(&[0x32, b'a', b'b', b'c', 0x09, 0x00], 9).is_err());
        assert!(lz4_decode(&[0x30, b'a', b'b'], 3).is_err());
        assert!(lz4_decode(&[0x30, b'a', b'b', b'c'], 4).is_err());
    }

    #[test]
    fn compiler_table_file_round_trips_and_checks_integrity() {
        let compiler = test_compiler_tables();
        let bytes = compiler.encode().unwrap();
        assert_eq!(&bytes[..8], &MOE_COMPILER_TABLE_MAGIC[..]);
        let decoded = MoeCompilerTables::decode(&bytes).unwrap();
        assert_eq!(decoded.hash_table, compiler.hash_table);
        assert_eq!(decoded.stub_constants, compiler.stub_constants);
        assert_eq!(
            MoeCompilerTables::decode(b"short").unwrap_err(),
            MoeError::Table("truncated compiler table header")
        );
        let mut bad = bytes.clone();
        bad[MOE_COMPILER_TABLE_HEADER_LEN] ^= 1;
        assert_eq!(
            MoeCompilerTables::decode(&bad).unwrap_err(),
            MoeError::Table("compiler table checksum mismatch")
        );
        let short = MoeCompilerTables {
            hash_table: vec![0; 16],
            stub_constants: compiler.stub_constants.clone(),
        };
        assert!(short.validate().is_err());
    }

    #[test]
    fn key_stubs_generate_and_run() {
        let compiler = test_compiler_tables();
        let stubs = generate_key_stubs(&compiler).unwrap();
        assert_eq!(stubs.len(), 512);
        assert!(stubs.iter().all(|stub| (35..=128).contains(&stub.len())));
        // mov edi, ecx; mov eax, edi; ret
        assert_eq!(
            run_key_stub(&[0x8B, 0xF9, 0x8B, 0xC7, 0xC3], 0x1234_5678, &compiler.stub_constants)
                .unwrap(),
            0x1234_5678
        );
        // mov eax, 5; add eax, 3; ret
        let add = [0xB8, 5, 0, 0, 0, 0x05, 3, 0, 0, 0, 0xC3];
        assert_eq!(run_key_stub(&add, 0, &compiler.stub_constants).unwrap(), 8);
        let crypto = MoeTextCrypto::new(&compiler).unwrap();
        let (k1, k2) = crypto.key_pair(0xDEAD_BEEF).unwrap();
        assert_ne!(k1 & 0xFF, 0);
        let (k1_again, k2_again) = crypto.key_pair(0xDEAD_BEEF).unwrap();
        assert_eq!((k1, k2), (k1_again, k2_again));
    }

    #[test]
    fn text_keystream_matches_captured_vectors() {
        let compiler = test_compiler_tables();
        let crypto = MoeTextCrypto::new(&compiler).unwrap();
        let hex = |bytes: [u8; 64]| {
            bytes
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        };
        assert_eq!(
            hex(crypto.keystream(0x8E82_A0CE, 389)),
            "6cef1376f3b0b95a3640f5da73223dba8cabc8d4f33faead511a94ddcd04bb24a69689f8c2e431e60b4e1359f9e953f06367054f03d48f70e997663a201768d9"
        );
        assert_eq!(
            hex(crypto.keystream(0xC042_E807, 390)),
            "9e5cfa46797d48b3922dbaa92b55d215f1b4e6436577c63f5273e80c7a61e16e44161498fa50ebfb869c67353b96081777c05ec33c7852787a2d13d55f769441"
        );
    }

    /// Builds a synthetic expanded `Sena.bin` input with two records.
    fn synthetic_sena_plain(compiler: &MoeCompilerTables) -> (Vec<u8>, Vec<(u32, String)>) {
        let crypto = MoeTextCrypto::new(compiler).unwrap();
        let texts = [(6u32, "快进"), (7u32, "自动")];
        let mut plain = Vec::new();
        plain.extend_from_slice(&0x54C1_0208u32.to_le_bytes());
        let mut expected = Vec::new();
        for (i, (key, text)) in texts.iter().enumerate() {
            let b = 0x1000_0000u32 + (i as u32) * 0x12345;
            let mut payload = Nls::Gbk.encode(text).unwrap();
            crypto.decrypt_payload(&mut payload, b, *key).unwrap();
            let a = crypto.hash_word(b) ^ payload.len() as u32;
            let c = *key ^ crypto.hash_word(!b);
            plain.extend_from_slice(&a.to_le_bytes());
            plain.extend_from_slice(&b.to_le_bytes());
            plain.extend_from_slice(&c.to_le_bytes());
            plain.extend_from_slice(&payload);
            expected.push((*key, (*text).to_owned()));
        }
        (plain, expected)
    }

    #[test]
    fn sena_table_parses_records_with_synthetic_constants() {
        let compiler = test_compiler_tables();
        let (plain, expected) = synthetic_sena_plain(&compiler);
        let table = MoeSenaTable::parse(&plain, &compiler).unwrap();
        assert_eq!(table.len(), expected.len());
        for (key, text) in &expected {
            assert_eq!(table.lookup(*key), Some(text.as_str()));
        }
        assert_eq!(table.lookup(999), None);
    }

    #[test]
    fn sena_table_opens_from_a_synthetic_container() {
        let tables = test_tables();
        let compiler = test_compiler_tables();
        let (plain, expected) = synthetic_sena_plain(&compiler);
        let seed = 0x1234_5678u32;
        let mut body = literal_lz4(&plain);
        let packed_size = body.len() as u32;
        encrypt_resource_body(&mut body, packed_size, seed);

        let name = b"Sena.bin";
        let mut expanded = Vec::new();
        expanded.extend_from_slice(&(plain.len() as u32).to_le_bytes());
        expanded.extend_from_slice(&packed_size.to_le_bytes());
        expanded.extend_from_slice(&1u32.to_le_bytes());
        expanded.extend_from_slice(&(MOE_HEADER_SIZE as u32).to_le_bytes());
        expanded.extend_from_slice(&seed.to_le_bytes());
        expanded.extend_from_slice(&(name.len() as u32).to_le_bytes());
        expanded.extend_from_slice(name);
        expanded.push(0);

        let mut encrypted_index = literal_lz(&expanded);
        let cipher = XmoeCipher::new(&tables);
        cipher.decrypt_in_place(&mut encrypted_index, 0).unwrap();

        let mut head = [0u8; MOE_HEADER_SIZE];
        head[..4].copy_from_slice(&MOE_MAGIC);
        head[4..8].copy_from_slice(&1u32.to_le_bytes());
        head[8..12].copy_from_slice(&((MOE_HEADER_SIZE as u32) + packed_size).to_le_bytes());
        head[12..16].copy_from_slice(&(expanded.len() as u32).to_le_bytes());
        head[16..20].copy_from_slice(&(encrypted_index.len() as u32).to_le_bytes());
        let mut raw: Vec<u8> = head
            .iter()
            .enumerate()
            .map(|(i, byte)| *byte ^ tables.sbox[i])
            .collect();
        raw.extend_from_slice(&body);
        raw.extend_from_slice(&encrypted_index);

        let table = MoeSenaTable::open(&raw, &tables, &compiler).unwrap();
        assert_eq!(table.len(), expected.len());
        for (key, text) in &expected {
            assert_eq!(table.lookup(*key), Some(text.as_str()));
        }
    }
}
