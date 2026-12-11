//! Hybrid in-memory / temp-file buffer for large addon archives and self-update binaries.
//!
//! Payloads up to [`DEFAULT_SPILL_BYTES`] (60 MiB) stay fast in memory; larger payloads
//! spill automatically to a temporary file on disk so downloads and installs avoid huge
//! contiguous heap allocations and fragmentation.

use std::{
    fs::File,
    io::{self, Cursor, Read, Seek, SeekFrom, Write},
};

use anyhow::{Context, Result};

/// Payloads up to 60 MiB stay in memory; anything larger spills to an anonymous OS temporary file.
pub const DEFAULT_SPILL_BYTES: usize = 60 * 1024 * 1024;

/// A `Read + Seek` payload backed by memory, an automatically spilled temp file, or an existing file on disk.
pub enum Spool {
    Mem(Cursor<Vec<u8>>),
    Temp { file: File, len: u64 },
    Disk { file: File, len: u64 },
}

impl Spool {
    pub fn from_vec(bytes: Vec<u8>) -> Self {
        Spool::Mem(Cursor::new(bytes))
    }

    /// Wraps an already-open on-disk file without copying it into memory.
    pub fn from_disk_file(mut file: File, len: u64) -> Result<Self> {
        file.seek(SeekFrom::Start(0)).context("rewinding local file")?;
        Ok(Spool::Disk { file, len })
    }

    pub fn len(&self) -> u64 {
        match self {
            Spool::Mem(c) => c.get_ref().len() as u64,
            Spool::Temp { len, .. } | Spool::Disk { len, .. } => *len,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn is_spilled(&self) -> bool {
        matches!(self, Spool::Temp { .. })
    }

    pub fn rewind_to_start(&mut self) -> io::Result<()> {
        self.seek(SeekFrom::Start(0)).map(|_| ())
    }

    /// Reads up to `max_bytes` from offset 0 and rewinds back to 0.
    pub fn read_prefix(&mut self, max_bytes: usize) -> io::Result<Vec<u8>> {
        self.rewind_to_start()?;
        let cap = (self.len() as usize).min(max_bytes);
        let mut out = Vec::with_capacity(cap);
        self.take(cap as u64).read_to_end(&mut out)?;
        self.rewind_to_start()?;
        Ok(out)
    }

    /// Streams the full payload from offset 0 into `writer` using a 64 KiB buffer.
    pub fn copy_to<W: Write>(&mut self, writer: &mut W) -> io::Result<u64> {
        self.rewind_to_start()?;
        let mut buf = [0u8; 64 * 1024];
        let mut total = 0u64;
        loop {
            let n = self.read(&mut buf)?;
            if n == 0 {
                break;
            }
            writer.write_all(&buf[..n])?;
            total = total.saturating_add(n as u64);
        }
        Ok(total)
    }

    /// Consumes the spool into a `Vec<u8>` (intended for tests or small payloads).
    #[cfg(test)]
    pub fn into_vec(mut self) -> io::Result<Vec<u8>> {
        match self {
            Spool::Mem(c) => Ok(c.into_inner()),
            Spool::Temp { .. } | Spool::Disk { .. } => {
                self.rewind_to_start()?;
                let mut out = Vec::with_capacity(self.len() as usize);
                self.read_to_end(&mut out)?;
                Ok(out)
            }
        }
    }
}

impl Read for Spool {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Spool::Mem(c) => c.read(buf),
            Spool::Temp { file, .. } => file.read(buf),
            Spool::Disk { file, .. } => file.read(buf),
        }
    }
}

impl Seek for Spool {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        match self {
            Spool::Mem(c) => c.seek(pos),
            Spool::Temp { file, .. } => file.seek(pos),
            Spool::Disk { file, .. } => file.seek(pos),
        }
    }
}

enum SpoolSink {
    Mem(Vec<u8>),
    Temp(File),
}

/// Incremental writer that stays in RAM until `spill_threshold` bytes, then spills to an anonymous OS temp file.
pub struct SpoolWriter {
    sink: SpoolSink,
    spill_threshold: usize,
    written: u64,
}

impl SpoolWriter {
    pub fn new(initial_cap: usize, spill_threshold: usize) -> Self {
        let cap = initial_cap.min(spill_threshold).min(16 * 1024 * 1024);
        SpoolWriter {
            sink: SpoolSink::Mem(Vec::with_capacity(cap)),
            spill_threshold,
            written: 0,
        }
    }

    pub fn with_default_threshold(initial_cap: usize) -> Self {
        Self::new(initial_cap, DEFAULT_SPILL_BYTES)
    }

    pub fn written(&self) -> u64 {
        self.written
    }

    pub fn write_chunk(&mut self, chunk: &[u8]) -> Result<()> {
        if chunk.is_empty() {
            return Ok(());
        }
        let next_len = self.written.saturating_add(chunk.len() as u64);
        let should_spill = matches!(self.sink, SpoolSink::Mem(_)) && next_len > self.spill_threshold as u64;
        if should_spill {
            let mut tmp = tempfile::tempfile().context("creating temporary download file")?;
            if let SpoolSink::Mem(ref buf) = self.sink {
                if !buf.is_empty() {
                    tmp.write_all(buf)
                        .context("spilling download buffer to temporary file")?;
                }
            }
            tmp.write_all(chunk)
                .context("writing download chunk to temporary file")?;
            // Drop the in-memory Vec immediately so the OS/allocator can reclaim it.
            self.sink = SpoolSink::Temp(tmp);
            self.written = next_len;
            return Ok(());
        }
        match &mut self.sink {
            SpoolSink::Mem(buf) => buf.extend_from_slice(chunk),
            SpoolSink::Temp(tmp) => {
                tmp.write_all(chunk)
                    .context("writing download chunk to temporary file")?;
            }
        }
        self.written = next_len;
        Ok(())
    }

    pub fn finish(self) -> Result<Spool> {
        match self.sink {
            SpoolSink::Mem(buf) => Ok(Spool::Mem(Cursor::new(buf))),
            SpoolSink::Temp(mut file) => {
                file.flush().context("flushing temporary download file")?;
                file.seek(SeekFrom::Start(0))
                    .context("rewinding temporary download file")?;
                Ok(Spool::Temp {
                    file,
                    len: self.written,
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stays_in_memory_under_threshold_and_spills_above() {
        let mut w = SpoolWriter::new(0, 64);
        w.write_chunk(b"hello ").unwrap();
        w.write_chunk(b"world").unwrap();
        let mut s = w.finish().unwrap();
        assert!(!s.is_spilled());
        assert_eq!(s.len(), 11);
        assert_eq!(s.read_prefix(5).unwrap(), b"hello");
        assert_eq!(s.into_vec().unwrap(), b"hello world");

        let mut w2 = SpoolWriter::new(0, 32);
        w2.write_chunk(&[b'a'; 20]).unwrap();
        w2.write_chunk(&[b'b'; 20]).unwrap();
        let mut s2 = w2.finish().unwrap();
        assert!(s2.is_spilled());
        assert_eq!(s2.len(), 40);
        assert_eq!(s2.read_prefix(4).unwrap(), b"aaaa");
        let mut out = Vec::new();
        assert_eq!(s2.copy_to(&mut out).unwrap(), 40);
        assert_eq!(&out[..20], &[b'a'; 20]);
        assert_eq!(&out[20..], &[b'b'; 20]);
    }

    #[test]
    fn spilled_zip_can_be_inspected_and_installed_via_reader() {
        let mut zip_buf = Vec::new();
        {
            let mut zw = zip::ZipWriter::new(Cursor::new(&mut zip_buf));
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("SpillMod/main.lua", opts).unwrap();
            zw.write_all(b"return { name = 'SpillMod', version = '1.0', OnLoad = function() end }\n")
                .unwrap();
            zw.finish().unwrap();
        }
        // Force spill with a tiny threshold (32 bytes).
        let mut w = SpoolWriter::new(0, 32);
        for chunk in zip_buf.chunks(16) {
            w.write_chunk(chunk).unwrap();
        }
        let mut spool = w.finish().unwrap();
        assert!(spool.is_spilled());

        let scanned = crate::installer::inspect_zip_reader(&mut spool).unwrap();
        assert_eq!(scanned.root_name(), "SpillMod");
        let tmp = tempfile::tempdir().unwrap();
        let files = crate::installer::install_scanned_reader(
            &mut spool,
            scanned,
            crate::installer::InstallOptions {
                dest: tmp.path(),
                addon_path: "SpillMod",
                previous_path: None,
                keep_synced: &[],
                other_paths: &std::collections::HashMap::new(),
                reserved: &std::collections::HashSet::new(),
                commit: None,
            },
        )
        .unwrap();
        assert_eq!(files, vec!["SpillMod/main.lua"]);
        assert!(tmp.path().join("SpillMod/main.lua").is_file());
    }
}
