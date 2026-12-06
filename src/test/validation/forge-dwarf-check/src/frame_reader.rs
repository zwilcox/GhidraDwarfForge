use gimli::{EndianSlice, Error, Reader, ReaderOffsetId, Result, RunTimeEndian};
use std::{borrow::Cow, ops::Range, rc::Rc};

#[derive(Clone, Debug)]
enum Bytes<'a> {
    Section(&'a [u8]),
    Name(Rc<[u8]>),
}

// gimli 0.34 reads CIE augmentation names through read_null_terminated_slice.
// Arm's B-key and stack-tag flags have no data fields and change no structural
// row bounds. Consume them only in that name. All CFI instructions, lengths,
// PC-relative pointers and FDE references are still read at their original offsets.
#[derive(Clone, Debug)]
pub(super) struct FrameReader<'a> {
    bytes: Bytes<'a>,
    range: Range<usize>,
    endian: RunTimeEndian,
    aarch64: bool,
}

impl<'a> FrameReader<'a> {
    pub(super) fn new(bytes: &'a [u8], endian: RunTimeEndian, aarch64: bool) -> Self {
        Self {
            bytes: Bytes::Section(bytes),
            range: 0..bytes.len(),
            endian,
            aarch64,
        }
    }
    fn bytes(&self) -> &[u8] {
        let bytes = match &self.bytes {
            Bytes::Section(bytes) => *bytes,
            Bytes::Name(bytes) => bytes.as_ref(),
        };
        &bytes[self.range.clone()]
    }
    fn view(&self) -> EndianSlice<'_, RunTimeEndian> {
        EndianSlice::new(self.bytes(), self.endian)
    }
}

impl Reader for FrameReader<'_> {
    type Endian = RunTimeEndian;
    type Offset = usize;
    fn endian(&self) -> Self::Endian {
        self.endian
    }
    fn len(&self) -> usize {
        self.range.len()
    }
    fn empty(&mut self) {
        self.range.start = self.range.end;
    }
    fn truncate(&mut self, n: usize) -> Result<()> {
        self.view().truncate(n)?;
        self.range.end = self.range.start + n;
        Ok(())
    }
    fn offset_from(&self, base: &Self) -> usize {
        self.view().offset_from(base.view())
    }
    fn offset_id(&self) -> ReaderOffsetId {
        self.view().offset_id()
    }
    fn lookup_offset_id(&self, id: ReaderOffsetId) -> Option<usize> {
        self.view().lookup_offset_id(id)
    }
    fn find(&self, byte: u8) -> Result<usize> {
        Reader::find(&self.view(), byte)
    }
    fn skip(&mut self, n: usize) -> Result<()> {
        self.view().skip(n)?;
        self.range.start += n;
        Ok(())
    }
    fn split(&mut self, n: usize) -> Result<Self> {
        let mut part = self.clone();
        part.truncate(n)?;
        self.range.start += n;
        Ok(part)
    }
    fn to_slice(&self) -> Result<Cow<'_, [u8]>> {
        Ok(Cow::Borrowed(self.bytes()))
    }
    fn to_string(&self) -> Result<Cow<'_, str>> {
        Ok(Cow::Borrowed(
            std::str::from_utf8(self.bytes()).map_err(|_| Error::BadUtf8)?,
        ))
    }
    fn to_string_lossy(&self) -> Result<Cow<'_, str>> {
        Ok(String::from_utf8_lossy(self.bytes()))
    }
    fn read_slice(&mut self, buf: &mut [u8]) -> Result<()> {
        self.view().read_slice(buf)?;
        self.range.start += buf.len();
        Ok(())
    }
    fn read_null_terminated_slice(&mut self) -> Result<Self> {
        let n = self.find(0)?;
        let name = self.split(n)?;
        self.skip(1)?;
        if !self.aarch64 || !name.bytes().iter().any(|c| matches!(c, b'B' | b'G')) {
            return Ok(name);
        }
        // There are at most seven distinct supported augmentation characters.
        // Bound the copy and reject invalid z placement before removing flags.
        if n > 7 {
            return Err(Error::UnknownAugmentation);
        }
        let mut flags = Vec::with_capacity(n);
        let mut b_key = false;
        let mut tagged = false;
        for (index, &c) in name.bytes().iter().enumerate() {
            match c {
                b'B' if !b_key => b_key = true,
                b'G' if !tagged => tagged = true,
                b'z' if index == 0 => flags.push(c),
                b'P' | b'L' | b'R' | b'S' if !flags.contains(&c) => flags.push(c),
                _ => return Err(Error::UnknownAugmentation),
            }
        }
        let len = flags.len();
        Ok(Self {
            bytes: Bytes::Name(flags.into()),
            range: 0..len,
            endian: self.endian,
            aarch64: false,
        })
    }
}
