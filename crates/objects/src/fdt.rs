//! Flattened device trees, written: the description of its machine a VMM
//! hands its guest (Linux's boot protocol: the tree's guest-physical
//! address in `x0`). The format of the Devicetree Specification, version
//! 17: a header, an empty memory reservation block, the structure block
//! (nodes and their properties) and the strings block (property names).
//!
//! [`Writer`] fills a caller's buffer, allocating nothing; a tree that does
//! not fit makes [`Writer::finish`] return `None`.

const MAGIC: u32 = 0xd00d_feed;
const HEADER: usize = 40;
/// One reservation entry: the terminator (address and size 0).
const RESERVATIONS: usize = 16;
const BEGIN_NODE: u32 = 1;
const END_NODE: u32 = 2;
const PROP: u32 = 3;
const END: u32 = 9;
/// Room for property names.
const STRINGS: usize = 512;

pub struct Writer<'a> {
    buf: &'a mut [u8],
    /// End of the structure block written so far.
    len: usize,
    strings: [u8; STRINGS],
    slen: usize,
    depth: usize,
    overflow: bool,
}

impl<'a> Writer<'a> {
    pub fn new(buf: &'a mut [u8]) -> Writer<'a> {
        let overflow = buf.len() < HEADER + RESERVATIONS;
        Writer { buf, len: HEADER + RESERVATIONS, strings: [0; STRINGS], slen: 0, depth: 0, overflow }
    }

    fn put(&mut self, bytes: &[u8]) {
        let end = self.len + bytes.len();
        if self.overflow || end > self.buf.len() {
            self.overflow = true;
            return;
        }
        self.buf[self.len..end].copy_from_slice(bytes);
        self.len = end;
    }

    fn put_u32(&mut self, v: u32) {
        self.put(&v.to_be_bytes());
    }

    fn align(&mut self) {
        while self.len % 4 != 0 && !self.overflow {
            self.put(&[0]);
        }
    }

    /// The offset of `name` in the strings block, added if not there.
    fn string(&mut self, name: &str) -> u32 {
        let n = name.as_bytes();
        let mut at = 0;
        while at < self.slen {
            let end = at + self.strings[at..self.slen].iter().position(|&b| b == 0).unwrap_or(0);
            if &self.strings[at..end] == n {
                return at as u32;
            }
            at = end + 1;
        }
        if self.slen + n.len() + 1 > STRINGS {
            self.overflow = true;
            return 0;
        }
        let off = self.slen;
        self.strings[off..off + n.len()].copy_from_slice(n);
        self.slen += n.len() + 1;
        off as u32
    }

    /// Opens node `name` (`""` for the root) inside the open one.
    pub fn begin(&mut self, name: &str) {
        self.put_u32(BEGIN_NODE);
        self.put(name.as_bytes());
        self.put(&[0]);
        self.align();
        self.depth += 1;
    }

    /// Closes the open node.
    pub fn end(&mut self) {
        self.put_u32(END_NODE);
        self.depth = self.depth.saturating_sub(1);
    }

    /// A property of the open node, its value as given.
    pub fn prop(&mut self, name: &str, value: &[u8]) {
        let off = self.string(name);
        self.put_u32(PROP);
        self.put_u32(value.len() as u32);
        self.put_u32(off);
        self.put(value);
        self.align();
    }

    /// A property with no value (`interrupt-controller`).
    pub fn flag(&mut self, name: &str) {
        self.prop(name, &[]);
    }

    /// A property of 32-bit cells.
    pub fn cells(&mut self, name: &str, cells: &[u32]) {
        let off = self.string(name);
        self.put_u32(PROP);
        self.put_u32(4 * cells.len() as u32);
        self.put_u32(off);
        for &c in cells {
            self.put_u32(c);
        }
    }

    /// A property of 64-bit values, each two cells (`reg` with two
    /// address and two size cells, `linux,initrd-start`).
    pub fn u64s(&mut self, name: &str, values: &[u64]) {
        let off = self.string(name);
        self.put_u32(PROP);
        self.put_u32(8 * values.len() as u32);
        self.put_u32(off);
        for &v in values {
            self.put(&v.to_be_bytes());
        }
    }

    /// A property of strings, each NUL-terminated (`compatible` with
    /// several).
    pub fn strs(&mut self, name: &str, values: &[&str]) {
        let off = self.string(name);
        let len: usize = values.iter().map(|v| v.len() + 1).sum();
        self.put_u32(PROP);
        self.put_u32(len as u32);
        self.put_u32(off);
        for v in values {
            self.put(v.as_bytes());
            self.put(&[0]);
        }
        self.align();
    }

    pub fn str(&mut self, name: &str, value: &str) {
        self.strs(name, &[value]);
    }

    /// Ends the tree: its size, or `None` if it did not fit (or a node was
    /// left open).
    pub fn finish(mut self) -> Option<usize> {
        if self.depth != 0 {
            return None;
        }
        self.put_u32(END);
        let structs = self.len - HEADER - RESERVATIONS;
        let strings_at = self.len;
        let slen = self.slen;
        let strings = self.strings;
        self.put(&strings[..slen]);
        if self.overflow {
            return None;
        }
        let total = self.len;
        let header = [
            MAGIC,
            total as u32,
            (HEADER + RESERVATIONS) as u32,
            strings_at as u32,
            HEADER as u32,
            17,
            16,
            0,
            slen as u32,
            structs as u32,
        ];
        for (i, v) in header.iter().enumerate() {
            self.buf[4 * i..4 * i + 4].copy_from_slice(&v.to_be_bytes());
        }
        self.buf[HEADER..HEADER + RESERVATIONS].fill(0);
        Some(total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::String;
    use std::vec::Vec;

    fn be(b: &[u8], at: usize) -> u32 {
        u32::from_be_bytes(b[at..at + 4].try_into().unwrap())
    }

    /// Reads a tree back: (path, property, value) for every property.
    fn props(b: &[u8]) -> Vec<(String, String, Vec<u8>)> {
        assert_eq!(be(b, 0), MAGIC);
        assert_eq!(be(b, 4) as usize, b.len());
        assert_eq!(be(b, 20), 17);
        let (mut at, strings) = (be(b, 8) as usize, be(b, 12) as usize);
        let mut path: Vec<String> = Vec::new();
        let mut out = Vec::new();
        loop {
            let token = be(b, at);
            at += 4;
            match token {
                BEGIN_NODE => {
                    let end = at + b[at..].iter().position(|&c| c == 0).unwrap();
                    path.push(String::from_utf8(b[at..end].to_vec()).unwrap());
                    at = (end + 1).next_multiple_of(4);
                }
                END_NODE => {
                    path.pop();
                }
                PROP => {
                    let (len, off) = (be(b, at) as usize, be(b, at + 4) as usize + strings);
                    at += 8;
                    let end = off + b[off..].iter().position(|&c| c == 0).unwrap();
                    let name = String::from_utf8(b[off..end].to_vec()).unwrap();
                    out.push((path.join("/"), name, b[at..at + len].to_vec()));
                    at = (at + len).next_multiple_of(4);
                }
                END => return out,
                t => panic!("token {t} at {at}"),
            }
        }
    }

    #[test]
    fn a_tree_reads_back() {
        let mut buf = [0u8; 1024];
        let mut w = Writer::new(&mut buf);
        w.begin("");
        w.cells("#address-cells", &[2]);
        w.begin("memory@40000000");
        w.str("device_type", "memory");
        w.u64s("reg", &[0x4000_0000, 0x800_0000]);
        w.end();
        w.begin("intc");
        w.flag("interrupt-controller");
        w.strs("compatible", &["arm,pl011", "arm,primecell"]);
        w.cells("#address-cells", &[2]);
        w.end();
        w.end();
        let n = w.finish().unwrap();
        let p = props(&buf[..n]);
        assert_eq!(p.len(), 6);
        assert_eq!(p[0], ("".into(), "#address-cells".into(), [0, 0, 0, 2].to_vec()));
        assert_eq!(p[1].2, b"memory\0");
        assert_eq!(p[2].0, "/memory@40000000");
        assert_eq!(p[2].2, [0, 0, 0, 0, 0x40, 0, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0]);
        assert_eq!(p[3].2, b"");
        assert_eq!(p[4].2, b"arm,pl011\0arm,primecell\0");
        // A name used twice is stored once.
        let strings = be(&buf, 32) as usize;
        assert_eq!(strings, "#address-cells device_type reg interrupt-controller compatible ".len());
    }

    #[test]
    fn too_small_or_open_is_refused() {
        let mut buf = [0u8; 64];
        let mut w = Writer::new(&mut buf);
        w.begin("");
        w.str("bootargs", "console=ttyAMA0 earlycon=pl011,0x9000000 and a long line beyond the buffer");
        w.end();
        assert_eq!(w.finish(), None);
        let mut buf = [0u8; 256];
        let mut w = Writer::new(&mut buf);
        w.begin("");
        assert_eq!(w.finish(), None);
    }
}
