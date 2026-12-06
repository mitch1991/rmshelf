//! Notebook pages (`.rm` v6, firmware 3.x) -> vector PDF for the web viewer and "Download PDF".
//! Draws pen strokes, typed text (plain Helvetica, WinAnsi only) and built-in templates.
//! shortcut: no group/layer/anchor offsets, no text styles (bold, headings, bullets), approximate
//! word wrap, custom templates draw blank; upgrade to a full scene tree when those are needed.
//! `ink` also draws tablet annotations onto imported PDFs (see `annotate`).

use flate2::{write::ZlibEncoder, Compression};
use std::collections::{HashMap, HashSet};
use std::io::Write;

/// Bump on every change to the PDF output, rendered notebooks and annotated PDFs alike (this
/// file, annotate.rs, a lopdf upgrade): the export cache file name carries it.
pub const RENDER_VERSION: u32 = 2;

const HEADER: &[u8] = b"reMarkable .lines file, version=6";
pub const HEADER_LEN: usize = 43;
pub const W: f32 = 1404.0; // device px
pub const H: f32 = 1872.0;
const PT: f32 = 72.0 / 226.0; // device px -> pt (226 dpi)
/// Highlighter opacity, and the typed text's font and its encoding (`pdf_str` writes WinAnsi).
pub const HL_ALPHA: f32 = 0.35;
pub const FONT: &str = "Helvetica";
pub const FONT_ENCODING: &str = "WinAnsiEncoding";

#[derive(Default)]
pub struct Page {
    strokes: Vec<Stroke>,
    text: Option<Text>,
}

impl Page {
    /// Whether `ink` draws anything: eraser areas and blank text do not count.
    pub fn has_ink(&self) -> bool {
        self.strokes.iter().any(|s| s.tool != 8)
            || self.text.as_ref().is_some_and(|t| !t.s.trim().is_empty())
    }

    /// The typed text's word-wrapped lines, as `ink` draws them.
    pub fn lines(&self) -> Vec<String> {
        self.text.as_ref().map(wrap).unwrap_or_default()
    }
}

/// The page's typed text block: position and width in device px, text in reading order.
struct Text {
    x: f32,
    y: f32,
    w: f32,
    s: String,
}

pub struct Stroke {
    tool: u32,
    color: u32,
    argb: Option<u32>,
    width: f32,
    pts: Vec<(f32, f32)>,
}

struct Rd<'a> {
    b: &'a [u8],
    pos: usize,
    bad: bool,
}

impl Rd<'_> {
    fn take(&mut self, n: usize) -> &[u8] {
        if self.bad || self.pos + n > self.b.len() {
            self.bad = true;
            return &[0; 8][..n.min(8)];
        }
        self.pos += n;
        &self.b[self.pos - n..self.pos]
    }
    fn u8(&mut self) -> u8 {
        self.take(1)[0]
    }
    fn u16(&mut self) -> u16 {
        let b = self.take(2);
        u16::from_le_bytes([b[0], b[1]])
    }
    fn u32(&mut self) -> u32 {
        let b = self.take(4);
        u32::from_le_bytes([b[0], b[1], b[2], b[3]])
    }
    fn f32(&mut self) -> f32 {
        f32::from_bits(self.u32())
    }
    fn var(&mut self) -> u64 {
        let mut v = 0;
        for shift in (0..64).step_by(7) {
            let c = self.u8();
            v |= u64::from(c & 0x7f) << shift;
            if c & 0x80 == 0 || self.bad {
                break;
            }
        }
        v
    }
    /// A tagged CRDT id: part1 byte, part2 varint.
    fn id(&mut self) -> (u16, u64) {
        self.var();
        (u16::from(self.u8()), self.var())
    }
    /// Opens subblock `idx`; returns its end.
    fn sub(&mut self, idx: u64) -> Option<usize> {
        if self.bad || self.pos >= self.b.len() || self.peek() != (idx, 0xc) {
            return None;
        }
        self.var();
        let n = self.u32() as usize;
        Some(self.pos + n)
    }
    fn peek(&mut self) -> (u64, u64) {
        let p = self.pos;
        let t = self.var();
        self.pos = p;
        (t >> 4, t & 0xf)
    }
    /// Skips one tagged value; returns its type.
    fn skip(&mut self) -> u64 {
        let t = self.var() & 0xf;
        match t {
            0xf => {
                self.u8();
                self.var();
            }
            0xc => {
                let n = self.u32() as usize;
                self.take(n);
            }
            8 => drop(self.take(8)),
            4 => drop(self.take(4)),
            1 => drop(self.take(1)),
            _ => self.bad = true,
        }
        t
    }
}

/// Strokes and typed text of one v6 page, or None if it is not a v6 file.
pub fn page(b: &[u8]) -> Option<Page> {
    if !b.starts_with(HEADER) || b.len() < HEADER_LEN {
        return None;
    }
    let mut r = Rd {
        b,
        pos: HEADER_LEN,
        bad: false,
    };
    let mut out = Page::default();
    while r.pos + 8 <= b.len() {
        let size = r.u32() as usize;
        r.take(2); // unknown, min version
        let (version, kind) = (r.u8(), r.u8());
        let end = r.pos + size;
        if end > b.len() {
            break;
        }
        if kind == 5 || kind == 7 {
            r.b = &b[..end]; // an item never reads past its block
            if kind == 5 {
                out.strokes.extend(line(&mut r, version));
            } else {
                out.text = root_text(&mut r).filter(|_| !r.bad); // undecodable: no text
            }
            r.b = b;
            r.bad = false;
        }
        r.pos = end;
    }
    Some(out)
}

/// SceneLineItemBlock: parent, item, left, right ids, deleted length, then the value subblock.
fn line(r: &mut Rd, version: u8) -> Option<Stroke> {
    for _ in 0..5 {
        r.skip();
    }
    if r.bad || r.pos >= r.b.len() || r.peek().1 != 0xc {
        return None; // deleted item: no value
    }
    r.var();
    r.u32();
    if r.u8() != 3 {
        return None;
    }
    r.var();
    let tool = r.u32();
    r.var();
    let color = r.u32();
    r.skip(); // thickness scale
    r.skip(); // starting length
    r.var();
    let n = r.u32() as usize;
    let size = if version < 2 { 24 } else { 14 };
    let (mut pts, mut wsum) = (Vec::with_capacity(n / size), 0.0);
    for _ in 0..n / size {
        let (x, y) = (r.f32() + W / 2.0, r.f32()); // v6 x is centred on the page
        let w = if version < 2 {
            r.take(8);
            let w = r.f32();
            r.take(4);
            w
        } else {
            r.u16();
            let w = f32::from(r.u16()) / 4.0;
            r.take(2);
            w
        };
        wsum += w;
        pts.push((x, y));
    }
    if r.bad || pts.is_empty() {
        return None;
    }
    let mut argb = None; // highlighter colours carry an ARGB value at tag 8
    while r.pos < r.b.len() && !r.bad {
        if r.peek() == (8, 4) {
            r.var();
            argb = Some(r.u32());
        } else {
            r.skip();
        }
    }
    let width = wsum / pts.len() as f32;
    Some(Stroke {
        tool,
        color,
        argb,
        width,
        pts,
    })
}

/// RootTextBlock (layout as in rmscene): block id, CRDT text items, formats, position, width.
fn root_text(r: &mut Rd) -> Option<Text> {
    r.skip();
    let all = r.sub(2)?;
    r.sub(1)?;
    r.sub(1)?;
    type K = (u16, u64);
    let (start, end): (K, K) = ((256, 0), (257, 0)); // 0:0 is the sequence start or end
    let side = |k: K, m: K| if k == (0, 0) { m } else { k };
    // One entry per character (rmscene expand_text_item); None = deleted or a format marker.
    let mut chars: HashMap<K, Option<char>> = HashMap::new();
    let mut edges = HashSet::new();
    for _ in 0..r.var() {
        let e = r.sub(0)?;
        let (mut id, mut left, right) = (r.id(), r.id(), r.id());
        r.var();
        let del = r.u32() as usize;
        let mut s: Vec<Option<char>> = vec![None; del.max(1)];
        if del == 0 && r.pos < e && r.peek() == (6, 0xc) {
            r.var();
            r.u32();
            let n = r.var() as usize;
            r.u8(); // is ascii
            let t: Vec<_> = String::from_utf8_lossy(r.take(n))
                .chars()
                .map(Some)
                .collect();
            if !t.is_empty() {
                s = t;
            }
        }
        if r.bad {
            return None;
        }
        r.pos = e;
        for (i, c) in s.iter().enumerate() {
            let next = if i + 1 == s.len() {
                right
            } else {
                (id.0, id.1 + 1)
            };
            chars.insert(id, *c);
            edges.insert((side(left, start), id)); // after its left neighbour
            edges.insert((id, side(next, end))); // before its right neighbour
            (left, id) = (id, (id.0, id.1 + 1));
        }
    }
    // Topological sort in waves, ties by id (rmscene toposort_items).
    let mut succ: HashMap<K, Vec<K>> = HashMap::new();
    let mut deg: HashMap<K, usize> = HashMap::new();
    for &(a, b) in &edges {
        succ.entry(a).or_default().push(b);
        *deg.entry(b).or_default() += 1;
        deg.entry(a).or_default();
    }
    let mut wave: Vec<K> = deg.iter().filter(|e| *e.1 == 0).map(|e| *e.0).collect();
    let (mut s, mut seen) = (String::new(), 0);
    while !wave.is_empty() {
        wave.sort();
        let mut next = vec![];
        for k in wave {
            if let Some(c) = chars.get(&k) {
                seen += 1;
                s.extend(*c);
            }
            for n in succ.get(&k).into_iter().flatten() {
                let d = deg.get_mut(n)?;
                *d -= 1;
                if *d == 0 {
                    next.push(*n);
                }
            }
        }
        wave = next;
    }
    if seen != chars.len() {
        return None; // cycle: the order is unknown
    }
    r.pos = all;
    let pos = r.sub(3)?;
    let f64 = |r: &mut Rd| f64::from_bits(u64::from(r.u32()) | u64::from(r.u32()) << 32);
    let (x, y) = (f64(r), f64(r));
    r.pos = pos;
    r.var();
    let w = r.f32();
    Some(Text {
        x: x as f32 + W / 2.0,
        y: y as f32,
        w,
        s,
    })
}

const FS: f32 = 36.0; // typed text size and line pitch, device px (measured on a tablet thumbnail)
const LH: f32 = 88.0;

/// Word-wrapped lines; shortcut: assumes an average Helvetica glyph of half the font size.
fn wrap(t: &Text) -> Vec<String> {
    let max = ((t.w / (FS * 0.5)) as usize).max(1);
    let mut out = vec![];
    for para in t.s.split('\n') {
        let mut l = String::new();
        for word in para.split(' ') {
            if !l.is_empty() && l.chars().count() + 1 + word.chars().count() > max {
                out.push(std::mem::take(&mut l));
            } else if !l.is_empty() {
                l.push(' ');
            }
            l += word;
        }
        out.push(l);
    }
    out
}

/// A PDF string literal in WinAnsiEncoding; glyphs outside it are dropped.
fn pdf_str(s: &str) -> String {
    let mut o = String::from("(");
    for c in s.chars() {
        let b = match c {
            '\u{2018}' => 0x91,
            '\u{2019}' => 0x92,
            '\u{201c}' => 0x93,
            '\u{201d}' => 0x94,
            '\u{2022}' => 0x95,
            '\u{2013}' => 0x96,
            '\u{2014}' => 0x97,
            '\u{2026}' => 0x85,
            ' '..='~' | '\u{a0}'..='\u{ff}' => c as u32 as u8,
            _ => continue,
        };
        match b {
            b'(' | b')' | b'\\' => o.extend(['\\', b as char]),
            0x80.. => o += &format!("\\{b:03o}"),
            _ => o.push(b as char),
        }
    }
    o + ")"
}

/// Built-in template lines (Blank, lined, grid, dots; others blank), tiled down to `h`.
fn template(c: &mut String, name: &str, h: f32) {
    let (step, dots, cols) = match name {
        n if n.contains("Dots") => (if n.contains("large") { 104.0 } else { 52.0 }, true, true),
        n if n.contains("Grid") => (70.0, false, true),
        n if n.contains("Line") => (70.0, false, false),
        _ => return,
    };
    *c += "q 0.78 g 0.78 G 1 w ";
    let mut y = step;
    while y < h {
        if dots {
            let mut x = step;
            while x < W {
                *c += &format!("{x:.0} {y:.0} m {x:.0} {y:.0} l ");
                x += step;
            }
        } else {
            *c += &format!("0 {y:.0} m {W} {y:.0} l ");
        }
        y += step;
    }
    if cols && !dots {
        let mut x = step;
        while x < W {
            *c += &format!("{x:.0} 0 m {x:.0} {h:.0} l ");
            x += step;
        }
    }
    *c += if dots { "4 w S Q\n" } else { "S Q\n" };
}

fn rgb(s: &Stroke) -> (f32, f32, f32) {
    if let Some(c) = s.argb.filter(|_| s.color == 9) {
        let f = |sh: u32| ((c >> sh) & 0xff) as f32 / 255.0;
        return (f(16), f(8), f(0));
    }
    let hex: u32 = match s.color {
        1 | 8 => 0x7d7d7d,
        2 => 0xffffff,
        3 | 13 => 0xfbe85b,
        4 | 10 => 0x5fbf5f,
        5 | 12 => 0xf06bb0,
        6 => 0x3b6fe0,
        7 => 0xd9342b,
        11 => 0x4fc4d8,
        _ => 0x000000,
    };
    let f = |sh: u32| ((hex >> sh) & 0xff) as f32 / 255.0;
    (f(16), f(8), f(0))
}

/// Draws the page's typed text (`lines`: `p.lines()`) and strokes in device px; `gs` names the
/// highlighter's ExtGState (CA `HL_ALPHA`) and `font` `FONT` in `FONT_ENCODING` in the resources.
pub fn ink(c: &mut String, p: &Page, lines: &[String], gs: &str, font: &str) {
    if let Some(t) = &p.text {
        *c += &format!(
            "BT 0 g /{font} {FS} Tf {LH} TL 1 0 0 -1 {:.1} {:.1} Tm ",
            t.x, t.y
        );
        for l in lines {
            *c += &pdf_str(l);
            *c += "'\n"; // next line, then show
        }
        *c += "ET\n";
    }
    for s in &p.strokes {
        if s.tool == 8 {
            continue; // eraser area: the tablet already removed what it covered
        }
        let hl = matches!(s.tool, 5 | 18 | 23);
        let (r, g, b) = if s.tool == 6 { (1.0, 1.0, 1.0) } else { rgb(s) };
        if hl {
            *c += &format!("q /{gs} gs ");
        }
        *c += &format!("{r:.3} {g:.3} {b:.3} RG {:.1} w ", s.width.max(1.0));
        for (i, (x, y)) in s.pts.iter().enumerate() {
            *c += &format!("{x:.1} {y:.1} {} ", if i == 0 { "m" } else { "l" });
        }
        *c += if s.pts.len() == 1 { "h S" } else { "S" };
        *c += if hl { " Q\n" } else { "\n" };
    }
}

/// One PDF page per entry, with its template name; `None` is a page that was never written on.
pub fn pdf(pages: &[(Option<Page>, String)]) -> Vec<u8> {
    labelled_pdf(pages, &[])
}

/// `pdf` with `labels[i]` printed in grey in a band added below page i, clear of its ink.
pub fn labelled_pdf(pages: &[(Option<Page>, String)], labels: &[String]) -> Vec<u8> {
    let mut objs: Vec<Vec<u8>> = vec![
        vec![],
        vec![],
        format!("<</Type/ExtGState/CA {HL_ALPHA}>>").into_bytes(),
        format!("<</Type/Font/Subtype/Type1/BaseFont/{FONT}/Encoding/{FONT_ENCODING}>>")
            .into_bytes(),
    ];
    let mut kids = vec![];
    let blank = Page::default();
    for (i, (p, tpl)) in pages.iter().enumerate() {
        let p = p.as_ref().unwrap_or(&blank);
        let lines = p.lines();
        // v6 pages scroll down: grow the page to the lowest stroke or text line
        let h = p
            .strokes
            .iter()
            .flat_map(|s| s.pts.iter().map(|q| q.1 + s.width))
            .chain(p.text.iter().map(|t| t.y + lines.len() as f32 * LH))
            .fold(H, f32::max)
            + labels.get(i).map_or(0.0, |_| LH);
        let mut c = format!("{PT} 0 0 {} 0 {} cm 1 J 1 j\n", -PT, h * PT);
        template(&mut c, tpl, h);
        ink(&mut c, p, &lines, "A", "F1");
        if let Some(l) = labels.get(i) {
            // the page is drawn upside down (`cm` above): the text matrix turns it back
            let y = h - FS * 0.6;
            c += &format!(
                "BT 0.5 g /F1 {FS} Tf 1 0 0 -1 {FS} {y:.1} Tm {} Tj ET\n",
                pdf_str(l)
            );
        }
        let mut z = ZlibEncoder::new(vec![], Compression::default());
        z.write_all(c.as_bytes()).expect("write to Vec");
        let z = z.finish().expect("write to Vec");
        let n = objs.len() + 1;
        let mut stream = format!("<</Length {}/Filter/FlateDecode>>stream\n", z.len()).into_bytes();
        stream.extend(z);
        stream.extend(b"\nendstream");
        objs.push(stream);
        objs.push(
            format!(
                "<</Type/Page/Parent 2 0 R/MediaBox[0 0 {:.1} {:.1}]/Contents {n} 0 R/Resources<</ExtGState<</A 3 0 R>>/Font<</F1 4 0 R>>>>>>",
                W * PT,
                h * PT
            )
            .into_bytes(),
        );
        kids.push(format!("{} 0 R", n + 1));
    }
    objs[0] = b"<</Type/Catalog/Pages 2 0 R>>".to_vec();
    objs[1] = format!(
        "<</Type/Pages/Kids[{}]/Count {}>>",
        kids.join(" "),
        kids.len()
    )
    .into_bytes();
    let mut out = b"%PDF-1.4\n".to_vec();
    let mut xref = format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1);
    for (i, o) in objs.iter().enumerate() {
        xref += &format!("{:010} 00000 n \n", out.len());
        out.extend(format!("{} 0 obj\n", i + 1).bytes());
        out.extend(o);
        out.extend(b"\nendobj\n");
    }
    let start = out.len();
    out.extend(xref.bytes());
    out.extend(
        format!(
            "trailer\n<</Size {}/Root 1 0 R>>\nstartxref\n{start}\n%%EOF\n",
            objs.len() + 1
        )
        .bytes(),
    );
    out
}

/// Visible (page id, template name) in order, from a `.content` file (firmware 3.x `cPages`, else
/// the old `pages`, whose templates live elsewhere and draw blank).
pub fn page_ids(content: &[u8]) -> Vec<(String, String)> {
    let v: serde_json::Value = serde_json::from_slice(content).unwrap_or_default();
    let s = |v: &serde_json::Value| v.as_str().unwrap_or_default().to_string();
    if let Some(ps) = c_pages(&v) {
        return ps
            .iter()
            .map(|p| (s(&p["id"]), s(&p["template"]["value"])))
            .collect();
    }
    v["pages"]
        .as_array()
        .map(|a| a.iter().map(|p| (s(p), String::new())).collect())
        .unwrap_or_default()
}

/// The visible firmware 3.x `cPages`, in order.
fn c_pages(v: &serde_json::Value) -> Option<Vec<&serde_json::Value>> {
    let mut ps: Vec<_> = (v["cPages"]["pages"].as_array()?.iter())
        .filter(|p| p["deleted"]["value"].as_i64().unwrap_or(0) == 0)
        .collect();
    ps.sort_by_key(|p| p["idx"]["value"].as_str().unwrap_or_default());
    Some(ps)
}

/// For an imported PDF, from its `.content`: visible (page id, 0-based original page it shows;
/// `None` = inserted on the tablet) in order, and whether the document is shown in landscape.
/// `cPages` carry `redir` (none at all: page i shows page i), older files `pages` with
/// `redirectionPageMap` (-1 = inserted).
pub fn pdf_page_ids(content: &[u8]) -> (Vec<(String, Option<usize>)>, bool) {
    let v: serde_json::Value = serde_json::from_slice(content).unwrap_or_default();
    let landscape = v["orientation"] == "landscape";
    let s = |v: &serde_json::Value| v.as_str().unwrap_or_default().to_string();
    let idx = |v: &serde_json::Value| usize::try_from(v.as_i64()?).ok();
    if let Some(ps) = c_pages(&v) {
        let redir = ps.iter().any(|p| p["redir"]["value"].is_i64());
        let ids = ps.iter().enumerate().map(|(i, p)| {
            let r = redir.then(|| idx(&p["redir"]["value"]));
            (s(&p["id"]), r.unwrap_or(Some(i)))
        });
        return (ids.collect(), landscape);
    }
    let map = v["redirectionPageMap"].as_array();
    let ids = v["pages"].as_array().into_iter().flatten().enumerate();
    // an entry missing or not a number: page i shows page i; only a negative one means inserted
    let ids = ids.map(|(i, p)| {
        let r = map.and_then(|m| m.get(i)?.as_i64());
        (s(p), r.map_or(Some(i), |r| usize::try_from(r).ok()))
    });
    (ids.collect(), landscape)
}

#[cfg(test)]
pub mod tests {
    use super::*;

    fn sb(b: &mut Vec<u8>, idx: u8, body: &[u8]) {
        b.push(idx << 4 | 0xc);
        b.extend((body.len() as u32).to_le_bytes());
        b.extend(body);
    }

    fn file(blocks: &[(u8, Vec<u8>)]) -> Vec<u8> {
        let mut f = HEADER.to_vec();
        f.resize(HEADER_LEN, b' ');
        for (kind, blk) in blocks {
            f.extend((blk.len() as u32).to_le_bytes());
            f.extend([0, 2, 2, *kind]);
            f.extend(blk);
        }
        f
    }

    /// A RootText block whose CRDT items are stored out of reading order, one deleted.
    fn text() -> Vec<u8> {
        let id = |b: &mut Vec<u8>, i: u8, p2: u8| b.extend([i << 4 | 0xf, 1, p2]);
        let item = |me: u8, left: u8, right: u8, del: u32, s: &str| {
            let mut v = vec![];
            id(&mut v, 2, me);
            for (i, x) in [(3, left), (4, right)] {
                v.extend([i << 4 | 0xf, u8::from(x > 0), x]);
            }
            v.push(5 << 4 | 4);
            v.extend(del.to_le_bytes());
            if !s.is_empty() {
                let mut t = vec![s.len() as u8, 1];
                t.extend(s.bytes());
                sb(&mut v, 6, &t);
            }
            let mut o = vec![];
            sb(&mut o, 0, &v);
            o
        };
        let mut items = vec![4];
        items.extend(item(10, 7, 0, 0, "lo"));
        items.extend(item(20, 11, 0, 1, ""));
        items.extend(item(21, 20, 0, 0, " (\u{e9}\u{4e2d})"));
        items.extend(item(5, 0, 0, 0, "Hel"));
        let (mut a, mut b, mut c) = (vec![], vec![], vec![]);
        sb(&mut a, 1, &items);
        sb(&mut b, 1, &a);
        let mut fmt = vec![];
        sb(&mut fmt, 1, &[0]);
        sb(&mut b, 2, &fmt);
        id(&mut c, 1, 0);
        sb(&mut c, 2, &b);
        let mut pos = (-468f64).to_le_bytes().to_vec();
        pos.extend(234f64.to_le_bytes());
        sb(&mut c, 3, &pos);
        c.push(4 << 4 | 4);
        c.extend(936f32.to_le_bytes());
        file(&[(7, c)])
    }

    /// One fineliner stroke with two points, built like the tablet writes it.
    pub fn v6() -> Vec<u8> {
        let id = |b: &mut Vec<u8>, i: u8| b.extend([i << 4 | 0xf, 0, 1]);
        let mut pts = vec![];
        for x in [-702f32, 100.0] {
            pts.extend(x.to_le_bytes());
            pts.extend(50f32.to_le_bytes());
            pts.extend(0u16.to_le_bytes());
            pts.extend(8u16.to_le_bytes()); // 2 px
            pts.extend([0, 255]);
        }
        let mut item = vec![3, 1 << 4 | 4];
        item.extend(17u32.to_le_bytes());
        item.push(2 << 4 | 4);
        item.extend(0u32.to_le_bytes());
        item.push(3 << 4 | 8);
        item.extend(1f64.to_le_bytes());
        item.push(4 << 4 | 4);
        item.extend(0f32.to_le_bytes());
        item.push(5 << 4 | 0xc);
        item.extend((pts.len() as u32).to_le_bytes());
        item.extend(&pts);
        id(&mut item, 6);
        let mut blk = vec![];
        for i in 1..=4 {
            id(&mut blk, i);
        }
        blk.push(5 << 4 | 4);
        blk.extend(0u32.to_le_bytes());
        blk.push(6 << 4 | 0xc);
        blk.extend((item.len() as u32).to_le_bytes());
        blk.extend(&item);
        file(&[(5, blk)])
    }

    #[test]
    fn reads_a_v6_stroke_and_writes_a_pdf() {
        let p = page(&v6()).unwrap();
        let s = &p.strokes;
        assert_eq!(s.len(), 1);
        assert_eq!((s[0].tool, s[0].width, s[0].pts[0]), (17, 2.0, (0.0, 50.0)));
        assert!(page(b"reMarkable .lines file, version=5          ").is_none());
        let mut e = page(&v6()).unwrap();
        e.strokes[0].tool = 8; // an eraser area alone draws nothing
        assert!(p.has_ink() && !e.has_ink());
        let p = pdf(&[(Some(p), "P Grid medium".into()), (None, "Blank".into())]);
        let t = String::from_utf8_lossy(&p);
        assert!(t.starts_with("%PDF-1.4") && t.ends_with("%%EOF\n"));
        assert!(t.contains("/Count 2"));
    }

    #[test]
    fn orders_crdt_text_and_drops_deleted() {
        let t = page(&text()).unwrap().text.unwrap();
        assert_eq!(t.s, "Hello (\u{e9}\u{4e2d})");
        assert_eq!((t.x, t.y, t.w), (234.0, 234.0, 936.0));
        assert_eq!(pdf_str(&t.s), "(Hello \\(\\351\\))");
        let lines = wrap(&Text {
            s: "aaaa bbbb cc\nd".into(),
            w: FS * 0.5 * 9.0,
            ..t
        });
        assert_eq!(lines, ["aaaa bbbb", "cc", "d"]);
        // a truncated block keeps the strokes and drops the text
        let mut f = text();
        f.truncate(f.len() - 30);
        let n = f.len() - HEADER_LEN - 8;
        f[HEADER_LEN..HEADER_LEN + 4].copy_from_slice(&(n as u32).to_le_bytes());
        assert!(page(&f).unwrap().text.is_none());
    }

    #[test]
    fn draws_built_in_templates() {
        let draw = |n: &str| {
            let mut c = String::new();
            template(&mut c, n, H * 2.0);
            c
        };
        assert!(draw("Blank").is_empty() && draw("abc:p").is_empty());
        assert_eq!(
            draw("P Lines medium").matches(" m ").count(),
            (H * 2.0 / 70.0) as usize
        );
        assert!(draw("P Dots S").contains("4 w S"));
        assert!(
            draw("P Grid small").matches(" m ").count()
                > draw("P Lines medium").matches(" m ").count()
        );
    }

    #[test]
    fn orders_pages_and_drops_deleted() {
        let c = br#"{"cPages":{"pages":[{"id":"b","idx":{"value":"bb"}},{"id":"x","idx":{"value":"ab"},"deleted":{"value":1}},{"id":"a","idx":{"value":"ba"}}]}}"#;
        let c2 = br#"{"cPages":{"pages":[{"id":"a","idx":{"value":"a"},"template":{"value":"P Dots S"}}]}}"#;
        let ids = |c: &[u8]| page_ids(c).into_iter().map(|p| p.0).collect::<Vec<_>>();
        assert_eq!(ids(c), ["a", "b"]);
        assert_eq!(ids(br#"{"pages":["p1","p2"]}"#), ["p1", "p2"]);
        assert_eq!(page_ids(c2)[0].1, "P Dots S");
    }

    #[test]
    fn maps_tablet_pages_to_the_pdf_pages_they_show() {
        // "<page id><original page shown, - if inserted>", then L if in landscape
        let got = |c: &str| {
            let (ps, land) = pdf_page_ids(c.as_bytes());
            let ps = ps
                .into_iter()
                .map(|(p, i)| p + &i.map_or("-".into(), |i| i.to_string()));
            ps.chain(land.then(|| "L".into()))
                .collect::<Vec<_>>()
                .join(" ")
        };
        // cPages: `redir` per page, ordered by idx; one without `redir` was inserted on the tablet
        let c = r#"{"orientation":"landscape","cPages":{"pages":[
            {"id":"c","idx":{"value":"c"},"redir":{"value":0}},
            {"id":"x","idx":{"value":"b"},"redir":{"value":1},"deleted":{"value":1}},
            {"id":"a","idx":{"value":"a"},"redir":{"value":2}},
            {"id":"n","idx":{"value":"b"}}]}}"#;
        assert_eq!(got(c), "a2 n- c0 L");
        // no `redir` anywhere: page i shows page i
        let c = r#"{"cPages":{"pages":[{"id":"b","idx":{"value":"b"}},{"id":"a","idx":{"value":"a"}}]}}"#;
        assert_eq!(got(c), "a0 b1");
        // older files: `pages` and `redirectionPageMap`, -1 for an inserted page; an entry missing
        // or not a number shows its own page
        let c = r#"{"orientation":"portrait","pages":["p","q","r"],"redirectionPageMap":[1,-1,0]}"#;
        assert_eq!(got(c), "p1 q- r0");
        assert_eq!(got(r#"{"pages":["p","q"]}"#), "p0 q1");
        let c = r#"{"pages":["p","q","r"],"redirectionPageMap":[-1,"x"]}"#;
        assert_eq!(got(c), "p- q1 r2");
        assert_eq!(got("not json"), "");
    }
}
