//! Tablet ink on an imported PDF -> the PDF with that ink drawn over its pages (an "annotated
//! version"). A page's own content streams stay untouched: they are fenced in `q`/`Q` and a new
//! stream drawing the ink is appended. Pages follow the tablet's order, so pages inserted on the
//! tablet appear and pages deleted there are left out.
//! shortcut: the tablet shows a page fitted inside the screen, centred, top-aligned; user zoom and
//! scroll offsets (`.content` zoomMode/customZoom*) are ignored. A page deleted on the tablet
//! that outlines, destinations, links or the structure tree still point to stays in the file (as
//! an object no page list reaches), and so do those pointers.

use crate::notebook::{self, Page, H, W};
use lopdf::content::Content;
use lopdf::{dictionary, Dictionary, Document, Object, ObjectId, Stream};
use std::collections::HashMap;
use std::io::Read;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::Semaphore;

/// Inheritable page attributes (PDF 32000 7.7.3.4), copied onto each page as the tree is flattened.
const INHERITED: [&[u8]; 4] = [b"MediaBox", b"CropBox", b"Rotate", b"Resources"];
const LETTER: [f32; 4] = [0.0, 0.0, 612.0, 792.0]; // MediaBox is required; a broken file gets this
const GS: &str = "RmshelfA"; // resource names unlikely to clash with the page's own
const FONT: &str = "RmshelfF";

/// `original` with each tablet page's ink drawn over the PDF page it shows, saved compact (xref
/// streams; a signature does not survive). `pages`: the visible tablet pages in order, each with
/// the 0-based original page it shows (`None`: inserted on the tablet) and its ink; `landscape`:
/// the tablet shows the document turned. The output has the tablet's pages in its order: original
/// pages it does not show are left out, a page it shows twice appears twice. `Ok(None)`: no ink
/// drawn, so the original stays as is, even if the tablet reordered or deleted pages: only ink
/// makes an annotated version.
pub fn annotate_pdf(
    original: &[u8],
    pages: &[(Option<usize>, Option<Page>)],
    landscape: bool,
) -> lopdf::Result<Option<Vec<u8>>> {
    fn inked(p: &Option<Page>) -> Option<&Page> {
        p.as_ref().filter(|p| p.has_ink())
    }
    if !pages.iter().any(|p| inked(&p.1).is_some()) {
        return Ok(None); // the common case: no PDF parse at all
    }
    let mut doc = Document::load_mem(original)?;
    let src: Vec<ObjectId> = doc.page_iter().collect();
    let root = doc.catalog()?.get(b"Pages")?.as_reference()?;
    let (mut kids, mut drawn) = (vec![], false);
    // per original page: its flattened dictionary before any ink, to copy for a repeated showing
    let mut first: HashMap<ObjectId, Dictionary> = HashMap::new();
    let mut c = Cache {
        landscape,
        ..Default::default()
    };
    // an inserted page takes the size (as shown) of the page before it, the first page's if none
    let size = |doc: &Document, id| {
        let (rotate, [x0, y0, x1, y1]) = shown(doc, id);
        let (w, h) = (x1 - x0, y1 - y0);
        let (w, h) = if rotate % 180 == 0 { (w, h) } else { (h, w) };
        Object::from([0.0, 0.0, w, h].map(Object::from).to_vec())
    };
    let mut last = src.first().map(|&id| size(&doc, id));
    for (redir, p) in pages {
        let id = match redir {
            Some(i) => match src.get(*i) {
                None => continue, // past the last page
                Some(&id) => match first.get(&id) {
                    // shown again: a copy sharing its content, which can carry its own ink; an
                    // annotation may belong to one page only, so the copy has none
                    Some(d) => {
                        let mut d = d.clone();
                        d.remove(b"Annots");
                        doc.add_object(d)
                    }
                    None => {
                        flatten(&mut doc, id, root, &mut c)?;
                        first.insert(id, doc.get_dictionary(id)?.clone());
                        id
                    }
                },
            },
            None => {
                let media = last
                    .clone()
                    .unwrap_or_else(|| LETTER.map(Object::from).to_vec().into());
                doc.add_object(dictionary! {
                    "Type" => "Page", "Parent" => root, "MediaBox" => media, "Resources" => dictionary! {},
                })
            }
        };
        last = Some(size(&doc, id));
        if let Some(p) = inked(p) {
            draw(&mut doc, id, p, &mut c)?;
            drawn = true;
        }
        kids.push(Object::from(id));
    }
    if !drawn {
        return Ok(None); // ink only past the last page
    }
    let tree = doc.get_dictionary_mut(root)?;
    tree.set("Count", kids.len() as i64);
    tree.set("Kids", kids);
    for k in INHERITED {
        tree.remove(k); // each page carries its own now
    }
    doc.prune_objects(); // pages deleted on the tablet and the old intermediate tree nodes
    let mut out = vec![];
    doc.save_modern(&mut out)?;
    Ok(Some(out))
}

/// What one `annotate_pdf` run reuses: inherited dictionaries made objects, per tree node and key
/// (see `flatten`), and each content stream's `depth`, as pages may share streams.
#[derive(Default)]
struct Cache {
    landscape: bool,
    shared: HashMap<(ObjectId, &'static [u8]), Object>,
    depths: HashMap<ObjectId, Option<(i64, i64)>>,
}

/// Page `id`'s attribute `key`, from the page or the nearest page tree node that has it, with
/// that node; a reference stays one (`deref` follows it).
fn inherited_at(doc: &Document, id: ObjectId, key: &[u8]) -> Option<(ObjectId, Object)> {
    let mut at = id;
    for _ in 0..64 {
        let d = doc.get_dictionary(at).ok()?;
        if let Ok(v) = d.get(key) {
            return Some((at, v.clone()));
        }
        at = d.get(b"Parent").ok()?.as_reference().ok()?;
    }
    None
}

fn inherited(doc: &Document, id: ObjectId, key: &[u8]) -> Option<Object> {
    inherited_at(doc, id, key).map(|v| v.1)
}

fn deref(doc: &Document, o: Object) -> Option<Object> {
    Some(doc.dereference(&o).ok()?.1.clone())
}

/// Makes page `id` a direct child of `root`, keeping what it inherited from the old tree. A
/// dictionary a tree node held directly becomes one object its pages refer to, not a copy on each.
fn flatten(doc: &mut Document, id: ObjectId, root: ObjectId, c: &mut Cache) -> lopdf::Result<()> {
    let mut vals = vec![];
    for k in INHERITED {
        match inherited_at(doc, id, k) {
            Some((at, v @ Object::Dictionary(_))) if at != id => {
                let e = c.shared.entry((at, k));
                vals.push((k, e.or_insert_with(|| doc.add_object(v).into()).clone()));
            }
            Some((at, v)) if at != id => vals.push((k, v)),
            _ => {}
        }
    }
    let page = doc.get_dictionary_mut(id)?;
    for (k, v) in vals {
        page.set(k, v);
    }
    page.set("Parent", root);
    Ok(())
}

/// A rectangle as `[llx lly urx ury]`, normalised; None if it is not four numbers.
fn rect(doc: &Document, o: Object) -> Option<[f32; 4]> {
    let n: Vec<f32> = (o.as_array().ok()?.iter())
        .filter_map(|v| doc.dereference(v).ok()?.1.as_float().ok())
        .collect();
    let [x0, y0, x1, y1] = n[..] else { return None };
    Some([x0.min(x1), y0.min(y1), x0.max(x1), y0.max(y1)])
}

/// The page's rotation (0/90/180/270, clockwise) and visible box (CropBox clipped to the MediaBox).
fn shown(doc: &Document, id: ObjectId) -> (i64, [f32; 4]) {
    let get = |k: &[u8]| inherited(doc, id, k).and_then(|o| deref(doc, o));
    let bx = |k: &[u8]| get(k).and_then(|o| rect(doc, o));
    let media = bx(b"MediaBox").unwrap_or(LETTER);
    let [a, b, c, d] = media;
    let crop = bx(b"CropBox").map(|[x0, y0, x1, y1]| [x0.max(a), y0.max(b), x1.min(c), y1.min(d)]);
    let crop = crop.filter(|r| r[0] < r[2] && r[1] < r[3]).unwrap_or(media);
    let r = get(b"Rotate").and_then(|o| o.as_i64().ok()).unwrap_or(0);
    let r = r.rem_euclid(360);
    (if r % 90 == 0 { r } else { 0 }, crop)
}

/// The matrix from tablet px (as `notebook::page` reads them: the page's centre at x = W/2, y down
/// from its top) to PDF user space: the page as shown (`crop` turned by `rotate`) is fitted inside
/// the tablet screen (turned if `landscape`), centred and top-aligned.
fn matrix(rotate: i64, crop: [f32; 4], landscape: bool) -> [f32; 6] {
    let [x0, y0, x1, y1] = crop;
    let (w, h) = (x1 - x0, y1 - y0);
    let (dw, dh) = if rotate % 180 == 0 { (w, h) } else { (h, w) };
    let (cw, ch) = if landscape { (H, W) } else { (W, H) };
    let k = (dw / cw).max(dh / ch); // pt per tablet px
    let m = dw / 2.0 - k * W / 2.0; // tablet x = W/2 lands on the shown page's centre
    match rotate {
        90 => [0.0, k, k, 0.0, x0, y0 + m],
        180 => [-k, 0.0, 0.0, k, x1 - m, y0],
        270 => [0.0, -k, -k, 0.0, x1, y1 - m],
        _ => [k, 0.0, 0.0, -k, x0 + m, y1],
    }
}

/// The `q`/`Q` balance of content stream `id` and the lowest it reaches on the way (negative: it
/// restores a state saved before it), counted up to the first operator it cannot parse, as viewers
/// draw no further either; None if it cannot be read.
fn depth(doc: &Document, id: ObjectId) -> Option<(i64, i64)> {
    let s = doc.get_object(id).ok()?.as_stream().ok()?;
    let data = match s.decompressed_content_with_limit(lopdf::DEFAULT_MAX_DECOMPRESSED_SIZE) {
        Err(lopdf::Error::Decompress(lopdf::DecompressError::MemoryLimitExceeded { .. })) => None?,
        Err(_) => s.content.clone(), // as `Document::get_page_content` reads it
        Ok(d) => d,
    };
    let ops = Content::decode_iter(&data).map_while(Result::ok);
    Some(ops.fold((0, 0), |(d, m), op| match op.operator.as_str() {
        "q" => (d + 1, m),
        "Q" => (d - 1, m.min(d - 1)),
        _ => (d, m),
    }))
}

/// Appends the ink of `p` to page `id`. Its own content is fenced in `q`s (one more for every
/// `Q` it has too many) and the ink first restores every state it left saved, so a graphics state
/// it leaves changed cannot move the ink; its resources gain the ink's font and ExtGState.
fn draw(doc: &mut Document, id: ObjectId, p: &Page, c: &mut Cache) -> lopdf::Result<()> {
    let streams = doc.get_page_contents(id);
    let (mut d, mut low) = (Some(0), 0);
    for &s in &streams {
        let sd = *c.depths.entry(s).or_insert_with(|| depth(doc, s));
        d = d.zip(sd).map(|(d, (cd, cm))| {
            low = low.min(d + cm);
            d + cd
        });
    }
    // an unreadable stream: fence once, as if balanced (what a viewer draws of it is unknown too)
    if d.is_none() {
        tracing::warn!("page content unreadable: ink fenced as if it were balanced");
    }
    let (extra, d) = d.map_or((0, 0), |d| (-low as usize, d));
    let (rotate, crop) = shown(doc, id);
    let [a, b, cc, e, f, g] = matrix(rotate, crop, c.landscape);
    let mut s = "Q ".repeat((1 + extra as i64 + d) as usize);
    s += &format!("q {a} {b} {cc} {e} {f} {g} cm 1 J 1 j\n");
    notebook::ink(&mut s, p, &p.lines(), GS, FONT);
    let mut ink = Stream::new(Dictionary::new(), s.into_bytes());
    ink.compress()?;
    // a resource dictionary, inherited or nested, may be a reference; a damaged one (not a
    // dictionary) is treated as empty, as viewers do
    let dict = |o: Option<&Object>| -> Dictionary {
        let o = o.and_then(|o| doc.dereference(o).ok()?.1.as_dict().ok().cloned());
        o.unwrap_or_default()
    };
    let mut res = dict(inherited(doc, id, b"Resources").as_ref());
    let gs = dictionary! { "Type" => "ExtGState", "CA" => notebook::HL_ALPHA };
    let font = dictionary! {
        "Type" => "Font", "Subtype" => "Type1", "BaseFont" => notebook::FONT,
        "Encoding" => notebook::FONT_ENCODING,
    };
    for (cat, name, v) in [("ExtGState", GS, gs), ("Font", FONT, font)] {
        let mut sub = dict(res.get(cat.as_bytes()).ok());
        sub.set(name, v);
        res.set(cat, sub);
    }
    let q = Stream::new(Dictionary::new(), "q\n".repeat(1 + extra).into_bytes());
    let mut contents = vec![Object::from(doc.add_object(q))];
    contents.extend(streams.into_iter().map(Object::from));
    contents.push(doc.add_object(ink).into());
    let page = doc.get_dictionary_mut(id)?;
    page.set("Contents", contents);
    page.set("Resources", res);
    Ok(())
}

/// A worker still running after this is killed; even a large PDF takes seconds.
const WORKER_TIMEOUT: Duration = Duration::from_secs(60);
/// How long a job waits for a free worker before the caller serves the original instead.
const SLOT_WAIT: Duration = Duration::from_secs(5);

#[derive(Debug)]
pub enum WorkerError {
    /// Both workers stayed busy: worth trying again later.
    Busy,
    /// The worker failed on this input (lopdf error, crash, timeout): it would fail again.
    Failed(String),
}

/// `annotate_pdf` in a child process (this binary run as `annotate-worker <out>`): the release
/// build aborts on panic, so a PDF that makes lopdf panic, loop or overflow its stack must take
/// down the child only, never the server. `pages` carry the raw `.rm` files, decoded in the
/// child. `out`: where the child writes the result (the caller removes it).
pub async fn isolated(
    original: &[u8],
    pages: &[(Option<usize>, Option<impl AsRef<[u8]>>)],
    landscape: bool,
    out: &Path,
) -> Result<Option<Vec<u8>>, WorkerError> {
    // each worker holds a whole PDF in memory: a burst of downloads waits, but not for long
    static SLOTS: Semaphore = Semaphore::const_new(2);
    let slot = tokio::time::timeout(SLOT_WAIT, SLOTS.acquire()).await;
    let _slot = slot.map_err(|_| WorkerError::Busy)?;
    let head = encode(pages, landscape);
    let job = run(worker(), &[&head, original], out, WORKER_TIMEOUT).await;
    job.map_err(WorkerError::Failed)
}

/// The running binary: on Linux `/proc/self/exe` still reaches it after an in-place upgrade
/// replaced the file (whose new job format might differ), where `current_exe` would not.
fn exe() -> std::path::PathBuf {
    match cfg!(target_os = "linux") {
        true => "/proc/self/exe".into(),
        false => std::env::current_exe().unwrap_or_else(|_| "rmshelf".into()),
    }
}

/// The child gets no environment: it parses untrusted PDFs and needs none of the server's secrets.
#[cfg(not(test))]
fn worker() -> Command {
    let mut c = Command::new(exe());
    c.env_clear().arg("annotate-worker");
    c
}

/// Under `cargo test` this binary is the test harness: it runs the `worker` test instead.
#[cfg(test)]
fn worker() -> Command {
    let mut c = Command::new(exe());
    c.args([
        "annotate::tests::worker",
        "--exact",
        "--quiet",
        "--nocapture",
    ]);
    c.env_clear().env("RMSHELF_ANNOTATE_WORKER", "1");
    c
}

async fn run(
    mut cmd: Command,
    input: &[&[u8]],
    out: &Path,
    limit: Duration,
) -> Result<Option<Vec<u8>>, String> {
    cmd.arg(out).stdin(Stdio::piped()).stdout(Stdio::null());
    let mut child = (cmd.stderr(Stdio::piped()).kill_on_drop(true).spawn())
        .map_err(|e| format!("worker: {e}"))?;
    let pipes = child.stdin.take().zip(child.stderr.take());
    let (mut stdin, stderr) = pipes.ok_or("worker: no pipes")?;
    let feed = async move {
        for part in input {
            stdin.write_all(part).await?;
        }
        Ok::<_, std::io::Error>(()) // dropping stdin ends the input
    };
    // the worker's message, for the caller's log; a longer one is cut
    let (mut stderr, mut why) = (stderr.take(4096), vec![]);
    let why_read = stderr.read_to_end(&mut why);
    let done = async { tokio::join!(feed, child.wait(), why_read) };
    // on timeout `child` is dropped here, which kills it
    let (fed, status, _) = (tokio::time::timeout(limit, done).await)
        .map_err(|_| format!("worker: no result after {}s", limit.as_secs()))?;
    let status = status.map_err(|e| format!("worker: {e}"))?;
    if !status.success() {
        let why = String::from_utf8_lossy(&why);
        return Err(format!("worker failed: {status}: {}", why.trim()));
    }
    fed.map_err(|e| format!("worker input: {e}"))?;
    let b = tokio::fs::read(out).await;
    let b = b.map_err(|e| format!("worker output: {e}"))?;
    Ok((!b.is_empty()).then_some(b))
}

/// The job's head: `[landscape u8][page count u64]`, per page `[redir u64][.rm length u64][.rm]`
/// (u64::MAX: none). The original PDF follows it.
fn encode(pages: &[(Option<usize>, Option<impl AsRef<[u8]>>)], landscape: bool) -> Vec<u8> {
    let mut b = vec![u8::from(landscape)];
    b.extend((pages.len() as u64).to_le_bytes());
    for (redir, rm) in pages {
        b.extend(redir.map_or(u64::MAX, |r| r as u64).to_le_bytes());
        let rm = rm.as_ref().map(AsRef::as_ref);
        b.extend(rm.map_or(u64::MAX, |r| r.len() as u64).to_le_bytes());
        b.extend(rm.unwrap_or_default());
    }
    b
}

type Job<'a> = (Vec<(Option<usize>, Option<Page>)>, bool, &'a [u8]);

fn decode(mut b: &[u8]) -> Option<Job<'_>> {
    fn num(b: &mut &[u8]) -> Option<u64> {
        let (n, rest) = b.split_first_chunk::<8>()?;
        *b = rest;
        Some(u64::from_le_bytes(*n))
    }
    let (&landscape, rest) = b.split_first()?;
    b = rest;
    let mut pages = vec![];
    for _ in 0..num(&mut b)? {
        let redir = num(&mut b)?;
        let ink = match num(&mut b)? {
            u64::MAX => None,
            n => {
                let (rm, rest) = b.split_at_checked(usize::try_from(n).ok()?)?;
                b = rest;
                notebook::page(rm)
            }
        };
        pages.push(((redir != u64::MAX).then_some(redir as usize), ink));
    }
    Some((pages, landscape == 1, b))
}

/// The child side of `isolated`: the job on stdin, the PDF (empty: nothing drawn) to `out`.
pub fn worker_main(out: Option<&str>) -> i32 {
    let mut input = vec![];
    if let Err(e) = std::io::stdin().read_to_end(&mut input) {
        eprintln!("annotate-worker: {e}");
        return 2;
    }
    let (Some(out), Some((pages, landscape, original))) = (out, decode(&input)) else {
        eprintln!("annotate-worker: bad job");
        return 2;
    };
    let pdf = match annotate_pdf(original, &pages, landscape) {
        Ok(pdf) => pdf.unwrap_or_default(),
        Err(e) => {
            eprintln!("annotate-worker: {e}");
            return 1;
        }
    };
    match std::fs::write(out, pdf) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("annotate-worker: {e}");
            2
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub type Rect = Option<[f32; 4]>;

    /// Not a test: the child process `isolated` starts under `cargo test`.
    #[test]
    fn worker() {
        if std::env::var_os("RMSHELF_ANNOTATE_WORKER").is_some() {
            std::process::exit(worker_main(std::env::args().next_back().as_deref()));
        }
    }

    #[tokio::test]
    async fn the_worker_draws_like_in_process_and_its_failures_are_errors() {
        let dir = std::env::temp_dir().join(format!("rmshelf-annot-{}", crate::util::uuid()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("out");
        let pdf = pdf(&[(None, None, 0), (None, None, 90)]);
        let raw = [(Some(1), Some(notebook::tests::v6())), (Some(0), None)];
        let pages = raw
            .clone()
            .map(|(r, b)| (r, b.and_then(|b| notebook::page(&b))));
        let want = annotate_pdf(&pdf, &pages, true).unwrap();
        assert!(want.is_some());
        assert_eq!(isolated(&pdf, &raw, true, &out).await.unwrap(), want);
        // lopdf's error, a crash (as a panic aborts) and a hang are all errors
        // with lopdf's message from the worker's stderr
        let err = isolated(b"not a pdf", &raw, false, &out).await;
        let Err(WorkerError::Failed(err)) = err else {
            panic!("{err:?}")
        };
        assert!(err.starts_with("worker failed: exit status: 1: annotate-worker: "));
        let sh = |s: &str| {
            let mut c = Command::new("sh");
            c.args(["-c", s]);
            c
        };
        let ms = Duration::from_millis(300);
        let err = run(sh("kill -9 $$"), &[&[0; 1 << 20]], &out, ms).await;
        assert!(err.unwrap_err().contains("signal: 9"));
        let t = std::time::Instant::now();
        let err = run(sh("sleep 30"), &[], &out, ms).await.unwrap_err();
        assert!(err.contains("no result") && t.elapsed() < Duration::from_secs(5));
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A PDF of pages `(MediaBox, CropBox, Rotate)` below a page tree node holding the inherited
    /// MediaBox and Resources; page i's content is `% page i`.
    pub fn pdf(pages: &[(Rect, Rect, i64)]) -> Vec<u8> {
        let mut doc = Document::with_version("1.5");
        let (root, mid) = (doc.new_object_id(), doc.new_object_id());
        let rect = |r: [f32; 4]| Object::from(r.map(Object::from).to_vec());
        let mut kids = vec![];
        for (i, (media, crop, rot)) in pages.iter().enumerate() {
            let c = Stream::new(Dictionary::new(), format!("% page {i}\n").into_bytes());
            let mut d = dictionary! { "Type" => "Page", "Parent" => mid, "Rotate" => *rot };
            d.set("Contents", doc.add_object(c));
            media.map(|m| d.set("MediaBox", rect(m)));
            crop.map(|m| d.set("CropBox", rect(m)));
            kids.push(doc.add_object(d).into());
        }
        let res = dictionary! { "Font" => dictionary! { "F1" => dictionary! {} } };
        let mid_node = dictionary! {
            "Type" => "Pages", "Parent" => root, "Count" => kids.len() as i64, "Kids" => kids,
            "MediaBox" => rect(LETTER), "Resources" => res,
        };
        doc.objects.insert(mid, mid_node.into());
        let (n, kids) = (pages.len() as i64, vec![mid.into()]);
        let root_node = dictionary! { "Type" => "Pages", "Count" => n, "Kids" => kids };
        doc.objects.insert(root, root_node.into());
        let cat = doc.add_object(dictionary! { "Type" => "Catalog", "Pages" => root });
        doc.trailer.set("Root", cat);
        let mut out = vec![];
        doc.save_to(&mut out).unwrap();
        out
    }

    #[test]
    fn fits_the_shown_page_into_the_tablet() {
        let at = |rot, crop, (x, y): (f32, f32)| {
            let [a, b, c, d, e, f] = matrix(rot, crop, false);
            let r = |v: f32| (v * 10.0).round() / 10.0;
            (r(a * x + c * y + e), r(b * x + d * y + f))
        };
        let (tl, mid) = ((0.0, 0.0), (W / 2.0, 0.0));
        let (a4, narrow) = ([0.0, 0.0, 842.0, 595.0], [0.0, 0.0, 300.0, 792.0]);
        for (rot, crop, at_px, want) in [
            (0, LETTER, tl, (0.0, 792.0)),    // portrait Letter fills the width
            (0, a4, tl, (0.0, 595.0)), // landscape fits the width too, the screen's bottom empty
            (0, narrow, mid, (150.0, 792.0)), // a narrow page fits the height, centred
            (0, [100.0, 100.0, 400.0, 500.0], mid, (250.0, 500.0)), // the CropBox is shown
            (90, LETTER, tl, (0.0, 0.0)), // the shown top-left is where each rotation puts it
            (180, LETTER, tl, (612.0, 0.0)),
            (270, LETTER, tl, (612.0, 792.0)),
        ] {
            assert_eq!(at(rot, crop, at_px), want, "{rot} {crop:?} {at_px:?}");
        }
        // landscape: the screen is H wide and W high, still centred on x = W/2
        let land = |crop, (x, y): (f32, f32)| {
            let [a, b, c, d, e, f] = matrix(0, crop, true);
            let r = |v: f32| (v * 10.0).round() / 10.0 + 0.0;
            (r(a * x + c * y + e), r(b * x + d * y + f))
        };
        assert_eq!(land(LETTER, (W / 2.0, W)), (306.0, 0.0)); // a portrait page fits the height
        assert_eq!(land(a4, (W / 2.0 - H / 2.0, 0.0)), (0.0, 595.0)); // A4 landscape the width
    }

    fn ink() -> Option<Page> {
        notebook::page(&notebook::tests::v6())
    }

    /// Page `id`'s content streams, decompressed.
    fn streams(doc: &Document, id: ObjectId) -> Vec<String> {
        (doc.get_page_contents(id).into_iter())
            .map(|c| doc.get_object(c).and_then(Object::as_stream).unwrap())
            .map(|c| String::from_utf8(c.decompressed_content().unwrap_or_default()).unwrap())
            .collect()
    }

    #[test]
    fn draws_ink_on_the_tablets_pages_in_its_order() {
        let (a4, c) = ([0.0, 0.0, 842.0, 595.0], [100.0, 100.0, 700.0, 500.0]); // beyond Letter
        let (n, cut) = (None, [100.0, 100.0, 612.0, 500.0]);
        let head = [(n, n, 0), (Some(a4), n, 0), (n, n, 90)];
        let pdf = pdf(&[&head[..], &[(n, Some(c), 0), (n, n, 0)]].concat());
        // nothing written, an empty page file, or ink only past the last page: no new version
        let none = |p: &[_]| annotate_pdf(&pdf, p, false).unwrap().is_none();
        assert!(none(&[(Some(0), None), (Some(1), Some(Page::default()))]));
        assert!(none(&[(Some(0), None), (Some(5), ink()), (Some(0), None)]));
        // page 1 first, page 0 unwritten, a page inserted, page 4 deleted, page 1 again inked
        let tablet = [
            (Some(1), ink()),
            (Some(0), None),
            (None, ink()),
            (Some(2), ink()),
            (Some(3), ink()),
            (Some(1), ink()),
        ];
        let out = annotate_pdf(&pdf, &tablet, false).unwrap().unwrap();
        assert!(String::from_utf8_lossy(&out).contains("/XRef")); // written compact
        let out = Document::load_mem(&out).unwrap();
        let root = out.catalog().unwrap().get(b"Pages").unwrap().clone();
        let ids: Vec<_> = out.page_iter().collect();
        // the original page each shows; the inserted page is sized like page 0
        let want = [Some(1), Some(0), None, Some(2), Some(3), Some(1)];
        assert_eq!(ids.len(), 6);
        for (i, (&id, orig)) in ids.iter().zip(want).enumerate() {
            let shows = match orig {
                Some(1) => (0, a4),
                Some(2) => (90, LETTER),
                Some(3) => (0, cut),
                _ => (0, LETTER),
            };
            let s = streams(&out, id);
            let inked = tablet[i].1.is_some();
            match orig {
                // the page's own stream comes through unchanged, fenced in q/Q before the ink
                Some(n) if inked => {
                    assert_eq!(s[..2], ["q\n".to_string(), format!("% page {n}\n")])
                }
                Some(n) => assert_eq!(s, [format!("% page {n}\n")]),
                None => assert_eq!(s.len(), 2), // q, then the ink
            }
            let ink = s.last().unwrap();
            assert_eq!(
                inked,
                ink.starts_with("Q q ") && ink.contains(" RG 2.0 w "),
                "{i}"
            );
            assert_eq!(shown(&out, id), shows, "page {i}");
            // a flat tree: each page keeps what it inherited, with the ink's resources added
            let page = out.get_dictionary(id).unwrap();
            assert_eq!(page.get(b"Parent").unwrap(), &root);
            // an inherited dictionary is one object the pages without ink share
            let res = page.get(b"Resources").unwrap();
            assert_eq!(matches!(res, Object::Reference(_)), !inked, "page {i}");
            let res = out.dereference(res).unwrap().1;
            let font = res.as_dict().and_then(|r| r.get(b"Font")?.as_dict());
            let font = font.map(|f| (f.has(b"F1"), f.has(FONT.as_bytes())));
            assert_eq!(font.unwrap(), (orig.is_some(), inked), "page {i}");
        }
        // pages deleted on the tablet and the old tree nodes are gone from the file
        let types = out
            .objects
            .values()
            .filter_map(|o| o.as_dict().ok()?.get_type().ok());
        let pages = types
            .filter(|t| [&b"Page"[..], b"Pages"].contains(t))
            .count();
        assert_eq!(pages, 7);
    }

    #[test]
    fn closes_what_the_page_left_open_and_draws_on_null_resources() {
        let mut doc = Document::load_mem(&pdf(&[(None, None, 0)])).unwrap();
        let id = doc.page_iter().next().unwrap();
        let c = doc.get_page_contents(id)[0];
        // a stray Q, two q left open, then an operator that does not parse
        let body = b"Q q 2 0 0 2 0 0 cm q q Q 1 0 0 1 9 9 cm ) q".to_vec();
        doc.objects
            .insert(c, Stream::new(Dictionary::new(), body).into());
        doc.get_dictionary_mut(id)
            .unwrap()
            .set("Resources", Object::Null);
        let mut pdf = vec![];
        doc.save_to(&mut pdf).unwrap();
        let out = annotate_pdf(&pdf, &[(Some(0), ink())], false)
            .unwrap()
            .unwrap();
        let out = Document::load_mem(&out).unwrap();
        let id = out.page_iter().next().unwrap();
        // one more q for the stray Q, and all of them restored before the ink
        let s = streams(&out, id);
        assert_eq!(s[0], "q\nq\n");
        assert!(s[2].starts_with("Q Q Q q "));
        let res = out.get_dictionary(id).unwrap().get(b"Resources").unwrap();
        let font = res.as_dict().and_then(|r| r.get(b"Font")?.as_dict());
        assert!(font.unwrap().has(FONT.as_bytes()));
    }

    #[test]
    fn an_unreadable_content_stream_still_gets_its_ink() {
        let mut doc = Document::load_mem(&pdf(&[(None, None, 0)])).unwrap();
        let id = doc.page_iter().next().unwrap();
        let c = doc.get_page_contents(id)[0];
        let gone = doc.new_object_id(); // a dangling reference
        let page = doc.get_dictionary_mut(id).unwrap();
        page.set("Contents", vec![Object::from(c), gone.into()]);
        let mut pdf = vec![];
        doc.save_to(&mut pdf).unwrap();
        let out = annotate_pdf(&pdf, &[(Some(0), ink())], false).unwrap();
        let out = Document::load_mem(&out.unwrap()).unwrap();
        let id = out.page_iter().next().unwrap();
        let ink = *out.get_page_contents(id).last().unwrap();
        let ink = out.get_object(ink).and_then(Object::as_stream).unwrap();
        assert!(ink.decompressed_content().unwrap().starts_with(b"Q q "));
    }

    #[test]
    fn a_damaged_file_is_an_error_not_a_panic() {
        let pdf = pdf(&[(None, None, 0), (None, Some([0.0, 0.0, 9.0, 9.0]), 90)]);
        let tablet = [(Some(1), ink()), (None, ink()), (Some(0), ink())];
        let mut tries = vec![];
        for i in 0..pdf.len() {
            tries.push(pdf[..i].to_vec()); // truncated
            for b in [pdf[i] ^ 0xff, b'9', b' '] {
                let mut f = pdf.clone();
                f[i] = b;
                tries.push(f);
            }
        }
        for f in tries {
            if let Ok(Some(out)) = annotate_pdf(&f, &tablet, true) {
                Document::load_mem(&out).unwrap(); // what it writes, it can read again
            }
        }
    }
}
