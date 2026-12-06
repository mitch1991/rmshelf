//! Tablet ink on an imported PDF -> the PDF with that ink drawn over its pages (an "annotated
//! version"). A page's own content streams stay untouched: they are fenced in `q`/`Q` and a new
//! stream drawing the ink is appended. Pages follow the tablet's order, so pages inserted on the
//! tablet appear and pages deleted there are left out.
//! shortcut: the tablet shows a page fitted inside the screen, centred, top-aligned; user zoom and
//! scroll offsets (`.content` zoomMode/customZoom*) are ignored.

use crate::notebook::{self, Page, H, W};
use lopdf::content::Content;
use lopdf::{dictionary, Dictionary, Document, Object, ObjectId, Stream};
use std::collections::HashSet;

/// Inheritable page attributes (PDF 32000 7.7.3.4), copied onto each page as the tree is flattened.
const INHERITED: [&[u8]; 4] = [b"MediaBox", b"CropBox", b"Rotate", b"Resources"];
const LETTER: [f32; 4] = [0.0, 0.0, 612.0, 792.0]; // MediaBox is required; a broken file gets this
const GS: &str = "RmshelfA"; // resource names unlikely to clash with the page's own
const FONT: &str = "RmshelfF";

/// `original` with each tablet page's ink drawn over the PDF page it shows, saved compact (xref
/// streams; a signature does not survive). `pages`: the visible tablet pages in order, each with
/// the 0-based original page it shows (`None`: inserted on the tablet) and its ink; `landscape`:
/// the tablet shows the document turned. The output has the tablet's pages in its order: original
/// pages it does not show are left out, a page it shows twice is kept once (the first, as one
/// page object cannot carry two inks). `Ok(None)`: no ink drawn, so the original stays as is.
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
    let (mut kids, mut used, mut drawn) = (vec![], HashSet::new(), false);
    // an inserted page takes the size (as shown) of the page before it, the first page's if none
    let size = |doc: &Document, id| {
        let (rotate, [x0, y0, x1, y1]) = shown(doc, id);
        let (w, h) = if rotate % 180 == 0 {
            (x1 - x0, y1 - y0)
        } else {
            (y1 - y0, x1 - x0)
        };
        Object::from([0.0, 0.0, w, h].map(Object::from).to_vec())
    };
    let mut last = src.first().map(|&id| size(&doc, id));
    for (redir, p) in pages {
        let id = match redir {
            Some(i) => match src.get(*i) {
                Some(&id) if used.insert(id) => flatten(&mut doc, id, root).map(|_| id)?,
                _ => continue, // shown before, or past the last page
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
            draw(&mut doc, id, p, landscape)?;
            drawn = true;
        }
        kids.push(Object::from(id));
    }
    if !drawn {
        return Ok(None); // ink only on pages the output leaves out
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

/// Page `id`'s attribute `key`, from the page or the nearest page tree node that has it; a
/// reference stays one (`deref` follows it).
fn inherited(doc: &Document, id: ObjectId, key: &[u8]) -> Option<Object> {
    let mut d = doc.get_dictionary(id).ok()?;
    for _ in 0..64 {
        if let Ok(v) = d.get(key) {
            return Some(v.clone());
        }
        let parent = d.get(b"Parent").ok()?.as_reference().ok()?;
        d = doc.get_dictionary(parent).ok()?;
    }
    None
}

fn deref(doc: &Document, o: Object) -> Option<Object> {
    Some(doc.dereference(&o).ok()?.1.clone())
}

/// Makes page `id` a direct child of `root`, keeping what it inherited from the old tree.
fn flatten(doc: &mut Document, id: ObjectId, root: ObjectId) -> lopdf::Result<()> {
    let vals = INHERITED.map(|k| (k, inherited(doc, id, k)));
    let page = doc.get_dictionary_mut(id)?;
    for (k, v) in vals {
        if let Some(v) = v {
            page.set(k, v);
        }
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

/// How many `q` page `id`'s content leaves unclosed (counted up to the first operator it cannot
/// parse, as viewers draw no further either).
fn unclosed(doc: &Document, id: ObjectId) -> lopdf::Result<usize> {
    let data = doc.get_page_content_with_limit(id, lopdf::DEFAULT_MAX_DECOMPRESSED_SIZE)?;
    let ops = Content::decode_iter(&data).map_while(Result::ok);
    Ok(ops.fold(0, |n: usize, op| match op.operator.as_str() {
        "q" => n + 1,
        "Q" => n.saturating_sub(1),
        _ => n,
    }))
}

/// Appends the ink of `p` to page `id`. Its own content is fenced in `q`/`Q`, and the ink first
/// closes every `q` it left open, so a graphics state it leaves changed cannot move the ink; its
/// resources gain the ink's font and ExtGState.
fn draw(doc: &mut Document, id: ObjectId, p: &Page, landscape: bool) -> lopdf::Result<()> {
    let (rotate, crop) = shown(doc, id);
    let [a, b, c, d, e, f] = matrix(rotate, crop, landscape);
    let mut s = "Q ".repeat(unclosed(doc, id)? + 1);
    s += &format!("q {a} {b} {c} {d} {e} {f} cm 1 J 1 j\n");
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
    let q = Stream::new(Dictionary::new(), b"q\n".to_vec());
    let mut contents = vec![Object::from(doc.add_object(q))];
    contents.extend(doc.get_page_contents(id).into_iter().map(Object::from));
    contents.push(doc.add_object(ink).into());
    let page = doc.get_dictionary_mut(id)?;
    page.set("Contents", contents);
    page.set("Resources", res);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    type Rect = Option<[f32; 4]>;

    /// A PDF of pages `(MediaBox, CropBox, Rotate)` below a page tree node holding the inherited
    /// MediaBox and Resources; page i's content is `% page i`.
    fn pdf(pages: &[(Rect, Rect, i64)]) -> Vec<u8> {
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
        let pdf = pdf(&[
            (n, n, 0),
            (Some(a4), n, 0),
            (n, n, 90),
            (n, Some(c), 0),
            (n, n, 0),
        ]);
        // nothing written, an empty page file, or ink only past the last page or on a page shown
        // before: no new version
        let none = |p: &[_]| annotate_pdf(&pdf, p, false).unwrap().is_none();
        assert!(none(&[(Some(0), None), (Some(1), Some(Page::default()))]));
        assert!(none(&[(Some(0), None), (Some(5), ink()), (Some(0), ink())]));
        // page 1 moved first, page 0 unwritten, a page inserted, page 4 deleted, page 1 again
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
        // (original page shown, rotation and box shown); the inserted page is sized like page 0
        let want = [
            (Some(1), (0, a4)),
            (Some(0), (0, LETTER)),
            (None, (0, LETTER)),
        ];
        let want = want
            .into_iter()
            .chain([(Some(2), (90, LETTER)), (Some(3), (0, cut))]);
        assert_eq!(ids.len(), 5);
        for (i, (&id, (orig, shows))) in ids.iter().zip(want).enumerate() {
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
            let font = page
                .get(b"Resources")
                .and_then(|r| r.as_dict()?.get(b"Font")?.as_dict());
            let font = font.map(|f| (f.has(b"F1"), f.has(FONT.as_bytes())));
            assert_eq!(font.unwrap(), (orig.is_some(), inked), "page {i}");
        }
        // pages deleted on the tablet and the old tree nodes are gone from the file
        let types = out
            .objects
            .values()
            .filter_map(|o| o.as_dict().ok()?.get_type().ok());
        let types: Vec<_> = types
            .filter(|t| [&b"Page"[..], b"Pages"].contains(t))
            .collect();
        assert_eq!(types.len(), 6);
    }

    #[test]
    fn closes_what_the_page_left_open_and_draws_on_null_resources() {
        let mut doc = Document::load_mem(&pdf(&[(None, None, 0)])).unwrap();
        let id = doc.page_iter().next().unwrap();
        let c = doc.get_page_contents(id)[0];
        // two q left open, a stray Q before them, then an operator that does not parse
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
        assert!(streams(&out, id)[2].starts_with("Q Q Q q "));
        let res = out.get_dictionary(id).unwrap().get(b"Resources").unwrap();
        assert!(res
            .as_dict()
            .unwrap()
            .get(b"Font")
            .unwrap()
            .as_dict()
            .unwrap()
            .has(FONT.as_bytes()));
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
