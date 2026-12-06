//! Tablet ink on an imported PDF -> the PDF with that ink drawn over its pages (an "annotated
//! version"). A page's own content streams stay untouched: they are fenced in `q`/`Q` and a new
//! stream drawing the ink is appended.
//! shortcut: the tablet shows a page fitted inside the screen, centred, top-aligned; user zoom and
//! scroll offsets (`.content` zoomMode/customZoom*) are ignored.

use crate::notebook::{self, Page, H, W};
use lopdf::{dictionary, Dictionary, Document, Object, ObjectId, Stream};

const LETTER: [f32; 4] = [0.0, 0.0, 612.0, 792.0]; // MediaBox is required; a broken file gets this
const GS: &str = "RmshelfA"; // resource names unlikely to clash with the page's own
const FONT: &str = "RmshelfF";

/// `original` with `pages[i]`'s ink drawn over its page i. `Ok(None)`: no page carries ink, so the
/// original is the version as it is. Ink beyond the PDF's last page is not drawn.
pub fn annotate_pdf(original: &[u8], pages: &[Option<Page>]) -> lopdf::Result<Option<Vec<u8>>> {
    if !pages.iter().flatten().any(Page::has_ink) {
        return Ok(None);
    }
    let mut doc = Document::load_mem(original)?;
    let ids: Vec<ObjectId> = doc.page_iter().collect();
    for (id, p) in ids.into_iter().zip(pages) {
        if let Some(p) = p.as_ref().filter(|p| p.has_ink()) {
            draw(&mut doc, id, p)?;
        }
    }
    let mut out = vec![];
    doc.save_to(&mut out)?;
    Ok(Some(out))
}

/// Page `id`'s attribute `key`, from the page or the nearest page tree node that has it.
fn inherited(doc: &Document, id: ObjectId, key: &[u8]) -> Option<Object> {
    let mut d = doc.get_dictionary(id).ok()?;
    for _ in 0..64 {
        if let Ok(v) = d.get(key) {
            return Some(doc.dereference(v).ok()?.1.clone());
        }
        d = doc
            .get_dictionary(d.get(b"Parent").ok()?.as_reference().ok()?)
            .ok()?;
    }
    None
}

/// A rectangle as `[llx lly urx ury]`, normalised; None if it is not four numbers.
fn rect(doc: &Document, o: Object) -> Option<[f32; 4]> {
    let n: Vec<f32> = (o.as_array().ok()?.iter())
        .filter_map(|v| doc.dereference(v).ok()?.1.as_float().ok())
        .collect();
    let [x0, y0, x1, y1] = n[..] else { return None };
    Some([x0.min(x1), y0.min(y1), x0.max(x1), y0.max(y1)])
}

/// The page's rotation (0/90/180/270, clockwise) and visible box (CropBox, else MediaBox).
fn shown(doc: &Document, id: ObjectId) -> (i64, [f32; 4]) {
    let get = |k: &[u8]| inherited(doc, id, k);
    let bx = |k: &[u8]| get(k).and_then(|o| rect(doc, o));
    let media = bx(b"MediaBox").unwrap_or(LETTER);
    let crop = bx(b"CropBox").unwrap_or(media);
    let r = get(b"Rotate").and_then(|o| o.as_i64().ok()).unwrap_or(0);
    let r = r.rem_euclid(360);
    (if r % 90 == 0 { r } else { 0 }, crop)
}

/// The matrix from tablet px (as `notebook::page` reads them: the page's centre at x = W/2, y down
/// from its top) to PDF user space: the page as shown (`crop` turned by `rotate`) is fitted inside
/// the tablet screen, centred and top-aligned.
fn matrix(rotate: i64, crop: [f32; 4]) -> [f32; 6] {
    let [x0, y0, x1, y1] = crop;
    let (w, h) = (x1 - x0, y1 - y0);
    let (dw, dh) = if rotate % 180 == 0 { (w, h) } else { (h, w) };
    let k = (dw / W).max(dh / H); // pt per tablet px
    let m = dw / 2.0 - k * W / 2.0; // tablet x = W/2 lands on the shown page's centre
    match rotate {
        90 => [0.0, k, k, 0.0, x0, y0 + m],
        180 => [-k, 0.0, 0.0, k, x1 - m, y0],
        270 => [0.0, -k, -k, 0.0, x1, y1 - m],
        _ => [k, 0.0, 0.0, -k, x0 + m, y1],
    }
}

/// Appends the ink of `p` to page `id`. Its own content is fenced in `q`/`Q` so a graphics state
/// it leaves changed cannot move the ink; its resources gain the ink's font and ExtGState.
fn draw(doc: &mut Document, id: ObjectId, p: &Page) -> lopdf::Result<()> {
    let (rotate, crop) = shown(doc, id);
    let [a, b, c, d, e, f] = matrix(rotate, crop);
    let mut s = format!("Q q {a} {b} {c} {d} {e} {f} cm 1 J 1 j\n");
    notebook::ink(&mut s, p, GS, FONT);
    let mut ink = Stream::new(Dictionary::new(), s.into_bytes());
    ink.compress()?;
    // a resource dictionary, inherited or nested, may be a reference
    let dict = |o: Option<&Object>| -> lopdf::Result<Dictionary> {
        o.map_or(Ok(Dictionary::new()), |o| {
            Ok(doc.dereference(o)?.1.as_dict()?.clone())
        })
    };
    let mut res = dict(inherited(doc, id, b"Resources").as_ref())?;
    let gs = dictionary! { "Type" => "ExtGState", "CA" => 0.35 };
    let font = dictionary! {
        "Type" => "Font", "Subtype" => "Type1", "BaseFont" => "Helvetica", "Encoding" => "WinAnsiEncoding",
    };
    for (cat, name, v) in [("ExtGState", GS, gs), ("Font", FONT, font)] {
        let mut sub = dict(res.get(cat.as_bytes()).ok())?;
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
        let kids = vec![mid.into()];
        let root_node =
            dictionary! { "Type" => "Pages", "Count" => pages.len() as i64, "Kids" => kids };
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
            let [a, b, c, d, e, f] = matrix(rot, crop);
            let r = |v: f32| (v * 10.0).round() / 10.0;
            (r(a * x + c * y + e), r(b * x + d * y + f))
        };
        let (tl, mid) = ((0.0, 0.0), (W / 2.0, 0.0));
        let (a4, narrow) = ([0.0, 0.0, 842.0, 595.0], [0.0, 0.0, 300.0, 792.0]);
        for (rot, crop, at_px, want) in [
            (0, LETTER, tl, (0.0, 792.0)), // portrait Letter fills the width
            (0, a4, tl, (0.0, 595.0)), // landscape fits the width too, the screen's bottom empty
            (0, a4, (W, 595.0 * W / 842.0), (842.0, 0.0)),
            (0, narrow, mid, (150.0, 792.0)), // a narrow page fits the height, centred
            (0, narrow, (W / 2.0, H), (150.0, 0.0)),
            (0, [100.0, 100.0, 400.0, 500.0], mid, (250.0, 500.0)), // the CropBox is shown
            (90, LETTER, tl, (0.0, 0.0)), // the shown top-left is where each rotation puts it
            (180, LETTER, tl, (612.0, 0.0)),
            (270, LETTER, tl, (612.0, 792.0)),
        ] {
            assert_eq!(at(rot, crop, at_px), want, "{rot} {crop:?} {at_px:?}");
        }
    }

    #[test]
    fn draws_ink_on_its_page_and_keeps_the_page_content() {
        let (a4, c) = ([0.0, 0.0, 842.0, 595.0], [100.0, 100.0, 400.0, 500.0]);
        let pdf = pdf(&[
            (None, None, 0),
            (Some(a4), None, 0),
            (None, None, 90),
            (None, Some(c), 0),
        ]);
        let shows = [(0, LETTER), (0, a4), (90, LETTER), (0, c)];
        let ink = || notebook::page(&notebook::tests::v6());
        // nothing written (or an empty page file): no new version
        let none = annotate_pdf(&pdf, &[None, Some(Page::default())]).unwrap();
        assert!(none.is_none());
        let pages = [None, ink(), ink(), ink(), ink()]; // ink past the last page is dropped
        let out = annotate_pdf(&pdf, &pages).unwrap().unwrap();
        let out = Document::load_mem(&out).unwrap();
        let ids: Vec<_> = out.page_iter().collect();
        assert_eq!(ids.len(), 4);
        for (i, &id) in ids.iter().enumerate() {
            let s: Vec<String> = (out.get_page_contents(id).into_iter())
                .map(|c| out.get_object(c).and_then(Object::as_stream).unwrap())
                .map(|c| String::from_utf8(c.decompressed_content().unwrap_or_default()))
                .collect::<Result<_, _>>()
                .unwrap();
            let page = format!("% page {i}\n");
            if i == 0 {
                assert_eq!(s, [page]);
                continue;
            }
            // the page's own stream comes through unchanged, fenced in q/Q before the ink
            assert_eq!(s[..2], ["q\n".to_string(), page]);
            assert!(s[2].starts_with("Q q ") && s[2].contains(" RG 2.0 w 0.0 50.0 m"));
            assert_eq!(shown(&out, id), shows[i]);
            // the inherited resources stay, with the ink's added
            let res = inherited(&out, id, b"Resources").unwrap();
            let font = res.as_dict().and_then(|r| r.get(b"Font")?.as_dict());
            assert!(font.is_ok_and(|f| f.has(b"F1") && f.has(FONT.as_bytes())));
        }
    }
}
