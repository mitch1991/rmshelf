//! Provider `localfs`: one directory inside the integrations root (`INTEGRATIONS_DIR_ROOT`).
//! Every `rel` goes through `resolve`, so nothing leaves the integration's directory.
use super::{modified, nf, place, resolve, visit, ByteStream, FileMeta, Folder, Provider};
use super::{UploadStream, R};
use crate::util::*;
use crate::St;
use async_trait::async_trait;
use axum::body::Bytes;
use axum::response::Response;
use futures::StreamExt;
use std::path::PathBuf;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub struct LocalFs {
    base: PathBuf,
}

impl LocalFs {
    /// The integration's directory (canonical, inside the root); 404 when it is gone.
    pub fn new(st: &St, path: &str) -> Result<Self, Response> {
        let root = super::root(st).map_err(e500)?;
        let base = resolve(&root, path)
            .filter(|d| d.is_dir())
            .ok_or_else(|| err_json(404, "integration folder is missing"))?;
        Ok(LocalFs { base })
    }

    #[cfg(test)]
    pub fn at(base: PathBuf) -> Self {
        LocalFs { base }
    }

    /// `rel` → existing folder (`dir`) or regular file inside the base, and the `/`-rooted
    /// relative form of its canonical path (what tablet ids encode).
    fn find(&self, rel: &str, dir: bool) -> Result<(PathBuf, String), Response> {
        let p = resolve(&self.base, rel)
            .filter(|p| if dir { p.is_dir() } else { p.is_file() })
            .ok_or_else(nf)?;
        let r = p.strip_prefix(&self.base).map_err(|_| nf())?;
        let r = format!("/{}", r.display());
        Ok((p, r))
    }
}

/// Removed on drop, so a client that disconnects mid-upload (the handler future is dropped at an
/// `.await`) leaves no temp file. NotFound after `place` renamed it is expected.
pub struct TmpFile(pub PathBuf);

impl Drop for TmpFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[async_trait]
impl Provider for LocalFs {
    async fn tree(&self, rel: &str, depth: u32) -> R<Folder> {
        let (p, r) = self.find(rel, true)?;
        let name = p.file_name().unwrap_or_default().to_string_lossy();
        let mut out = Folder::new(&r, &name);
        visit(&self.base, &r, depth, &mut out).map_err(e500)?;
        Ok(out)
    }

    async fn meta(&self, rel: &str) -> R<FileMeta> {
        let (p, r) = self.find(rel, false)?;
        let md = p.metadata().map_err(e500)?;
        Ok(FileMeta {
            rel: r,
            name: p.file_name().unwrap_or_default().to_string_lossy().into(),
            size: md.len(),
            modified: modified(&md),
        })
    }

    async fn open(&self, rel: &str) -> R<(u64, ByteStream)> {
        let (p, _) = self.find(rel, false)?;
        let f = tokio::fs::File::open(&p).await.map_err(e500)?;
        let len = f.metadata().await.map_err(e500)?.len();
        let s = futures::stream::unfold(Some(f), |f| async move {
            let mut f = f?;
            let mut b = vec![0; 64 * 1024];
            match f.read(&mut b).await {
                Ok(0) => None,
                Ok(n) => {
                    b.truncate(n);
                    Some((Ok(Bytes::from(b)), Some(f)))
                }
                Err(e) => Some((Err(e), None)),
            }
        });
        Ok((len, s.boxed()))
    }

    async fn put_new(
        &self,
        dir: &str,
        stem: &str,
        ext: &str,
        body: UploadStream,
    ) -> R<(String, u64)> {
        let (folder, _) = self.find(dir, true)?;
        // stream to a temp file next to the target, then link it in under a free name
        let tmp = TmpFile(folder.join(format!(".upload-{}.tmp", uuid())));
        let placed = match spool(&tmp.0, body).await {
            Ok(n) => place(&tmp.0, &folder, stem, ext).map(|t| (t, n)),
            Err(r) => Err(r),
        };
        drop(tmp);
        let (target, size) = placed?;
        let rel = target.strip_prefix(&self.base).map_err(e500)?;
        Ok((format!("/{}", rel.display()), size))
    }
}

/// Writes `body` to `p` and returns its size; the caller's `TmpFile` removes it on any failure.
pub async fn spool(p: &std::path::Path, mut body: UploadStream) -> R<u64> {
    let mut f = tokio::fs::File::create(p).await.map_err(e500)?;
    let mut size = 0u64;
    while let Some(c) = body.next().await {
        let c = c?;
        size += c.len() as u64;
        f.write_all(&c).await.map_err(e500)?;
    }
    f.sync_all().await.map_err(e500)?;
    Ok(size)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp() -> PathBuf {
        let d = std::env::temp_dir().join(format!("rmshelf-lfs-{}", uuid()));
        std::fs::create_dir_all(d.join("Deep/Deeper")).unwrap();
        for (f, b) in [
            ("a.pdf", "%PDF a"),
            ("b.epub", "PK"),
            ("skip.txt", "no"),
            (".hidden.pdf", "no"),
            ("Deep/c.pdf", "%PDF c"),
        ] {
            std::fs::write(d.join(f), b).unwrap();
        }
        d.canonicalize().unwrap()
    }

    fn body(parts: &[&'static str]) -> UploadStream {
        let v: Vec<Result<Bytes, Response>> = parts
            .iter()
            .map(|p| Ok(Bytes::from_static(p.as_bytes())))
            .collect();
        futures::stream::iter(v).boxed()
    }

    /// Status of a failed call; 0 when it succeeded.
    fn status<T>(r: R<T>) -> u16 {
        r.err().map_or(0, |e| e.status().as_u16())
    }

    #[tokio::test]
    async fn put_new_never_overwrites() {
        let d = tmp();
        let p = LocalFs::at(d.clone());
        let b = body(&["on", "e"]);
        let r = p.put_new("", "x", "pdf", b).await.unwrap();
        assert_eq!(r, ("/x.pdf".to_string(), 3));
        let b = body(&["two"]);
        let r = p.put_new("", "x", "pdf", b).await.unwrap();
        assert_eq!(r.0, "/x (2).pdf");
        // the handler strips the id's leading `/`; an absolute rel is refused
        let b = body(&["abs"]);
        assert_eq!(status(p.put_new("/", "x", "pdf", b).await), 404);
        let first = std::fs::read(d.join("x.pdf")).unwrap();
        assert_eq!(first, b"one", "not overwritten");
        let b = body(&["3"]);
        let r = p.put_new("Deep", "x", "pdf", b).await.unwrap();
        assert_eq!(r.0, "/Deep/x.pdf");
        let b = body(&["4"]);
        assert_eq!(status(p.put_new("nope", "x", "pdf", b).await), 404);
        // a failing body (e.g. over the size cap) keeps nothing
        let bad: UploadStream = futures::stream::iter([
            Ok(Bytes::from_static(b"part")),
            Err(err_json(413, "too big")),
        ])
        .boxed();
        assert_eq!(status(p.put_new("", "y", "pdf", bad).await), 413);
        let left: Vec<String> = std::fs::read_dir(&d)
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with('y') || n.ends_with(".tmp"))
            .collect();
        assert!(left.is_empty(), "{left:?}");
        // a client that disconnects mid-body drops the future: the temp file goes too
        let stalled = futures::stream::iter([Ok(Bytes::from_static(b"part"))])
            .chain(futures::stream::pending())
            .boxed();
        let cut = std::time::Duration::from_millis(50);
        assert!(
            tokio::time::timeout(cut, p.put_new("", "z", "pdf", stalled))
                .await
                .is_err()
        );
        let tmp = std::fs::read_dir(&d).unwrap().filter_map(Result::ok);
        assert_eq!(
            tmp.filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
                .count(),
            0
        );
        std::fs::remove_dir_all(&d).unwrap();
    }
}
