//! In-process fake FTP server for tests, plain FTP only (FTPS is covered end to end by the
//! remote-fs script). Enough of RFC 959/3659 for the `ftp` provider: USER/PASS, PWD/CWD, TYPE,
//! PASV/EPSV, MLSD/MLST, LIST, RETR/STOR, RNFR/RNTO, DELE, SIZE. Like many real servers, RNTO
//! overwrites an existing target, so a client that must not overwrite has to check first.
//! PASV advertises 127.0.0.2, where nothing listens: only a client that connects to the control
//! connection's peer and ignores the address in the reply reaches the data port.
use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::{TcpListener, TcpStream};

pub const USER: &str = "bob";
pub const PASS: &str = "ftp-pass-Secr3t";
/// Every entry's MLSD `modify` fact; the LIST date below is the same day.
pub const MODIFIED: &str = "20240102030405";

#[derive(Default)]
pub struct Fs {
    /// `a/b.pdf` → content, `None` = folder; `""` is the root.
    pub nodes: BTreeMap<String, Option<Vec<u8>>>,
    /// Commands answered with 550, e.g. `MLSD` for a server without it, `RNTO` to fail an upload.
    pub deny: HashSet<&'static str>,
    /// Every command received, the password replaced by `***`.
    pub log: Vec<String>,
}

pub struct Fake {
    pub port: u16,
    pub fs: Arc<Mutex<Fs>>,
}

impl Fake {
    /// Starts with an empty root.
    pub async fn start() -> Fake {
        let mut fs = Fs::default();
        fs.nodes.insert(String::new(), None);
        let fs = Arc::new(Mutex::new(fs));
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let f2 = fs.clone();
        tokio::spawn(async move {
            while let Ok((s, _)) = l.accept().await {
                tokio::spawn(session(s, f2.clone()));
            }
        });
        Fake { port, fs }
    }
    pub fn put(&self, path: &str, data: Option<&[u8]>) {
        let d = data.map(<[u8]>::to_vec);
        self.fs.lock().unwrap().nodes.insert(path.into(), d);
    }
    pub fn get(&self, path: &str) -> Option<Option<Vec<u8>>> {
        self.fs.lock().unwrap().nodes.get(path).cloned()
    }
}

fn parent(p: &str) -> &str {
    p.rsplit_once('/').map_or("", |(a, _)| a)
}

/// `arg` against the working folder → node key. `..` stops at the root, as on a chrooted server.
fn abs(cwd: &str, arg: &str) -> String {
    let mut out: Vec<&str> = match arg.starts_with('/') {
        true => vec![],
        false => cwd.split('/').filter(|s| !s.is_empty()).collect(),
    };
    for s in arg.split('/') {
        match s {
            "" | "." => {}
            ".." => drop(out.pop()),
            s => out.push(s),
        }
    }
    out.join("/")
}

#[derive(Default)]
struct Session {
    cwd: String,
    user: String,
    authed: bool,
    pasv: Option<TcpListener>,
    rnfr: Option<String>,
}

async fn session(s: TcpStream, fs: Arc<Mutex<Fs>>) {
    let (r, mut w) = s.into_split();
    let mut lines = BufReader::new(r).lines();
    let mut st = Session::default();
    if w.write_all(b"220 fake FTP ready\r\n").await.is_err() {
        return;
    }
    while let Ok(Some(line)) = lines.next_line().await {
        let (cmd, arg) = line.split_once(' ').unwrap_or((&line, ""));
        let cmd = cmd.to_ascii_uppercase();
        let shown = if cmd == "PASS" { "PASS ***" } else { &line };
        fs.lock().unwrap().log.push(shown.into());
        let reply = st.handle(&fs, &mut w, &cmd, arg).await;
        if w.write_all(reply.as_bytes()).await.is_err() || cmd == "QUIT" {
            break;
        }
    }
}

const NO: &str = "550 No such file or folder.\r\n";

impl Session {
    /// Runs one command; returns its final reply. Transfers send their 150 themselves.
    async fn handle(
        &mut self,
        fs: &Mutex<Fs>,
        w: &mut OwnedWriteHalf,
        cmd: &str,
        arg: &str,
    ) -> String {
        match cmd {
            "USER" => {
                (self.user, self.authed) = (arg.into(), false);
                return "331 Password required.\r\n".into();
            }
            "PASS" if self.user == USER && arg == PASS => {
                self.authed = true;
                return "230 Logged in.\r\n".into();
            }
            "PASS" => return "530 Login incorrect.\r\n".into(),
            "QUIT" => return "221 Bye.\r\n".into(),
            _ if !self.authed => return "530 Not logged in.\r\n".into(),
            c if fs.lock().unwrap().deny.contains(c) => return "550 Denied.\r\n".into(),
            _ => {}
        }
        // LIST may carry flags (`-a`) instead of a path
        let arg = if arg.starts_with('-') { "" } else { arg };
        let p = abs(&self.cwd, arg);
        let node = fs.lock().unwrap().nodes.get(&p).cloned();
        let parent_is_dir = matches!(fs.lock().unwrap().nodes.get(parent(&p)), Some(None));
        match (cmd, node) {
            ("PWD", _) => format!("257 \"/{}\" is the current folder.\r\n", self.cwd),
            ("CWD", Some(None)) => {
                self.cwd = p;
                "250 OK.\r\n".into()
            }
            ("TYPE" | "OPTS" | "NOOP", _) => "200 OK.\r\n".into(),
            ("PASV" | "EPSV", _) => {
                let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let port = l.local_addr().unwrap().port();
                self.pasv = Some(l);
                match cmd {
                    "PASV" => format!(
                        "227 Entering Passive Mode (127,0,0,2,{},{}).\r\n",
                        port >> 8,
                        port & 255
                    ),
                    _ => format!("229 Entering Extended Passive Mode (|||{port}|)\r\n"),
                }
            }
            ("MLSD" | "LIST", Some(None)) => {
                let lines: String = fs
                    .lock()
                    .unwrap()
                    .nodes
                    .iter()
                    .filter(|(k, _)| !k.is_empty() && parent(k) == p)
                    .map(|(k, n)| entry(cmd, k.rsplit('/').next().unwrap_or(k), n) + "\r\n")
                    .collect();
                self.send(w, lines.into_bytes()).await
            }
            ("MLST", Some(n)) => {
                format!(
                    "250-Listing\r\n {}\r\n250 End.\r\n",
                    entry("MLSD", &format!("/{p}"), &n)
                )
            }
            ("SIZE", Some(Some(d))) => format!("213 {}\r\n", d.len()),
            ("RETR", Some(Some(d))) => self.send(w, d).await,
            ("STOR", None | Some(Some(_))) if parent_is_dir => {
                let Some(mut c) = self.data(w).await else {
                    return "425 No data connection.\r\n".into();
                };
                let mut d = vec![];
                if c.read_to_end(&mut d).await.is_err() {
                    return "426 Transfer aborted.\r\n".into();
                }
                fs.lock().unwrap().nodes.insert(p, Some(d));
                "226 Stored.\r\n".into()
            }
            ("RNFR", Some(_)) => {
                self.rnfr = Some(p);
                "350 Ready for RNTO.\r\n".into()
            }
            ("RNTO", _) if parent_is_dir => {
                let Some(from) = self.rnfr.take() else {
                    return "503 RNFR first.\r\n".into();
                };
                let mut fs = fs.lock().unwrap();
                let Some(n) = fs.nodes.remove(&from) else {
                    return NO.into();
                };
                fs.nodes.insert(p, n);
                "250 Renamed.\r\n".into()
            }
            ("DELE", Some(Some(_))) => {
                fs.lock().unwrap().nodes.remove(&p);
                "250 Deleted.\r\n".into()
            }
            ("CWD" | "MLSD" | "LIST" | "MLST" | "SIZE" | "RETR" | "STOR", _) => NO.into(),
            ("RNFR" | "RNTO" | "DELE", _) => NO.into(),
            _ => "502 Not implemented.\r\n".into(),
        }
    }

    /// 150, then the client's data connection on the PASV/EPSV port (`None` when it never comes).
    async fn data(&mut self, w: &mut OwnedWriteHalf) -> Option<TcpStream> {
        let l = self.pasv.take()?;
        w.write_all(b"150 Opening data connection.\r\n")
            .await
            .ok()?;
        let c = tokio::time::timeout(Duration::from_secs(5), l.accept()).await;
        Some(c.ok()?.ok()?.0)
    }

    async fn send(&mut self, w: &mut OwnedWriteHalf, d: Vec<u8>) -> String {
        let Some(mut c) = self.data(w).await else {
            return "425 No data connection.\r\n".into();
        };
        match c.write_all(&d).await {
            Ok(()) => "226 Transfer complete.\r\n".into(),
            Err(_) => "426 Transfer aborted.\r\n".into(),
        }
    }
}

/// One MLSD fact line or `ls -l` line.
fn entry(cmd: &str, name: &str, n: &Option<Vec<u8>>) -> String {
    let size = n.as_ref().map_or(0, Vec::len);
    match (cmd, n) {
        ("MLSD", None) => format!("type=dir;modify={MODIFIED}; {name}"),
        ("MLSD", Some(_)) => format!("type=file;size={size};modify={MODIFIED}; {name}"),
        (_, None) => format!("drwxr-xr-x 1 ftp ftp 0 Jan 02 2024 {name}"),
        (_, Some(_)) => format!("-rw-r--r-- 1 ftp ftp {size} Jan 02 2024 {name}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use suppaftp::list::ListParser;
    use suppaftp::tokio::AsyncFtpStream;
    use suppaftp::Mode;

    async fn read(c: &mut AsyncFtpStream, p: &str) -> Vec<u8> {
        let mut s = c.retr_as_stream(p).await.unwrap();
        let mut d = vec![];
        s.read_to_end(&mut d).await.unwrap();
        s.finish().await.unwrap();
        d
    }

    /// The fake speaks FTP as suppaftp (the provider's client) expects it.
    #[tokio::test]
    async fn serves_suppaftp() {
        let f = Fake::start().await;
        f.put("Books", None);
        f.put("Books/a.pdf", Some(b"%PDF a"));
        let mut c = AsyncFtpStream::connect(("127.0.0.1", f.port))
            .await
            .unwrap();
        assert!(c.login(USER, "wrong").await.is_err());
        assert!(c.list(None).await.is_err(), "not logged in");
        c.login(USER, PASS).await.unwrap();
        assert!(c.list(None).await.is_err(), "PASV address must be ignored");
        c.set_passive_nat_workaround(true);

        let names: Vec<String> = c.mlsd(Some("/")).await.unwrap();
        assert_eq!(names, ["type=dir;modify=20240102030405; Books"]);
        let l = c.mlsd(Some("Books")).await.unwrap();
        let x = ListParser::parse_mlsd(&l[0]).unwrap();
        assert_eq!((x.name(), x.size(), x.is_file()), ("a.pdf", 6, true));
        let l = c.list(Some("/Books")).await.unwrap();
        let x = ListParser::parse_posix(&l[0]).unwrap();
        assert_eq!((x.name(), x.size()), ("a.pdf", 6));
        let m = ListParser::parse_mlst(&c.mlst(Some("Books/a.pdf")).await.unwrap()).unwrap();
        assert_eq!(m.size(), 6);
        assert_eq!(c.size("/Books/a.pdf").await.unwrap(), 6);
        assert!(c.size("/Books/none.pdf").await.is_err());

        c.cwd("Books").await.unwrap();
        assert_eq!(c.pwd().await.unwrap(), "/Books");
        let mut s = c.put_with_stream("../Books/./b.pdf").await.unwrap();
        s.write_all(b"%PDF b").await.unwrap();
        s.finish().await.unwrap();
        assert_eq!(read(&mut c, "/Books/b.pdf").await, b"%PDF b");
        c.set_mode(Mode::ExtendedPassive);
        assert_eq!(read(&mut c, "a.pdf").await, b"%PDF a");
        // like many servers: a rename onto an existing name replaces it
        c.rename("b.pdf", "a.pdf").await.unwrap();
        assert_eq!(f.get("Books/a.pdf"), Some(Some(b"%PDF b".to_vec())));
        c.rm("a.pdf").await.unwrap();
        assert_eq!(f.get("Books/a.pdf"), None);
        assert!(c.rm("a.pdf").await.is_err());
        assert!(c.put_with_stream("/nope/x.pdf").await.is_err(), "no parent");

        f.fs.lock().unwrap().deny.insert("MLSD");
        assert!(c.mlsd(None).await.is_err());
        assert!(c.list(None).await.unwrap().is_empty());
        c.quit().await.unwrap();
        let log = f.fs.lock().unwrap().log.join("\n");
        assert!(log.contains("PASS ***") && !log.contains(PASS), "{log}");
    }
}
