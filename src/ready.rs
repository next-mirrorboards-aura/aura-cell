//! Sonda operatora `aura-cell ready` (AF-Q218 P5): czy port komórki nasłuchuje tylko w procesach
//! tego kontenera i czy część robocza na nim odpowiada.
//!
//! Kontener najemcy dzieli sieć poda i może nasłuchiwać na porcie, gdy komórka nie nasłuchuje,
//! albo obok niej w drugiej rodzinie adresów (np. `[::]:8790` z `IPV6_V6ONLY`), ale nie dzieli
//! jej procesów. Każde gniazdo, które nasłuchuje na porcie (z `net/tcp` i `net/tcp6`), musi więc
//! być jednym z deskryptorów procesu, który `proc` tu pokazuje ([`ours`]). Sama odpowiedź na
//! porcie niczego nie dowodzi.
//!
//! Gniazdo trzyma nadzorca ([`crate::supervisor`]) także w przerwie między częściami roboczymi,
//! a jego kolejka przyjmuje wtedy połączenia TCP. Gotowa jest więc tylko komórka, w której część
//! robocza (`aura-cell serve`) jest dzieckiem nadzorcy ([`worker`]; sama sonda to też aura-cell,
//! ale nie to dziecko) i odpowiada `200` na `GET /healthz` po pełnym uzgodnieniu TLS ([`healthz`]).

use std::collections::BTreeSet;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned};
use thiserror::Error;

/// Najdłuższe czekanie sondy na każdy krok rozmowy z częścią roboczą: kubelet kończy sondę exec
/// po sekundzie.
pub const HEALTHZ_TIMEOUT: Duration = Duration::from_millis(400);

/// Stan gniazda nasłuchującego w `net/tcp`.
const LISTEN: &str = "0A";

/// Odpowiedź sondy, gdy komórka nie jest gotowa.
#[derive(Debug, Error)]
pub enum ReadyError {
    #[error("the port is 0 (from the system): the probe needs the port the cell holds")]
    SystemPort,
    #[error("nothing listens on the port {0}")]
    Nothing(u16),
    #[error("the port {0} listens in a process outside the cell")]
    NotOurs(u16),
    #[error("{path}: {source}")]
    Read { path: PathBuf, source: io::Error },
    #[error("{path}: a line of {fields} fields")]
    Line { path: PathBuf, fields: usize },
    #[error("no worker of the supervisor {0}")]
    NoWorker(u32),
    #[error("the worker does not answer: {0}")]
    Silent(String),
}

/// Sprawdza całą komórkę: port tylko w procesach `proc` ([`ours`]), część robocza nadzorcy
/// `supervisor` ([`worker`]) i jej odpowiedź na porcie ([`healthz`]).
/// Port 0 (od systemu, [`crate::config::port`]) to [`ReadyError::SystemPort`]: sonda nie wie,
/// który port komórka trzyma.
pub fn ready(proc: &Path, port: u16, supervisor: u32) -> Result<(), ReadyError> {
    if port == 0 {
        return Err(ReadyError::SystemPort);
    }
    let listening = ours(proc, port)?;
    worker(proc, supervisor, &listening)?;
    healthz(port, HEALTHZ_TIMEOUT)
}

/// Sprawdza, czy wśród procesów `proc` jest część robocza: dziecko `supervisor` z argumentami
/// dokładnie `[program, "serve"]`, z tym samym plikiem programu co nadzorca i z jednym z gniazd
/// `listening` (i-węzłów nasłuchujących na porcie) jako stdin.
pub fn worker(
    proc: &Path,
    supervisor: u32,
    listening: &BTreeSet<String>,
) -> Result<(), ReadyError> {
    let program = std::fs::read_link(proc.join(supervisor.to_string()).join("exe"))
        .map_err(|_| ReadyError::NoWorker(supervisor))?;

    let processes = std::fs::read_dir(proc).map_err(|source| ReadyError::Read {
        path: proc.to_owned(),
        source,
    })?;
    for process in processes.flatten() {
        if !is_pid(&process.file_name().to_string_lossy()) {
            continue;
        }

        // Proces mógł zniknąć między listą a odczytem: taki się pomija.
        let (Ok(stat), Ok(cmdline)) = (
            std::fs::read_to_string(process.path().join("stat")),
            std::fs::read(process.path().join("cmdline")),
        ) else {
            continue;
        };

        let arguments: Vec<&[u8]> = cmdline
            .strip_suffix(b"\0")
            .unwrap_or(&cmdline)
            .split(|byte| *byte == 0)
            .collect();
        if parent(&stat) == Some(supervisor)
            && arguments.len() == 2
            && arguments[1] == b"serve"
            && std::fs::read_link(process.path().join("exe")).is_ok_and(|exe| exe == program)
            && std::fs::read_link(process.path().join("fd/0")).is_ok_and(|stdin| {
                socket_inode(&stdin.to_string_lossy())
                    .is_some_and(|inode| listening.contains(inode))
            })
        {
            return Ok(());
        }
    }

    Err(ReadyError::NoWorker(supervisor))
}

/// Rodzic procesu z jego `stat`: czwarte pole, liczone za nawiasem nazwy (nazwa może mieć spacje
/// i nawiasy).
fn parent(stat: &str) -> Option<u32> {
    let (_, rest) = stat.rsplit_once(')')?;
    rest.split_whitespace().nth(1)?.parse().ok()
}

/// I-węzeł gniazda z celu dowiązania deskryptora (`socket:[inode]`).
fn socket_inode(target: &str) -> Option<&str> {
    target.strip_prefix("socket:[")?.strip_suffix(']')
}

fn is_pid(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|byte| byte.is_ascii_digit())
}

/// Sprawdza, czy na `port` pętli zwrotnej ktoś przechodzi uzgodnienie TLS i odpowiada `200` na
/// `GET /healthz`, każdy krok w `timeout`. Klucza serwera nie przypina: sprawdza tylko podpis
/// uzgodnienia; to, że port trzyma komórka, mówi [`ours`].
pub fn healthz(port: u16, timeout: Duration) -> Result<(), ReadyError> {
    let silent = |error: &dyn std::fmt::Display| ReadyError::Silent(error.to_string());

    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let stream = TcpStream::connect_timeout(&address, timeout).map_err(|error| silent(&error))?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|error| silent(&error))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|error| silent(&error))?;

    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let verifier = Arc::new(AnyKey(provider.signature_verification_algorithms));
    let mut config = ClientConfig::builder_with_provider(provider.into())
        .with_safe_default_protocol_versions()
        .map_err(|error| silent(&error))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let name = ServerName::try_from("aura-cell").map_err(|error| silent(&error))?;
    let connection =
        ClientConnection::new(Arc::new(config), name).map_err(|error| silent(&error))?;

    let mut tls = StreamOwned::new(connection, stream);
    tls.write_all(b"GET /healthz HTTP/1.1\r\nHost: aura-cell\r\nConnection: close\r\n\r\n")
        .map_err(|error| silent(&error))?;

    let mut answer = Vec::new();
    let mut chunk = [0u8; 256];
    while !answer.windows(2).any(|pair| pair == b"\r\n") && answer.len() < 1024 {
        match tls.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => answer.extend_from_slice(&chunk[..read]),
            Err(error) => return Err(silent(&error)),
        }
    }

    if answer.starts_with(b"HTTP/1.1 200 ") {
        return Ok(());
    }

    let line = answer
        .split(|byte| *byte == b'\r')
        .next()
        .unwrap_or_default();
    Err(ReadyError::Silent(format!(
        "answered {:?}",
        String::from_utf8_lossy(line)
    )))
}

/// Każdy certyfikat, ale tylko z ważnym podpisem uzgodnienia.
#[derive(Debug)]
struct AnyKey(WebPkiSupportedAlgorithms);

impl ServerCertVerifier for AnyKey {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, certificate, signature, &self.0)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, certificate, signature, &self.0)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_schemes()
    }
}

/// Sprawdza, czy `port` nasłuchuje, i to tylko w procesach widocznych w `proc`.
pub fn ours(proc: &Path, port: u16) -> Result<BTreeSet<String>, ReadyError> {
    let mut inodes = BTreeSet::new();
    for table in ["net/tcp", "net/tcp6"] {
        let path = proc.join(table);
        match std::fs::read_to_string(&path) {
            Ok(text) => inodes.extend(listening(&path, &text, port)?),
            Err(source) if source.kind() == io::ErrorKind::NotFound => {}
            Err(source) => return Err(ReadyError::Read { path, source }),
        }
    }

    if inodes.is_empty() {
        return Err(ReadyError::Nothing(port));
    }

    let ours = sockets(proc)?;
    if inodes.iter().all(|inode| ours.contains(inode)) {
        return Ok(inodes);
    }

    Err(ReadyError::NotOurs(port))
}

/// Węzły gniazd wśród deskryptorów procesów widocznych w `proc`.
fn sockets(proc: &Path) -> Result<BTreeSet<String>, ReadyError> {
    let mut ours = BTreeSet::new();
    let processes = std::fs::read_dir(proc).map_err(|source| ReadyError::Read {
        path: proc.to_owned(),
        source,
    })?;
    for process in processes.flatten() {
        if !is_pid(&process.file_name().to_string_lossy()) {
            continue;
        }

        // Proces mógł zniknąć, a deskryptorów cudzego nie widać: takie się pomija.
        let Ok(descriptors) = std::fs::read_dir(process.path().join("fd")) else {
            continue;
        };

        for descriptor in descriptors.flatten() {
            let Ok(target) = std::fs::read_link(descriptor.path()) else {
                continue;
            };

            if let Some(inode) = socket_inode(&target.to_string_lossy()) {
                ours.insert(inode.to_owned());
            }
        }
    }

    Ok(ours)
}

/// Węzły gniazd tablicy `text`, które nasłuchują na `port`.
fn listening(path: &Path, text: &str, port: u16) -> Result<Vec<String>, ReadyError> {
    let want = format!(":{port:04X}");
    let mut inodes = Vec::new();
    for line in text.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 {
            return Err(ReadyError::Line {
                path: path.to_owned(),
                fields: fields.len(),
            });
        }

        if fields[1].ends_with(&want) && fields[3] == LISTEN {
            inodes.push(fields[9].to_owned());
        }
    }

    Ok(inodes)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;

    use super::*;

    const HEADER: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";

    fn line(local: &str, state: &str, inode: &str) -> String {
        format!(
            "   0: {local} 00000000:0000 {state} 00000000:00000000 00:00000000 00000000     0        0 {inode} 1 0000000000000000 100 0 0 10 0\n"
        )
    }

    /// Atrapa `proc`: tablice gniazd i procesy z deskryptorami.
    fn proc(
        tcp: &[String],
        tcp6: Option<&[String]>,
        processes: &[(&str, &[&str])],
    ) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("net")).unwrap();
        fs::write(
            dir.path().join("net/tcp"),
            format!("{HEADER}{}", tcp.concat()),
        )
        .unwrap();
        if let Some(tcp6) = tcp6 {
            fs::write(
                dir.path().join("net/tcp6"),
                format!("{HEADER}{}", tcp6.concat()),
            )
            .unwrap();
        }

        fs::create_dir(dir.path().join("self")).unwrap();
        for (pid, targets) in processes {
            let fd = dir.path().join(pid).join("fd");
            fs::create_dir_all(&fd).unwrap();
            for (n, target) in targets.iter().enumerate() {
                symlink(target, fd.join(n.to_string())).unwrap();
            }
        }

        dir
    }

    #[test]
    fn the_port_is_ready_when_it_listens_in_a_process_here() {
        let proc = proc(
            &[line("00000000:2256", LISTEN, "4242")],
            None,
            &[("1", &["/dev/null", "socket:[4242]"])],
        );
        ours(proc.path(), 8790).unwrap();
    }

    #[test]
    fn the_port_of_ipv6_counts_too() {
        let proc = proc(
            &[],
            Some(&[line("00000000000000000000000000000000:2256", LISTEN, "77")]),
            &[("12", &["socket:[77]"])],
        );
        ours(proc.path(), 8790).unwrap();
    }

    #[test]
    fn a_socket_of_another_container_is_not_ours() {
        let proc = proc(
            &[line("00000000:2256", LISTEN, "4242")],
            None,
            &[("1", &["socket:[4243]", "socket:[42420]", "socket:[4242"])],
        );
        assert!(matches!(
            ours(proc.path(), 8790),
            Err(ReadyError::NotOurs(8790))
        ));
    }

    #[test]
    fn a_socket_of_another_container_next_to_ours_is_not_ready() {
        // Najemca na [::]:8790 z IPV6_V6ONLY obok komórki na IPv4.
        let proc = proc(
            &[line("00000000:2256", LISTEN, "4242")],
            Some(&[line("00000000000000000000000000000000:2256", LISTEN, "77")]),
            &[("1", &["socket:[4242]"])],
        );
        assert!(matches!(
            ours(proc.path(), 8790),
            Err(ReadyError::NotOurs(8790))
        ));

        // Oba gniazda komórki: gotowa.
        let proc = self::proc(
            &[line("00000000:2256", LISTEN, "4242")],
            Some(&[line("00000000000000000000000000000000:2256", LISTEN, "77")]),
            &[("1", &["socket:[4242]"]), ("2", &["socket:[77]"])],
        );
        ours(proc.path(), 8790).unwrap();
    }

    /// Port 0 to port od systemu: sonda odmawia, zanim cokolwiek przeczyta.
    #[test]
    fn the_probe_refuses_the_port_of_the_system() {
        let proc = tempfile::tempdir().unwrap();
        assert!(matches!(
            ready(proc.path(), 0, 1),
            Err(ReadyError::SystemPort)
        ));
    }

    #[test]
    fn only_a_listening_socket_on_the_port_counts() {
        let proc = proc(
            &[
                line("00000000:2256", "01", "1"),
                line("00000000:2257", LISTEN, "2"),
                line("00000000:12256", LISTEN, "3"),
            ],
            None,
            &[("1", &["socket:[1]", "socket:[2]"])],
        );
        assert!(matches!(
            ours(proc.path(), 8790),
            Err(ReadyError::Nothing(8790))
        ));
    }

    #[test]
    fn a_short_line_is_an_error() {
        let proc = proc(
            &["   0: 00000000:2256 00000000:0000 0A\n".to_owned()],
            None,
            &[],
        );
        assert!(matches!(
            ours(proc.path(), 8790),
            Err(ReadyError::Line { fields: 4, .. })
        ));
    }

    #[test]
    fn directories_that_are_not_processes_are_skipped() {
        let proc = proc(
            &[line("00000000:2256", LISTEN, "5")],
            None,
            &[("sys", &["socket:[5]"]), ("2", &["socket:[5]"])],
        );
        ours(proc.path(), 8790).unwrap();

        let proc = self::proc(
            &[line("00000000:2256", LISTEN, "5")],
            None,
            &[("sys", &["socket:[5]"])],
        );
        assert!(matches!(
            ours(proc.path(), 8790),
            Err(ReadyError::NotOurs(8790))
        ));
    }

    /// Proces `pid` w atrapie `proc` z rodzicem `parent` i argumentami `arguments`, z programem
    /// `/usr/bin/aura-cell` i gniazdem 4242 jako stdin.
    fn process(proc: &Path, pid: &str, name: &str, parent: u32, arguments: &[&str]) {
        program(
            proc,
            pid,
            name,
            parent,
            arguments,
            "/usr/bin/aura-cell",
            "socket:[4242]",
        );
    }

    /// Jak [`process`], z programem `exe` i stdin `stdin`.
    fn program(
        proc: &Path,
        pid: &str,
        name: &str,
        parent: u32,
        arguments: &[&str],
        exe: &str,
        stdin: &str,
    ) {
        let dir = proc.join(pid);
        fs::create_dir_all(dir.join("fd")).unwrap();
        symlink(exe, dir.join("exe")).unwrap();
        symlink(stdin, dir.join("fd/0")).unwrap();
        fs::write(
            dir.join("stat"),
            format!("{pid} ({name}) S {parent} {pid} {pid} 0 -1 4194560 0 0\n"),
        )
        .unwrap();
        let mut cmdline = arguments.join("\0");
        cmdline.push('\0');
        fs::write(dir.join("cmdline"), cmdline).unwrap();
    }

    #[test]
    fn the_worker_is_the_child_of_the_supervisor_that_serves() {
        let proc = proc(&[], None, &[]);
        let listening = BTreeSet::from(["4242".to_owned(), "4243".to_owned()]);
        process(proc.path(), "1", "aura-cell", 0, &["/usr/bin/aura-cell"]);
        process(
            proc.path(),
            "40",
            "aura-cell",
            0,
            &["/usr/bin/aura-cell", "ready"],
        );
        // Nadzorca i sonda to też aura-cell, ale żaden nie jest częścią roboczą.
        assert!(matches!(
            worker(proc.path(), 1, &listening),
            Err(ReadyError::NoWorker(1))
        ));

        // `serve` pod innym rodzicem, z dodatkowym argumentem albo innym słowem się nie liczy.
        process(
            proc.path(),
            "41",
            "aura-cell",
            40,
            &["/usr/bin/aura-cell", "serve"],
        );
        process(
            proc.path(),
            "42",
            "aura-cell",
            1,
            &["/usr/bin/aura-cell", "serve", "x"],
        );
        process(
            proc.path(),
            "43",
            "aura-cell",
            1,
            &["/usr/bin/aura-cell", "serves"],
        );
        process(
            proc.path(),
            "44",
            "a) S 1 (b",
            2,
            &["serve", "/usr/bin/aura-cell"],
        );
        assert!(matches!(
            worker(proc.path(), 1, &listening),
            Err(ReadyError::NoWorker(1))
        ));

        // `serve` innego programu albo bez nasłuchującego gniazda na porcie jako stdin się nie liczy.
        let serve = ["/usr/bin/aura-cell", "serve"];
        program(
            proc.path(),
            "46",
            "aura-cell",
            1,
            &serve,
            "/tmp/aura-cell",
            "socket:[4242]",
        );
        program(
            proc.path(),
            "47",
            "aura-cell",
            1,
            &serve,
            "/usr/bin/aura-cell",
            "socket:[4244]",
        );
        program(
            proc.path(),
            "48",
            "aura-cell",
            1,
            &serve,
            "/usr/bin/aura-cell",
            "/dev/null",
        );
        assert!(matches!(
            worker(proc.path(), 1, &listening),
            Err(ReadyError::NoWorker(1))
        ));

        program(
            proc.path(),
            "45",
            "aura-cell",
            1,
            &serve,
            "/usr/bin/aura-cell",
            "socket:[4243]",
        );
        worker(proc.path(), 1, &listening).unwrap();
        assert!(matches!(
            worker(proc.path(), 2, &listening),
            Err(ReadyError::NoWorker(2))
        ));
    }

    /// Port w procesie komórki bez części roboczej to NotReady, zanim sonda w ogóle zapyta port.
    #[test]
    fn a_port_held_without_a_worker_is_not_ready() {
        let proc = proc(&[line("00000000:2256", LISTEN, "4242")], None, &[]);
        // Nadzorca trzyma gniazdo jako swoje fd 0, jak w atrapie każdego procesu.
        process(proc.path(), "1", "aura-cell", 0, &["/usr/bin/aura-cell"]);
        assert!(matches!(
            ready(proc.path(), 8790, 1),
            Err(ReadyError::NoWorker(1))
        ));
    }

    #[test]
    fn the_parent_is_read_past_a_name_with_brackets() {
        assert_eq!(parent("7 (a) S 1 (b) R 9 7 7"), Some(9));
        assert_eq!(parent("7 (aura-cell) S 1 7 7"), Some(1));
        assert_eq!(parent("7 (aura-cell"), None);
        assert_eq!(parent("7 (x) S"), None);
    }
}
