//! Sonda operatora `aura-cell ready` (AF-Q218 P5): czy port komórki nasłuchuje tylko w procesach
//! tego kontenera.
//!
//! Kontener najemcy dzieli sieć poda i może nasłuchiwać na porcie, gdy komórka nie nasłuchuje,
//! albo obok niej w drugiej rodzinie adresów (np. `[::]:8790` z `IPV6_V6ONLY`), ale nie dzieli
//! jej procesów. Każde gniazdo, które nasłuchuje na porcie (z `net/tcp` i `net/tcp6`), musi więc
//! być jednym z deskryptorów procesu, który `proc` tu pokazuje. Sama odpowiedź na porcie niczego
//! nie dowodzi.

use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};

use thiserror::Error;

/// Stan gniazda nasłuchującego w `net/tcp`.
const LISTEN: &str = "0A";

/// Odpowiedź sondy, gdy komórka nie jest gotowa.
#[derive(Debug, Error)]
pub enum ReadyError {
    #[error("nothing listens on the port {0}")]
    Nothing(u16),
    #[error("the port {0} listens in a process outside the cell")]
    NotOurs(u16),
    #[error("{path}: {source}")]
    Read { path: PathBuf, source: io::Error },
    #[error("{path}: a line of {fields} fields")]
    Line { path: PathBuf, fields: usize },
}

/// Sprawdza, czy `port` nasłuchuje, i to tylko w procesach widocznych w `proc`.
pub fn ready(proc: &Path, port: u16) -> Result<(), ReadyError> {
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
        return Ok(());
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
        let name = process.file_name();
        if !name
            .to_string_lossy()
            .bytes()
            .all(|byte| byte.is_ascii_digit())
        {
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

            let target = target.to_string_lossy();
            if let Some(inode) = target
                .strip_prefix("socket:[")
                .and_then(|rest| rest.strip_suffix(']'))
            {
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
        ready(proc.path(), 8790).unwrap();
    }

    #[test]
    fn the_port_of_ipv6_counts_too() {
        let proc = proc(
            &[],
            Some(&[line("00000000000000000000000000000000:2256", LISTEN, "77")]),
            &[("12", &["socket:[77]"])],
        );
        ready(proc.path(), 8790).unwrap();
    }

    #[test]
    fn a_socket_of_another_container_is_not_ours() {
        let proc = proc(
            &[line("00000000:2256", LISTEN, "4242")],
            None,
            &[("1", &["socket:[4243]", "socket:[42420]", "socket:[4242"])],
        );
        assert!(matches!(
            ready(proc.path(), 8790),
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
            ready(proc.path(), 8790),
            Err(ReadyError::NotOurs(8790))
        ));

        // Oba gniazda komórki: gotowa.
        let proc = self::proc(
            &[line("00000000:2256", LISTEN, "4242")],
            Some(&[line("00000000000000000000000000000000:2256", LISTEN, "77")]),
            &[("1", &["socket:[4242]"]), ("2", &["socket:[77]"])],
        );
        ready(proc.path(), 8790).unwrap();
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
            ready(proc.path(), 8790),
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
            ready(proc.path(), 8790),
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
        ready(proc.path(), 8790).unwrap();

        let proc = self::proc(
            &[line("00000000:2256", LISTEN, "5")],
            None,
            &[("sys", &["socket:[5]"])],
        );
        assert!(matches!(
            ready(proc.path(), 8790),
            Err(ReadyError::NotOurs(8790))
        ));
    }
}
