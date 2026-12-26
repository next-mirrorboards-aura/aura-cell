//! Przekazanie gniazd strażnika z kontenera komórki do kontenera strażnika (tylko Linux).
//!
//! Port strażnika trzyma nadzorca komórki, a strażnik działa w osobnym kontenerze, jako osobny
//! użytkownik i z osobnym limitem pamięci. Oba kontenery mają wspólny wolumen z gniazdem
//! `AF_UNIX`/`SOCK_SEQPACKET`: zakłada je `serve` ([`listen`], [`give`]), a łączy się z nim
//! strażnik ([`take`], [`follow`]). Pierwszą wiadomością połączenia jest [`Control::Handover`]
//! z gniazdem portu, a potem to samo połączenie jest łączem `serve` ↔ strażnik ([`crate::link`])
//! do swojego końca. Koniec połączenia mówi każdej stronie, że drugiej już nie ma.
//!
//! `serve` przyjmuje tylko proces użytkownika strażnika (`SO_PEERCRED`) i jedno połączenie naraz:
//! kolejne czeka w kolejce, aż poprzednie się skończy. Każde przyjęte połączenie to następna
//! generacja łącza. Inny użytkownik nie dostaje ani bajta. Strażnik montuje wolumen tylko do
//! odczytu, więc nie podstawi swojego gniazda, a najemca nie montuje go wcale.
//!
//! Po końcu łącza strażnik zamyka swój deskryptor portu i łączy się od nowa: nadzorca komórki,
//! który wstaje po restarcie swojego kontenera, inaczej nie związałby portu, który strażnik jeszcze
//! trzyma.
//!
//! W komórce z łącznikiem ta sama wiadomość niesie gniazdo, na którym strażnik odpowiada łącznikowi, gdzie
//! działają usługi ([`listen_for_questions`], `aura_guard::local`). Strażnik nie założy go sam, bo wolumen
//! ma tylko do odczytu. Każde `serve` zakłada je od nowa, a trzyma tak długo, jak żyje, więc następny
//! strażnik dostaje to samo, a pytanie z przerwy czeka w kolejce. Z końcem łącza strażnik kończy też to
//! słuchanie i połączenia, które na nim przyjął: łącznik łączy się od nowa i trafia do następnego.

use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
use std::path::Path;
use std::time::{Duration, Instant};

use nix::sys::socket::getsockopt;
use nix::sys::socket::sockopt::PeerCredentials;
use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
use tokio::sync::{mpsc, watch};

use crate::control::{self, Control, ControlError, Handover};
use crate::guard_link::GuardLink;
use crate::serve_link::ServeLink;
use crate::supervisor::Backoff;

/// Przerwa po połączeniu, którego `serve` nie przyjęło, i przed kolejną próbą strażnika, gdy
/// gniazda jeszcze nie ma.
pub const PAUSE: Duration = Duration::from_millis(100);

/// Kolejka gniazda: strażnik i łącznik są po jednym, zapas jest na ich poprzednie procesy.
const BACKLOG: i32 = 4;

fn socket(kind: SocketType) -> io::Result<OwnedFd> {
    Ok(rustix::net::socket_with(
        AddressFamily::UNIX,
        kind,
        SocketFlags::CLOEXEC,
        None,
    )?)
}

/// Nasłuchujące gniazdo łącza pod `path`, do którego może się połączyć każdy użytkownik (sprawdza go
/// [`give`]). Gniazdo poprzedniego `serve` usuwa; coś innego pod tą ścieżką to błąd.
pub fn listen(path: &Path) -> io::Result<OwnedFd> {
    bind(path, SocketType::SEQPACKET)
}

/// Tak samo gniazdo pytań łącznika, które strażnik dostaje razem z portem i na którym sam sprawdza
/// użytkownika. Poprzednie usuwa także wtedy, gdy żywy strażnik jeszcze go słucha: to `serve`, które
/// mu je dało, już nie żyje.
pub fn listen_for_questions(path: &Path) -> io::Result<OwnedFd> {
    bind(path, SocketType::STREAM)
}

fn bind(path: &Path, kind: SocketType) -> io::Result<OwnedFd> {
    match std::fs::symlink_metadata(path) {
        Ok(found) if found.file_type().is_socket() => std::fs::remove_file(path)?,
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "the path of the socket of the cell holds something else",
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }

    let socket = socket(kind)?;
    rustix::net::bind(&socket, &SocketAddrUnix::new(path)?)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
    rustix::net::listen(&socket, BACKLOG)?;

    Ok(socket)
}

/// Przyjmuje na `socket` kolejne połączenia użytkownika `user`, każdemu podaje gniazda strażnika
/// `sockets` i prowadzi jego łącze w `link` do końca. Nie wraca; biegnie w swoim wątku.
///
/// Po łączu, które się skończyło, następne połączenie czeka przerwę [`Backoff`]: strażnik, który
/// pada od razu, nie zajmuje `serve`.
pub fn give(socket: &OwnedFd, sockets: &Handover, user: u32, link: &GuardLink) -> ! {
    let mut backoff = Backoff::default();
    let mut generation = 0;
    loop {
        let end = match accept(socket, user) {
            Ok(end) => end,
            Err(error) => {
                tracing::warn!(%error, "a connection to the socket of the cell");
                std::thread::sleep(PAUSE);
                continue;
            }
        };
        let given = sockets
            .try_clone()
            .and_then(|sockets| control::send(&end, Control::Handover(sockets)));
        if let Err(error) = given {
            tracing::warn!(%error, "the port of the guard to the guard");
            std::thread::sleep(PAUSE);
            continue;
        }

        generation += 1;
        tracing::info!(generation, "a link to the guard");
        let started = Instant::now();
        link.follow(generation, end);
        std::thread::sleep(backoff.after(started.elapsed()));
    }
}

/// Następne połączenie, tylko od użytkownika `user`.
fn accept(socket: &OwnedFd, user: u32) -> io::Result<OwnedFd> {
    let end = rustix::io::retry_on_intr(|| rustix::net::accept_with(socket, SocketFlags::CLOEXEC))?;
    // Przez nix, nie rustix: strażnik działa w innym kontenerze, więc jądro daje jego pid jako 0,
    // a `rustix::net::UCred` trzyma pid jako liczbę niezerową i z dobrej odpowiedzi robi błąd.
    let peer = getsockopt(&end, PeerCredentials)
        .map_err(io::Error::from)?
        .uid();
    if peer != user {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("the user {peer} is not the guard ({user})"),
        ));
    }

    Ok(end)
}

/// Łączy się z gniazdem pod `path` i bierze gniazda strażnika: łącze z `serve` i te gniazda.
/// Czeka, dopóki `serve` ma poprzednie połączenie.
pub fn take(path: &Path) -> Result<(OwnedFd, Handover), ControlError> {
    let link = socket(SocketType::SEQPACKET)?;
    let address = SocketAddrUnix::new(path).map_err(io::Error::from)?;
    rustix::io::retry_on_intr(|| rustix::net::connect(&link, &address)).map_err(io::Error::from)?;
    match control::receive(&link)? {
        Some(Control::Handover(sockets)) => Ok((link, sockets)),
        Some(Control::Cell(_) | Control::Guard(_)) => Err(io::Error::other(
            "a message of the supervisor, not the sockets of the guard",
        )
        .into()),
        None => Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "the cell closed the connection without the port of the guard",
        )
        .into()),
    }
}

/// Gniazda strażnika na czas jednego łącza.
#[derive(Debug)]
pub struct Given {
    pub sockets: Handover,
    /// Kończy się (błędem kanału) z końcem łącza: strażnik przestaje wtedy przyjmować na `sockets`
    /// i zamyka je.
    pub over: watch::Receiver<()>,
}

/// Trzyma strażnika przy `serve`: łączy się pod `path`, podaje gniazda do `given` i prowadzi łącze
/// w `link` do końca, a potem od nowa. Kończy się, gdy nikt już ich nie bierze; biegnie
/// w swoim wątku.
pub fn follow(path: &Path, link: &ServeLink, given: &mpsc::Sender<Given>) {
    let mut backoff = Backoff::default();
    let mut waiting = false;
    loop {
        match take(path) {
            Ok((end, sockets)) => {
                waiting = false;
                let started = Instant::now();
                let (held, over) = watch::channel(());
                if given.blocking_send(Given { sockets, over }).is_err() {
                    return;
                }
                link.follow(end);
                drop(held);
                // Przerwę między łączami trzyma `serve`; tu liczy się tylko dłuższa praca.
                if started.elapsed() >= crate::supervisor::BACKOFF_RESET {
                    backoff = Backoff::default();
                }
            }
            // Gniazda jeszcze nie ma: `serve` nie wstało albo jego nadzorca nie związał portu.
            Err(ControlError::Io(error))
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                ) =>
            {
                if !waiting {
                    tracing::info!("waiting for the cell");
                    waiting = true;
                }
                std::thread::sleep(PAUSE);
            }
            Err(error) => {
                let pause = backoff.after(Duration::ZERO);
                tracing::warn!(%error, pause_ms = pause.as_millis() as u64, "no port of the guard from the cell");
                std::thread::sleep(pause);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    fn port() -> OwnedFd {
        crate::server::bind(0).unwrap().into()
    }

    fn own() -> u32 {
        rustix::process::geteuid().as_raw()
    }

    /// Gniazdo komórki bez łącznika w `dir` dla użytkownika `user`, które podaje `guard`.
    fn cell(dir: &Path, guard: OwnedFd, user: u32) -> (std::path::PathBuf, Arc<GuardLink>) {
        let path = dir.join("cell.sock");
        let socket = listen(&path).unwrap();
        let link = Arc::new(GuardLink::default());
        let giving = Arc::clone(&link);
        let sockets = Handover {
            guard,
            ledger: None,
        };
        std::thread::spawn(move || give(&socket, &sockets, user, &giving));
        (path, link)
    }

    /// Strażnik dostaje port i łącze; drugie połączenie czeka na koniec pierwszego i jest następną
    /// generacją.
    #[tokio::test]
    async fn one_guard_at_a_time_gets_the_port_and_the_link() {
        let dir = tempfile::tempdir().unwrap();
        let guard = port();
        let number = crate::server::bound_port(&guard).unwrap();
        let (path, link) = cell(dir.path(), guard, own());
        let mut state = link.state();
        let mut generation = async || {
            state
                .wait_for(Option::is_some)
                .await
                .unwrap()
                .as_ref()
                .unwrap()
                .generation
        };

        let (first, sockets) = take(&path).unwrap();
        assert_eq!(crate::server::bound_port(&sockets.guard).unwrap(), number);
        assert!(sockets.ledger.is_none());
        assert_eq!(generation().await, 1);

        let next = {
            let path = path.clone();
            tokio::task::spawn_blocking(move || take(&path).unwrap())
        };
        tokio::time::sleep(PAUSE * 3).await;
        assert!(!next.is_finished(), "a second guard next to the first");
        drop(first);
        let (_second, sockets) = tokio::time::timeout(Duration::from_secs(5), next)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(crate::server::bound_port(&sockets.guard).unwrap(), number);
        assert_eq!(generation().await, 2);
    }

    /// Inny użytkownik dostaje koniec połączenia bez bajta, a `serve` nie ma z nim łącza.
    #[tokio::test]
    async fn another_user_gets_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (path, link) = cell(dir.path(), port(), own() + 1);
        let refused = tokio::task::spawn_blocking(move || take(&path))
            .await
            .unwrap();
        assert!(
            matches!(&refused, Err(ControlError::Io(error)) if error.kind() == io::ErrorKind::UnexpectedEof),
            "{refused:?}"
        );
        assert_eq!(*link.state().borrow(), None);
    }

    /// Nowe gniazdo pytań łącznika zastępuje poprzednie, którego ktoś jeszcze słucha: łącznik, który
    /// łączy się pod tą samą ścieżką, trafia do nowego.
    #[test]
    fn the_questions_go_to_the_newest_socket() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.sock");
        let listen = || {
            let socket = listen_for_questions(&path).unwrap();
            let listener = std::os::unix::net::UnixListener::from(socket);
            listener.set_nonblocking(true).unwrap();
            listener
        };
        let former = listen();
        let current = listen();
        let _asking = std::os::unix::net::UnixStream::connect(&path).unwrap();
        assert!(current.accept().is_ok());
        let refused = former.accept().unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::WouldBlock);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o666);
    }

    /// Gniazdo poprzedniego `serve` ustępuje nowemu, a każdy użytkownik może się z nim połączyć;
    /// czegoś, co nie jest gniazdem, komórka nie rusza.
    #[test]
    fn the_socket_of_a_former_serve_gives_way() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cell.sock");
        assert!(matches!(
            take(&path),
            Err(ControlError::Io(error)) if error.kind() == io::ErrorKind::NotFound
        ));
        drop(listen(&path).unwrap());
        assert!(matches!(
            take(&path),
            Err(ControlError::Io(error)) if error.kind() == io::ErrorKind::ConnectionRefused
        ));
        let _socket = listen(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o666);

        for other in ["file", "link", "directory"] {
            let path = dir.path().join(other);
            match other {
                "file" => std::fs::write(&path, "kept").unwrap(),
                "link" => std::os::unix::fs::symlink(dir.path().join("cell.sock"), &path).unwrap(),
                _ => std::fs::create_dir(&path).unwrap(),
            }
            let refused = listen(&path).unwrap_err();
            assert_eq!(refused.kind(), io::ErrorKind::AlreadyExists, "{other}");
            assert!(std::fs::symlink_metadata(&path).is_ok(), "{other}");
        }
    }
}
