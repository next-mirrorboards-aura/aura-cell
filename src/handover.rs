//! Przekazanie gniazda portu strażnika z kontenera komórki do kontenera strażnika (tylko Linux).
//!
//! Port strażnika trzyma nadzorca komórki, a strażnik działa w osobnym kontenerze, jako osobny
//! użytkownik i z osobnym limitem pamięci. Oba kontenery mają wspólny wolumen z jednym gniazdem
//! `AF_UNIX`/`SOCK_SEQPACKET`: zakłada je `serve` ([`listen`], [`give`]), a łączy się z nim
//! strażnik ([`take`], [`follow`]). Pierwszą wiadomością połączenia jest [`Control::Guard`]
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

use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
use std::path::Path;
use std::time::{Duration, Instant};

use nix::sys::socket::getsockopt;
use nix::sys::socket::sockopt::PeerCredentials;
use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
use tokio::sync::{mpsc, oneshot};

use crate::control::{self, Control, ControlError};
use crate::guard_link::GuardLink;
use crate::serve_link::ServeLink;
use crate::supervisor::Backoff;

/// Przerwa po połączeniu, którego `serve` nie przyjęło, i przed kolejną próbą strażnika, gdy
/// gniazda jeszcze nie ma.
pub const PAUSE: Duration = Duration::from_millis(100);

/// Kolejka gniazda: strażnik jest jeden, zapas jest na jego poprzedni proces.
const BACKLOG: i32 = 4;

fn socket() -> io::Result<OwnedFd> {
    Ok(rustix::net::socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?)
}

/// Nasłuchujące gniazdo pod `path`, do którego może się połączyć każdy użytkownik (sprawdza go
/// [`give`]). Gniazdo poprzedniego `serve` usuwa; coś innego pod tą ścieżką to błąd.
pub fn listen(path: &Path) -> io::Result<OwnedFd> {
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

    let socket = socket()?;
    rustix::net::bind(&socket, &SocketAddrUnix::new(path)?)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
    rustix::net::listen(&socket, BACKLOG)?;

    Ok(socket)
}

/// Przyjmuje na `socket` kolejne połączenia użytkownika `user`, każdemu podaje gniazdo portu
/// strażnika `guard` i prowadzi jego łącze w `link` do końca. Nie wraca; biegnie w swoim wątku.
///
/// Po łączu, które się skończyło, następne połączenie czeka przerwę [`Backoff`]: strażnik, który
/// pada od razu, nie zajmuje `serve`.
pub fn give(socket: &OwnedFd, guard: &OwnedFd, user: u32, link: &GuardLink) -> ! {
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
        let given = guard
            .try_clone()
            .and_then(|guard| control::send(&end, Control::Guard(guard)));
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

/// Łączy się z gniazdem pod `path` i bierze gniazdo portu strażnika: łącze z `serve` i ten port.
/// Czeka, dopóki `serve` ma poprzednie połączenie.
pub fn take(path: &Path) -> Result<(OwnedFd, OwnedFd), ControlError> {
    let link = socket()?;
    let address = SocketAddrUnix::new(path).map_err(io::Error::from)?;
    rustix::io::retry_on_intr(|| rustix::net::connect(&link, &address)).map_err(io::Error::from)?;
    match control::receive(&link)? {
        Some(Control::Guard(guard)) => Ok((link, guard)),
        Some(Control::Cell(_)) => {
            Err(io::Error::other("the sockets of the cell, not of the guard").into())
        }
        None => Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "the cell closed the connection without the port of the guard",
        )
        .into()),
    }
}

/// Port strażnika na czas jednego łącza.
#[derive(Debug)]
pub struct Port {
    /// Gniazdo nasłuchujące na porcie strażnika.
    pub listener: OwnedFd,
    /// Kończy się (błędem kanału) z końcem łącza: strażnik przestaje wtedy przyjmować na
    /// `listener` i zamyka go.
    pub over: oneshot::Receiver<()>,
}

/// Trzyma strażnika przy `serve`: łączy się pod `path`, podaje port do `ports` i prowadzi łącze
/// w `link` do końca, a potem od nowa. Kończy się, gdy nikt już nie bierze portów; biegnie
/// w swoim wątku.
pub fn follow(path: &Path, link: &ServeLink, ports: &mpsc::Sender<Port>) {
    let mut backoff = Backoff::default();
    let mut waiting = false;
    loop {
        match take(path) {
            Ok((end, listener)) => {
                waiting = false;
                let started = Instant::now();
                let (held, over) = oneshot::channel();
                if ports.blocking_send(Port { listener, over }).is_err() {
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

    /// Gniazdo komórki w `dir` dla użytkownika `user`, które podaje `guard`.
    fn cell(dir: &Path, guard: OwnedFd, user: u32) -> (std::path::PathBuf, Arc<GuardLink>) {
        let path = dir.join("cell.sock");
        let socket = listen(&path).unwrap();
        let link = Arc::new(GuardLink::default());
        let giving = Arc::clone(&link);
        std::thread::spawn(move || give(&socket, &guard, user, &giving));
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

        let (first, socket) = take(&path).unwrap();
        assert_eq!(crate::server::bound_port(&socket).unwrap(), number);
        assert_eq!(generation().await, 1);

        let next = {
            let path = path.clone();
            tokio::task::spawn_blocking(move || take(&path).unwrap())
        };
        tokio::time::sleep(PAUSE * 3).await;
        assert!(!next.is_finished(), "a second guard next to the first");
        drop(first);
        let (_second, socket) = tokio::time::timeout(Duration::from_secs(5), next)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(crate::server::bound_port(&socket).unwrap(), number);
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
