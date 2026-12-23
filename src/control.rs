//! Gniazdo sterujące nadzorca → dziecko i wiadomość z deskryptorami (tylko Linux).
//!
//! Dziecko nadzorcy ([`crate::supervisor`]) dostaje jako fd 0 swój koniec pary
//! `AF_UNIX`/`SOCK_SEQPACKET`, a przez nią gniazda nasłuchujące (SCM_RIGHTS, `rustix`, bez
//! `unsafe`):
//!
//! - [`Control::Cell`] raz, zaraz po starcie `serve`: gniazdo komórki i gniazdo sondy;
//! - [`Control::Guard`] raz, gdy nadzorca komórki związał port strażnika: jego gniazdo. Tą samą
//!   wiadomością `serve` podaje je strażnikowi w drugim kontenerze ([`crate::handover`]).
//!
//! Dziecko strażnika nie dostaje przez gniazdo sterujące nic. Koniec gniazda mówi każdemu
//! dziecku, że nadzorcy już nie ma.
//!
//! Wiadomość: `u8 wersja ‖ u8 rodzaj`, dokładnie [`MESSAGE`] bajtów, i tyle deskryptorów, ile
//! niesie rodzaj. Odbiorca bierze deskryptory z `MSG_CMSG_CLOEXEC` (nie przechodzą przez `exec`),
//! odrzuca wiadomość uciętą (`MSG_TRUNC`, `MSG_CTRUNC`), o innej długości, wersji, rodzaju albo
//! liczbie deskryptorów i sprawdza rodzaj każdego gniazda (`SO_TYPE`, `SO_DOMAIN`,
//! `SO_ACCEPTCONN`). Odrzucone deskryptory zamyka.
//!
//! Nadawca wysyła bez czekania (`MSG_DONTWAIT`) i bez SIGPIPE (`MSG_NOSIGNAL`): dziecko, które
//! nie czyta, nie zatrzymuje nadzorcy, tylko kończy się jako dziecko, którego nie da się
//! sterować.

use std::io::{self, IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
    SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketFlags, SocketType,
};
use thiserror::Error;

/// Wersja wiadomości sterujących.
pub const VERSION: u8 = 2;

/// Długość każdej wiadomości: wersja i rodzaj.
pub const MESSAGE: usize = 2;

/// Najwięcej deskryptorów jednej wiadomości: [`Control::Cell`].
const MOST_DESCRIPTORS: usize = 2;

const CELL: u8 = 1;
const GUARD: u8 = 2;

/// Wiadomość z gniazdami nasłuchującymi.
#[derive(Debug)]
pub enum Control {
    /// Gniazdo komórki i gniazdo sondy, w tej kolejności.
    Cell([OwnedFd; 2]),
    /// Gniazdo strażnika.
    Guard(OwnedFd),
}

impl Control {
    /// Ta sama wiadomość z własnymi deskryptorami tych samych gniazd.
    pub fn try_clone(&self) -> io::Result<Control> {
        Ok(match self {
            Control::Cell([cell, probe]) => Control::Cell([cell.try_clone()?, probe.try_clone()?]),
            Control::Guard(guard) => Control::Guard(guard.try_clone()?),
        })
    }
}

/// Wiadomość sterująca, której odbiorca nie przyjmuje.
#[derive(Debug, Error)]
pub enum ControlError {
    #[error("the control socket: {0}")]
    Io(#[from] io::Error),
    #[error("a control message cut short by the kernel")]
    Truncated,
    #[error("a control message of {0} bytes, not {MESSAGE}")]
    Length(usize),
    #[error("a control message of version {0}, not {VERSION}")]
    Version(u8),
    #[error("a control message of the unknown kind {0}")]
    Kind(u8),
    #[error("a control message of the kind {kind} with {count} descriptors")]
    Descriptors { kind: u8, count: usize },
    #[error("a control message with ancillary data other than descriptors")]
    Ancillary,
    #[error("a descriptor of a control message is not a listening TCP socket")]
    Listener,
}

/// Para `AF_UNIX`/`SOCK_SEQPACKET` z `CLOEXEC` na gniazdo sterujące. SEQPACKET zachowuje granice
/// wiadomości: proces, który padnie w połowie, nie zostawia ułamka.
pub fn pair() -> io::Result<(OwnedFd, OwnedFd)> {
    Ok(rustix::net::socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?)
}

/// Wysyła `message` przez gniazdo `control` i zamyka u siebie jego deskryptory.
pub fn send(control: impl AsFd, message: Control) -> io::Result<()> {
    let (kind, descriptors) = match &message {
        Control::Cell([cell, probe]) => (CELL, vec![cell.as_fd(), probe.as_fd()]),
        Control::Guard(guard) => (GUARD, vec![guard.as_fd()]),
    };
    let bytes = [VERSION, kind];

    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MOST_DESCRIPTORS))];
    let mut ancillary = SendAncillaryBuffer::new(&mut space);
    if !ancillary.push(SendAncillaryMessage::ScmRights(&descriptors)) {
        return Err(io::Error::other("no room for the descriptors"));
    }
    let sent = rustix::net::sendmsg(
        control,
        &[IoSlice::new(&bytes)],
        &mut ancillary,
        SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
    )?;
    if sent != MESSAGE {
        return Err(io::Error::other(format!(
            "{sent} bytes of a control message sent"
        )));
    }

    Ok(())
}

/// Odbiera jedną wiadomość z gniazda `control`; `None` to koniec (druga strona zamknęła swój
/// koniec).
pub fn receive(control: impl AsFd) -> Result<Option<Control>, ControlError> {
    // O bajt dłużej: dłuższa wiadomość wychodzi jako ucięta albo o złej długości.
    let mut bytes = [0; MESSAGE + 1];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MOST_DESCRIPTORS))];
    let mut ancillary = RecvAncillaryBuffer::new(&mut space);
    let received = rustix::io::retry_on_intr(|| {
        rustix::net::recvmsg(
            &control,
            &mut [IoSliceMut::new(&mut bytes)],
            &mut ancillary,
            RecvFlags::CMSG_CLOEXEC,
        )
    })
    .map_err(io::Error::from)?;

    // Deskryptory przejmuje od razu: każde odrzucenie niżej je zamyka.
    let mut descriptors = Vec::new();
    let mut other = false;
    for message in ancillary.drain() {
        match message {
            RecvAncillaryMessage::ScmRights(rights) => descriptors.extend(rights),
            _ => other = true,
        }
    }

    if received
        .flags
        .intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC)
    {
        return Err(ControlError::Truncated);
    }
    if other {
        return Err(ControlError::Ancillary);
    }
    if received.bytes == 0 && descriptors.is_empty() {
        return Ok(None);
    }
    if received.bytes != MESSAGE {
        return Err(ControlError::Length(received.bytes));
    }
    let [version, kind, ..] = bytes;
    if version != VERSION {
        return Err(ControlError::Version(version));
    }
    for descriptor in &descriptors {
        check_listener(descriptor.as_fd())?;
    }
    let count = descriptors.len();
    let refused = move |_| ControlError::Descriptors { kind, count };
    let message = match kind {
        CELL => Control::Cell(<[OwnedFd; 2]>::try_from(descriptors).map_err(refused)?),
        GUARD => {
            let [guard] = <[OwnedFd; 1]>::try_from(descriptors).map_err(refused)?;
            Control::Guard(guard)
        }
        kind => return Err(ControlError::Kind(kind)),
    };

    Ok(Some(message))
}

/// Nasłuchujące gniazdo strumieniowe IPv4 albo IPv6. Deskryptor, który nie jest gniazdem
/// (`ENOTSOCK` przy pytaniu o rodzaj), to ta sama nazwana odmowa.
fn check_listener(socket: BorrowedFd<'_>) -> Result<(), ControlError> {
    let listener = (|| {
        let domain = rustix::net::sockopt::socket_domain(socket)?;
        Ok::<_, rustix::io::Errno>(
            rustix::net::sockopt::socket_type(socket)? == SocketType::STREAM
                && (domain == AddressFamily::INET || domain == AddressFamily::INET6)
                && rustix::net::sockopt::socket_acceptconn(socket)?,
        )
    })();
    if listener != Ok(true) {
        return Err(ControlError::Listener);
    }
    Ok(())
}

/// Gniazdo sterujące dziecka w środowisku tokio.
///
/// Czyta je wątek z blokującym `recvmsg` (rejestracja deskryptora w tokio wymaga `unsafe`), który
/// kończy się na końcu gniazda albo na pierwszym błędzie.
#[derive(Debug)]
pub struct Receiver {
    messages: tokio::sync::mpsc::Receiver<Result<Option<Control>, ControlError>>,
}

impl Receiver {
    /// Zaczyna czytać `control`.
    pub fn new(control: OwnedFd) -> io::Result<Receiver> {
        let (sender, messages) = tokio::sync::mpsc::channel(1);
        std::thread::Builder::new()
            .name("control".to_owned())
            .spawn(move || {
                loop {
                    let message = receive(&control);
                    let more = matches!(message, Ok(Some(_)));
                    if sender.blocking_send(message).is_err() || !more {
                        return;
                    }
                }
            })?;
        Ok(Receiver { messages })
    }

    /// Następna wiadomość; `None` to koniec gniazda sterującego.
    pub async fn next(&mut self) -> Result<Option<Control>, ControlError> {
        self.messages.recv().await.unwrap_or(Ok(None))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listener() -> OwnedFd {
        crate::server::bind(0).unwrap().into()
    }

    fn port(socket: &OwnedFd) -> u16 {
        crate::server::bound_port(socket).unwrap()
    }

    #[test]
    fn each_message_carries_its_listeners() {
        let (supervisor, child) = pair().unwrap();
        let message = Control::Cell([listener(), crate::server::bind_probe(0).unwrap().into()]);
        let Control::Cell(sockets) = &message else {
            unreachable!()
        };
        let ports = sockets.each_ref().map(port);
        let guard = listener();
        let guard_port = port(&guard);
        // Klon niesie te same gniazda: nadzorca wysyła go każdemu kolejnemu dziecku.
        send(&supervisor, message.try_clone().unwrap()).unwrap();
        send(&supervisor, message).unwrap();
        send(&supervisor, Control::Guard(guard)).unwrap();

        for _ in 0..2 {
            let Some(Control::Cell(sockets)) = receive(&child).unwrap() else {
                panic!("not the sockets of the cell");
            };
            // Gniazda przyszły w kolejności nadzorcy i z CLOEXEC.
            assert_eq!(sockets.each_ref().map(port), ports);
            for descriptor in &sockets {
                assert!(
                    rustix::io::fcntl_getfd(descriptor)
                        .unwrap()
                        .contains(rustix::io::FdFlags::CLOEXEC)
                );
            }
        }
        let Some(Control::Guard(guard)) = receive(&child).unwrap() else {
            panic!("not the socket of the guard");
        };
        assert_eq!(port(&guard), guard_port);

        drop(supervisor);
        assert!(receive(&child).unwrap().is_none());
    }

    /// Wiadomość z bajtami `bytes` i deskryptorami `descriptors`, wysłana z pominięciem [`send`].
    fn raw(bytes: &[u8], descriptors: &[BorrowedFd<'_>]) -> Result<Option<Control>, ControlError> {
        let (supervisor, child) = pair().unwrap();
        let mut space =
            [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MOST_DESCRIPTORS + 1))];
        let mut ancillary = SendAncillaryBuffer::new(&mut space);
        if !descriptors.is_empty() {
            assert!(ancillary.push(SendAncillaryMessage::ScmRights(descriptors)));
        }
        rustix::net::sendmsg(
            &supervisor,
            &[IoSlice::new(bytes)],
            &mut ancillary,
            SendFlags::empty(),
        )
        .unwrap();
        receive(&child)
    }

    #[test]
    fn a_wrong_message_is_refused() {
        let listener = listener();
        let one = listener.as_fd();

        // Bufor ma miejsce na bajt więcej: wiadomość o bajt dłuższa ma złą długość, o dwa dłuższa
        // jest ucięta.
        assert!(matches!(
            raw(&[VERSION, GUARD, 0], &[one]),
            Err(ControlError::Length(3))
        ));
        assert!(matches!(
            raw(&[VERSION, GUARD, 0, 0], &[one]),
            Err(ControlError::Truncated)
        ));
        assert!(matches!(
            raw(&[VERSION], &[one]),
            Err(ControlError::Length(1))
        ));
        for version in [1, 3] {
            assert!(matches!(
                raw(&[version, GUARD], &[one]),
                Err(ControlError::Version(got)) if got == version
            ));
        }
        for kind in [0, 3] {
            assert!(matches!(
                raw(&[VERSION, kind], &[one]),
                Err(ControlError::Kind(got)) if got == kind
            ));
        }
        for (kind, descriptors) in [
            (CELL, &[][..]),
            (CELL, &[one][..]),
            (GUARD, &[][..]),
            (GUARD, &[one, one][..]),
        ] {
            assert!(
                matches!(
                    raw(&[VERSION, kind], descriptors),
                    Err(ControlError::Descriptors { kind: got, count })
                        if got == kind && count == descriptors.len()
                ),
                "{kind} {}",
                descriptors.len()
            );
        }
        // Trzy deskryptory to odmowa: ucięta, gdy nie mieszczą się w miejscu na dwa, albo o złej
        // liczbie, gdy miejsce od rustix ma zapas wyrównania.
        assert!(matches!(
            raw(&[VERSION, CELL], &[one, one, one]),
            Err(ControlError::Truncated
                | ControlError::Descriptors {
                    kind: CELL,
                    count: 3
                })
        ));
    }

    #[test]
    fn each_descriptor_must_be_a_listening_socket() {
        let listener = listener();
        let (unix, _peer) = pair().unwrap();
        let file = std::fs::File::open("/dev/null").unwrap();
        let stream = std::net::TcpStream::connect(std::net::SocketAddr::from((
            [127, 0, 0, 1],
            port(&listener),
        )))
        .unwrap();
        let unbound =
            socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
        let datagram = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();

        for wrong in [
            file.as_fd(),
            stream.as_fd(),
            unbound.as_fd(),
            unix.as_fd(),
            datagram.as_fd(),
        ] {
            for (kind, descriptors) in [
                (GUARD, vec![wrong]),
                (CELL, vec![wrong, listener.as_fd()]),
                (CELL, vec![listener.as_fd(), wrong]),
            ] {
                assert!(
                    matches!(
                        raw(&[VERSION, kind], &descriptors),
                        Err(ControlError::Listener)
                    ),
                    "{kind} {wrong:?}"
                );
            }
        }
    }

    /// Nadzorca nie czeka na dziecko, które nie czyta: pełna kolejka to błąd od razu.
    #[test]
    fn a_child_that_does_not_read_does_not_hold_the_supervisor() {
        let (supervisor, _child) = pair().unwrap();
        let message = Control::Guard(listener());
        let error = loop {
            if let Err(error) = send(&supervisor, message.try_clone().unwrap()) {
                break error;
            }
        };
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);

        // Bez SIGPIPE: koniec dziecka zamknięty to błąd, nie sygnał.
        let (supervisor, child) = pair().unwrap();
        drop(child);
        let error = send(&supervisor, message).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    }

    #[tokio::test]
    async fn the_receiver_waits_for_the_next_message() {
        let (supervisor, child) = pair().unwrap();
        let mut receiver = Receiver::new(child).unwrap();
        let next = tokio::spawn(async move {
            let message = receiver.next().await;
            (message, receiver)
        });
        tokio::task::yield_now().await;
        send(&supervisor, Control::Guard(listener())).unwrap();
        let (message, mut receiver) = next.await.unwrap();
        assert!(matches!(message.unwrap(), Some(Control::Guard(_))));
        drop(supervisor);
        assert!(receiver.next().await.unwrap().is_none());
    }
}
