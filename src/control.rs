//! Gniazdo sterujące nadzorca → dziecko (tylko Linux).
//!
//! Każde dziecko nadzorcy ([`crate::supervisor`]) dostaje jako fd 0 swój koniec pary
//! `AF_UNIX`/`SOCK_SEQPACKET`, a przez nią deskryptory (SCM_RIGHTS, `rustix`, bez `unsafe`):
//!
//! - [`Control::Start`] raz, zaraz po starcie: swoje nasłuchujące gniazda TCP (strażnik jedno,
//!   `serve` gniazdo komórki i gniazdo sondy) i swój koniec łącza `serve` ↔ strażnik
//!   ([`crate::link`]);
//! - [`Control::Relink`] przy każdym restarcie drugiego dziecka: nowy koniec łącza. Stary koniec
//!   dziecko zamyka; od śmierci drugiego dziecka widzi na nim koniec pliku.
//!
//! Wiadomość: `u8 wersja ‖ u8 rodzaj ‖ u64be generacja łącza`, dokładnie [`MESSAGE`] bajtów,
//! i tyle deskryptorów, ile niesie rodzaj: [`Control::Start`] od jednego do [`MOST_LISTENERS`]
//! gniazd nasłuchujących i na końcu łącze, [`Control::Relink`] samo łącze. Odbiorca bierze deskryptory z
//! `MSG_CMSG_CLOEXEC` (nie przechodzą przez `exec`), odrzuca wiadomość uciętą (`MSG_TRUNC`,
//! `MSG_CTRUNC`), o innej długości, wersji, rodzaju albo liczbie deskryptorów i sprawdza rodzaj
//! każdego gniazda (`SO_TYPE`, `SO_DOMAIN`, `SO_ACCEPTCONN`). Odrzucone deskryptory zamyka.
//!
//! Nadzorca wysyła bez czekania (`MSG_DONTWAIT`) i bez SIGPIPE (`MSG_NOSIGNAL`): dziecko, które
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
pub const VERSION: u8 = 1;

/// Długość każdej wiadomości: wersja, rodzaj, generacja.
pub const MESSAGE: usize = 10;

/// Najwięcej gniazd nasłuchujących w [`Control::Start`]: gniazdo komórki i gniazdo sondy `serve`.
pub const MOST_LISTENERS: usize = 2;

/// Najwięcej deskryptorów jednej wiadomości: [`Control::Start`] z [`MOST_LISTENERS`] i łączem.
const MOST_DESCRIPTORS: usize = MOST_LISTENERS + 1;

const START: u8 = 1;
const RELINK: u8 = 2;

/// Wiadomość nadzorcy do dziecka.
#[derive(Debug)]
pub enum Control {
    /// Pierwsza wiadomość: nasłuchujące gniazda dziecka, w kolejności dziecka (od jednego do
    /// [`MOST_LISTENERS`]), i jego koniec łącza generacji `generation`.
    Start {
        generation: u64,
        listeners: Vec<OwnedFd>,
        link: OwnedFd,
    },
    /// Nowy koniec łącza generacji `generation`, po restarcie drugiego dziecka.
    Relink { generation: u64, link: OwnedFd },
}

/// Wiadomość sterująca, której dziecko nie przyjmuje.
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
    #[error("the {0} from the supervisor is not of its kind")]
    Socket(&'static str),
}

/// Para `AF_UNIX`/`SOCK_SEQPACKET` z `CLOEXEC`: gniazdo sterujące i łącze `serve` ↔ strażnik.
/// SEQPACKET zachowuje granice wiadomości: proces, który padnie w połowie, nie zostawia ułamka.
pub fn pair() -> io::Result<(OwnedFd, OwnedFd)> {
    Ok(rustix::net::socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?)
}

/// Wysyła `message` przez gniazdo sterujące `control` i zamyka u siebie jego deskryptory.
pub fn send(control: impl AsFd, message: Control) -> io::Result<()> {
    let (kind, generation, descriptors) = match &message {
        Control::Start {
            generation,
            listeners,
            link,
        } => {
            if listeners.is_empty() || listeners.len() > MOST_LISTENERS {
                return Err(io::Error::other("a start with no room for its listeners"));
            }
            let descriptors = listeners
                .iter()
                .map(AsFd::as_fd)
                .chain([link.as_fd()])
                .collect();
            (START, *generation, descriptors)
        }
        Control::Relink { generation, link } => (RELINK, *generation, vec![link.as_fd()]),
    };
    let mut bytes = [0; MESSAGE];
    bytes[0] = VERSION;
    bytes[1] = kind;
    bytes[2..].copy_from_slice(&generation.to_be_bytes());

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

/// Odbiera jedną wiadomość z gniazda sterującego `control`; `None` to koniec (nadzorca zamknął
/// swój koniec). Na gnieździe nieblokującym bez wiadomości: [`io::ErrorKind::WouldBlock`].
pub fn receive(control: impl AsFd) -> Result<Option<Control>, ControlError> {
    // O bajt dłużej: dłuższa wiadomość wychodzi jako ucięta albo o złej długości.
    let mut bytes = [0; MESSAGE + 1];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MOST_DESCRIPTORS))];
    let mut ancillary = RecvAncillaryBuffer::new(&mut space);
    let received = rustix::net::recvmsg(
        control,
        &mut [IoSliceMut::new(&mut bytes)],
        &mut ancillary,
        RecvFlags::CMSG_CLOEXEC,
    )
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
    if bytes[0] != VERSION {
        return Err(ControlError::Version(bytes[0]));
    }
    let kind = bytes[1];
    let generation = u64::from_be_bytes(bytes[2..MESSAGE].try_into().expect("eight bytes"));
    let count = descriptors.len();
    let mut descriptors = descriptors.into_iter();
    let message = match (kind, count) {
        (START, 2..=MOST_DESCRIPTORS) => {
            let listeners: Vec<OwnedFd> = descriptors.by_ref().take(count - 1).collect();
            let link = descriptors.next().expect("a link after the listeners");
            for listener in &listeners {
                check_listener(listener.as_fd())?;
            }
            check_link(link.as_fd())?;
            Control::Start {
                generation,
                listeners,
                link,
            }
        }
        (RELINK, 1) => {
            let link = descriptors.next().expect("one descriptor");
            check_link(link.as_fd())?;
            Control::Relink { generation, link }
        }
        (START | RELINK, count) => return Err(ControlError::Descriptors { kind, count }),
        (kind, _) => return Err(ControlError::Kind(kind)),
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
        return Err(ControlError::Socket("listener"));
    }
    Ok(())
}

/// Gniazdo `AF_UNIX`/`SOCK_SEQPACKET`, które nie nasłuchuje; nie-gniazdo to ta sama odmowa.
fn check_link(socket: BorrowedFd<'_>) -> Result<(), ControlError> {
    let link = (|| {
        Ok::<_, rustix::io::Errno>(
            rustix::net::sockopt::socket_type(socket)? == SocketType::SEQPACKET
                && rustix::net::sockopt::socket_domain(socket)? == AddressFamily::UNIX
                && !rustix::net::sockopt::socket_acceptconn(socket)?,
        )
    })();
    if link != Ok(true) {
        return Err(ControlError::Socket("link"));
    }
    Ok(())
}

/// Gniazdo sterujące dziecka w środowisku tokio: kolejne wiadomości po [`Control::Start`].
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
                    let message = match receive(&control) {
                        Err(ControlError::Io(error))
                            if error.kind() == io::ErrorKind::Interrupted =>
                        {
                            continue;
                        }
                        message => message,
                    };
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

    #[test]
    fn a_start_carries_the_listeners_and_the_link() {
        let (supervisor, child) = pair().unwrap();
        let (link, peer) = pair().unwrap();
        let (listener, probe) = (listener(), crate::server::bind_probe(0).unwrap().into());
        let ports = [
            crate::server::bound_port(&listener).unwrap(),
            crate::server::bound_port(&probe).unwrap(),
        ];
        send(
            &supervisor,
            Control::Start {
                generation: 7,
                listeners: vec![listener, probe],
                link,
            },
        )
        .unwrap();

        let Some(Control::Start {
            generation,
            listeners,
            link,
        }) = receive(&child).unwrap()
        else {
            panic!("not a start");
        };
        assert_eq!(generation, 7);
        // Gniazda przyszły w kolejności nadzorcy.
        let received: Vec<u16> = listeners
            .iter()
            .map(|listener| crate::server::bound_port(listener).unwrap())
            .collect();
        assert_eq!(received, ports);
        // Deskryptory przyszły z CLOEXEC.
        for descriptor in listeners.iter().chain([&link]) {
            assert!(
                rustix::io::fcntl_getfd(descriptor)
                    .unwrap()
                    .contains(rustix::io::FdFlags::CLOEXEC)
            );
        }
        // Łącze to drugi koniec pary `peer`.
        rustix::net::send(&peer, b"x", rustix::net::SendFlags::empty()).unwrap();
        let mut byte = [0; 1];
        assert_eq!(
            rustix::net::recv(&link, &mut byte, rustix::net::RecvFlags::empty())
                .unwrap()
                .0,
            1
        );

        send(
            &supervisor,
            Control::Relink {
                generation: 8,
                link: pair().unwrap().0,
            },
        )
        .unwrap();
        assert!(matches!(
            receive(&child).unwrap(),
            Some(Control::Relink { generation: 8, .. })
        ));

        drop(supervisor);
        assert!(receive(&child).unwrap().is_none());
    }

    /// Wiadomość z bajtami `bytes` i deskryptorami `descriptors`, wysłana z pominięciem [`send`].
    fn raw(bytes: &[u8], descriptors: &[BorrowedFd<'_>]) -> Result<Option<Control>, ControlError> {
        let (supervisor, child) = pair().unwrap();
        let mut space =
            [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MOST_DESCRIPTORS + 1))];
        let mut ancillary = SendAncillaryBuffer::new(&mut space);
        assert!(ancillary.push(SendAncillaryMessage::ScmRights(descriptors)));
        rustix::net::sendmsg(
            &supervisor,
            &[IoSlice::new(bytes)],
            &mut ancillary,
            SendFlags::empty(),
        )
        .unwrap();
        receive(&child)
    }

    fn message(kind: u8) -> [u8; MESSAGE] {
        let mut bytes = [0; MESSAGE];
        bytes[0] = VERSION;
        bytes[1] = kind;
        bytes
    }

    #[test]
    fn a_wrong_message_is_refused_and_its_descriptors_closed() {
        let listener = listener();
        let (link, _peer) = pair().unwrap();
        let (listener, link) = (listener.as_fd(), link.as_fd());

        // Bufor ma miejsce na bajt więcej: wiadomość o bajt dłuższa ma złą długość, o dwa dłuższa
        // jest ucięta.
        let mut longer = message(START).to_vec();
        longer.push(0);
        assert!(matches!(
            raw(&longer, &[listener, link]),
            Err(ControlError::Length(length)) if length == MESSAGE + 1
        ));
        longer.push(0);
        assert!(matches!(
            raw(&longer, &[listener, link]),
            Err(ControlError::Truncated)
        ));
        assert!(matches!(
            raw(&message(START)[..9], &[listener, link]),
            Err(ControlError::Length(9))
        ));
        let mut version = message(START);
        version[0] = 2;
        assert!(matches!(
            raw(&version, &[listener, link]),
            Err(ControlError::Version(2))
        ));
        assert!(matches!(
            raw(&message(3), &[link]),
            Err(ControlError::Kind(3))
        ));
        assert!(matches!(
            raw(&message(START), &[listener]),
            Err(ControlError::Descriptors { kind: 1, count: 1 })
        ));
        assert!(matches!(
            raw(&message(RELINK), &[link, link]),
            Err(ControlError::Descriptors { kind: 2, count: 2 })
        ));
        // Cztery deskryptory to odmowa: ucięta, gdy nie mieszczą się w miejscu na trzy, albo o złej
        // liczbie, gdy miejsce od rustix ma zapas wyrównania.
        assert!(matches!(
            raw(&message(START), &[listener, listener, listener, link]),
            Err(ControlError::Truncated | ControlError::Descriptors { kind: 1, count: 4 })
        ));
        // Nadzorca nie wysyła startu bez gniazd ani z więcej niż dwoma.
        for count in [0, MOST_LISTENERS + 1] {
            let listeners = (0..count).map(|_| self::listener()).collect();
            let (supervisor, _child) = pair().unwrap();
            assert!(
                send(
                    &supervisor,
                    Control::Start {
                        generation: 1,
                        listeners,
                        link: pair().unwrap().0,
                    },
                )
                .is_err(),
                "{count}"
            );
        }
    }

    #[test]
    fn each_descriptor_must_be_a_socket_of_its_kind() {
        let listener = listener();
        let (link, _peer) = pair().unwrap();
        let file = std::fs::File::open("/dev/null").unwrap();
        let stream = std::net::TcpStream::connect(std::net::SocketAddr::from((
            [127, 0, 0, 1],
            crate::server::bound_port(&listener).unwrap(),
        )))
        .unwrap();
        let unbound =
            socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
        let datagram = rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::DGRAM,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap()
        .0;

        for not_a_listener in [file.as_fd(), stream.as_fd(), unbound.as_fd(), link.as_fd()] {
            // Pierwsze albo drugie gniazdo startu.
            for descriptors in [
                [not_a_listener, link.as_fd()].to_vec(),
                [listener.as_fd(), not_a_listener, link.as_fd()].to_vec(),
            ] {
                assert!(
                    matches!(
                        raw(&message(START), &descriptors),
                        Err(ControlError::Socket("listener"))
                    ),
                    "{not_a_listener:?}"
                );
            }
        }
        for not_a_link in [file.as_fd(), listener.as_fd(), datagram.as_fd()] {
            assert!(
                matches!(
                    raw(&message(RELINK), &[not_a_link]),
                    Err(ControlError::Socket("link"))
                ),
                "{not_a_link:?}"
            );
        }
    }

    /// Nadzorca nie czeka na dziecko, które nie czyta: pełna kolejka to błąd od razu.
    #[test]
    fn a_child_that_does_not_read_does_not_hold_the_supervisor() {
        let (supervisor, _child) = pair().unwrap();
        let error = loop {
            if let Err(error) = send(
                &supervisor,
                Control::Relink {
                    generation: 1,
                    link: pair().unwrap().0,
                },
            ) {
                break error;
            }
        };
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);

        // Bez SIGPIPE: koniec dziecka zamknięty to błąd, nie sygnał.
        let (supervisor, child) = pair().unwrap();
        drop(child);
        let error = send(
            &supervisor,
            Control::Relink {
                generation: 1,
                link: pair().unwrap().0,
            },
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    }

    #[tokio::test]
    async fn the_receiver_waits_for_the_next_message() {
        let (supervisor, child) = pair().unwrap();
        let mut receiver = Receiver::new(child).unwrap();
        let next = tokio::spawn(async move { receiver.next().await });
        tokio::task::yield_now().await;
        send(
            &supervisor,
            Control::Relink {
                generation: 3,
                link: pair().unwrap().0,
            },
        )
        .unwrap();
        assert!(matches!(
            next.await.unwrap().unwrap(),
            Some(Control::Relink { generation: 3, .. })
        ));
    }
}
