# aura-cell

Komórka TEE Aury: kontener, który operator stawia obok kontenera najemcy w podzie maszyny poufnej
(natywny sidecar). Podaje raport atestacji tej maszyny przez HTTPS na porcie 8790, z kluczem TLS,
który raport może wiązać (AF-Q225). Zastępuje sidecar atestacji Go z forka `aura-provider`, z tymi
samymi polami odpowiedzi, ale z `report_data` ze znacznikiem rodzaju i najmem komórki (FW-279,
protokół 6).

## Raport

Źródłem raportu jest configfs-tsm jądra gościa (`/sys/kernel/config/tsm/report`, jądro ≥ 6.7):
jeden interfejs plików dla SEV-SNP (`sev_guest`) i TDX (`tdx_guest`). Innych dostawców komórka nie
przyjmuje. Nie używa ioctl ani urządzeń `/dev`.

Każdy raport powstaje we własnym, nowym wpisie: `mkdir`, zapis 64 bajtów `report_data` do `inblob`,
odczyt `outblob` i `auxblob`, `rmdir`. Licznik zapisów wpisu (`generation`) musi po zapisie i po
odczycie wynosić 1, więc raport, do którego wpisu pisał w tym czasie ktoś inny, jest błędem.
Raporty idą po kolei.

Atestacji GPU nie ma: poufne klasy z GPU są odrzucane, dopóki jej nie będzie (FW-271).

## Uprawnienia

Kontener działa jako root bez capabilities: wpis configfs i jego atrybuty należą do roota.
Gdy gość nie podaje configfs kontenerowi, operator ustawia w klasie TEE `AURA_CELL_MOUNT_CONFIGFS=1`
i daje `CAP_SYS_ADMIN`. Tylko wtedy komórka montuje configfs w `/sys/kernel/config`, bez
przemontowania `/sys`. Bez tego ustawienia brak configfs-tsm to błąd startu. Oba warianty czekają
na sprawdzenie na sprzęcie (open.typ w aura-spec).

## Ustawienia

| zmienna | znaczenie |
| --- | --- |
| `AURA_CELL_LEASE` | najem komórki, `owner/dseq/gseq/oseq/provider` (wymagany, niżej) |
| `AURA_CELL_DEV=1` | raport dev bez TEE: `DEV\0` i 64 bajty `report_data` (klasa `aura-dev-runc` localnetu) |
| `AURA_CELL_MOUNT_CONFIGFS=1` | montaż configfs, gdy go nie ma (tylko z `CAP_SYS_ADMIN` od operatora) |

Każda inna wartość niż `1` to błąd startu, tak samo oba ustawienia naraz. Najem ma jedyną formę:
pięć pól, adresy w kanonicznym bech32 łańcucha (`akash`, małe litery), liczby dziesiętne bez znaku
i zer wiodących, `dseq`, `gseq`, `oseq` różne od zera, właściciel różny od providera. Komórka bez
najmu albo z innym zapisem się nie uruchamia. Operator wystawia go z etykiet namespace'u najmu,
którego nazwa jest skrótem tego najmu.

## HTTPS

- `POST /quote` z `{"nonce": <base64 dokładnie 64 bajtów>, "bind_tls": <bool, domyślnie false>}`
  daje `{"report", "cert_chain", "tee_platform", "auxblob", "tls_bound"}` (`cert_chain` zawsze
  pusty: łańcuch platformy pobiera weryfikujący). Nieznane pola to 400.
- `GET /info` daje `{"tee_platform", "protocol_version": "6", "tls_public_key"}`; najmu nie podaje.
- `GET /healthz` daje `ok`.

Błędy to krótki tekst: 400 i 413 dla żądania, 429 ponad limit tempa raportów (z `Retry-After:
1`), 503, gdy nie ma raportu (szczegół idzie tylko do dziennika), 404 i 405. HTTP/1.1, TLS 1.2
i 1.3 przez rustls z aws-lc-rs; ALPN ogłasza tylko `http/1.1`, więc klient, który prosi wyłącznie
o h2, dostaje błąd uzgodnienia, a nie ciche zejście protokołu.

Komórka słucha na `[::]:8790` z wyłączonym `IPV6_V6ONLY`, czyli na IPv6 i IPv4 naraz, jak sidecar
Go na `:8790`. Gniazdo samego IPv4 dostaje tylko gość bez IPv6 (`EAFNOSUPPORT`, `EADDRNOTAVAIL`).
Port zajęty choćby w jednej rodzinie kończy komórkę błędem: najemca dzieli sieć poda, więc
gniazdo jednej rodziny obok jego gniazda w drugiej oddałoby mu część połączeń.

Limity:
- uzgodnienie TLS i nagłówki mają po 10 s, a całe połączenie 30 s;
- połączenie niesie jedno żądanie (bez keep-alive), więc połączenie, które sączy ciało, nie
  trzyma miejsca dłużej;
- połączeń naraz jest najwyżej 64;
- raportów jest najwyżej 4 na sekundę, z zapasem 8 naraz. PSP (SNP) i QGS (TDX) są wspólne dla
  wszystkich maszyn hosta, więc najemca nie może zasypać ich raportami przez `localhost`.

## Klucz TLS i zaufanie

Przy starcie komórka tworzy klucz ECDSA P-384, którego nigdy nie zapisuje, i certyfikat podpisany
nim samym.

`report_data` raportu zawsze ma znacznik rodzaju i najem komórki (FW-279):
- bez `bind_tls`: SHA-512(`aura-cell/v1/nonce` ‖ najem ‖ nonce);
- z `bind_tls`: SHA-512(`aura-cell/v1/tls` ‖ najem ‖ SubjectPublicKeyInfo klucza w DER ‖ nonce).

Najem w `report_data` to `u8 długość(owner) ‖ owner ‖ u64be dseq ‖ u32be gseq ‖ u32be oseq ‖
u8 długość(provider) ‖ provider`: każde pole ma stałą długość albo długość przed sobą, więc dwa różne
najmy nigdy nie dają tych samych bajtów. Weryfikator wstawia najem, o który sam pytał (z własnego
zapytania albo z łańcucha), nigdy z odpowiedzi: raport komórki innego najmu, choćby przekazany przez
najemcę tego samego providera, nie przejdzie.

Granica: najem wiąże raport z najmem wobec najemcy i każdego, kto przekazuje raport, ale nie wobec
providera. Provider ustawia `AURA_CELL_LEASE` i bez polityki agenta Kata może wejść do kontenera
komórki. Zanim weryfikator przyjmie pierwszy raport SNP albo TDX, najem i polityka agenta (przypięte
`AURA_CELL_LEASE`, zakaz exec i copy do aura-cell, jawne pozwolenie na sondę) idą do initdata poda,
a weryfikator sprawdza HOSTDATA (SNP) albo MRCONFIGID (TDX) względem initdata, które sam odtwarza
z najmu (open.typ w aura-spec). Do tego czasu raporty SNP i TDX są odrzucane.

Nonce, który wybrał dzwoniący, trafia do raportu tylko pod znacznikiem `nonce`. Raport bez
wiązania nie przejdzie więc za wiązanie klucza, którego komórka nie ma, nawet gdy dzwoniący poda
jako nonce wiązanie swojego klucza z cudzym nonce. Weryfikator liczy `report_data` sam z tego, co
sprawdza, a pole `tls_bound` odpowiedzi nic nie dowodzi. Wektory znane (wejście → `report_data`)
są w `tests/report-data.json`. Weryfikator SDK Go ma ich kopię i sprawdza, że jest taka sama.
Brama providera nie przyjmuje `bind_tls` od klienta z zewnątrz: przez proxy API servera klient
nie widzi uzgodnienia TLS komórki, więc wiązania nie sprawdzi.

Zaufanie niesie wyłącznie raport. Klient (weryfikator dzwoniącego) sprawdza tylko klucz związany
raportem i nonce: że `report_data` raportu to wiązanie tego klucza z jego własnym nonce, i że serwer
w uzgodnieniu TLS ma ten klucz (SPKI certyfikatu i podpis uzgodnienia). Ważności, wystawcy ani
nazwy certyfikatu nie sprawdza. Dlatego certyfikat nie kończy się nigdy (`notAfter`
99991231235959Z, brak daty końca według RFC 5280) i nie jest odnawiany: klucz żyje tyle co proces.

## Nadzorca

`aura-cell` bez argumentów to nadzorca, PID 1 kontenera. Najpierw czyta ustawienia (port, najem,
źródło raportów): zła konfiguracja kończy start od razu błędem, zanim komórka zajmie port. Potem
wiąże port 8790 (jak wyżej) i trzyma
gniazdo przez całe życie kontenera, a raporty podaje część robocza `aura-cell serve`, ten sam plik
wykonywalny. Bez nadzorcy port byłby wolny od awarii komórki do jej restartu przez kubelet,
a proces najemcy, który dzieli sieć poda, mógłby go wtedy zająć i odpowiadać jako komórka.

Nasłuchujące gniazdo przychodzi do części roboczej jako fd 0, jak w inetd w trybie `wait`. Nie
jako fd 3 z `LISTEN_FDS`: aura-cell nie ma kodu `unsafe` (`unsafe_code = "forbid"`), a std
przekazuje dziecku bez `pre_exec` tylko deskryptory 0–2. `serve` przyjmuje fd 0 tylko wtedy, gdy
to gniazdo strumieniowe TCP na porcie komórki, które już nasłuchuje (`getsockname`,
`SO_ACCEPTCONN`); w przeciwnym razie kończy się błędem i nigdy nie wiąże portu sama. Poza tym
deskryptorem i `waitpid` nadzorca i część robocza nie mają żadnego kanału (gniazdo unix leżałoby
w przestrzeni sieci, którą dzieli najemca).

Nadzorca nie obsługuje połączeń. Część robocza, która się skończy albo w ogóle nie wystartuje
(np. brak procesów albo pamięci na `fork`), wraca po przerwie: 100 ms,
dwa razy dłuższej po każdej kolejnej szybkiej awarii, najwyżej 5 s, i znów 100 ms po minucie
pracy. Każdy restart trafia do dziennika z licznikiem. Połączenie z przerwy czeka w kolejce gniazda
na nową część roboczą. SIGTERM i SIGINT nadzorca przekazuje części roboczej, czeka na nią
najwyżej 10 s, potem ją zabija i kończy się. Jako PID 1 zbiera każde dziecko, które się skończy.
Część robocza ustawia sobie `oom_score_adj` 1000, więc przy braku pamięci pada ona, a nie
nadzorca. Klucz TLS powstaje w części roboczej, więc po restarcie jest nowy; klient i tak przypina
klucz z raportu do swojego nonce. Gdy pada sam nadzorca, kontener restartuje kubelet i okno
zostaje jak bez nadzorcy, ale nadzorca nie przyjmuje żadnego wejścia z sieci.

`AURA_CELL_PORT` zmienia port; operator go nie ustawia, ustawiają go testy. `0` to port od
systemu, zgłoszony w wierszu `holding the port` (pole `port`): nadzorca wiąże go od razu i podaje
częściom roboczym w `AURA_CELL_PORT`, więc test nadzorcy nie trzyma numeru portu, którego nikt
nie związał. Część robocza i sonda `ready` przy `0` odmawiają: port zna tylko nadzorca.

## Sonda

`aura-cell ready` sprawdza trzy rzeczy, a operator używa jej jako sondy startu i gotowości:
- każde gniazdo, które nasłuchuje na porcie 8790 (z `/proc/net/tcp` i `/proc/net/tcp6`), jest
  wśród deskryptorów procesów tego kontenera z `/proc`. Nie wystarcza, że ktoś na porcie
  odpowiada: kontener najemcy dzieli sieć poda (AF-Q218 P5) i mógłby słuchać na porcie zamiast
  komórki albo obok niej w drugiej rodzinie adresów (`[::]:8790` z `IPV6_V6ONLY`);
- jest część robocza: dziecko PID 1 z argumentami dokładnie `aura-cell serve`, z tym samym plikiem
  programu co PID 1 (`/proc/<pid>/exe`) i z jednym z tych nasłuchujących gniazd jako fd 0. Sama
  sonda to też aura-cell, ale nie to dziecko;
- część robocza przechodzi pełne uzgodnienie TLS i odpowiada `200` na `GET /healthz`, każdy krok
  w 400 ms. Kolejka gniazda nadzorcy przyjmuje TCP także w przerwie, więc samo połączenie niczego
  nie dowodzi. W przerwie komórka jest więc NotReady i brama nie kieruje do niej ruchu.

## Obraz

Obraz aura-cell każdy buduje sam z tego repozytorium do tego samego skrótu (FW-278). Repozytorium
ma więc własny korzeń Cargo i własny `Cargo.lock`, poza workspace'em, w którym powstaje. Wersje
zależności wspólnych z tamtym workspace'em są te same, a pilnuje tego krok `cargo-locks` heavy.
Na tym komputerze potrzeba tylko `docker`, `sh` i `tar`:

```sh
image/fetch.sh vendor                  # źródła zależności z Cargo.lock (z siecią)
image/build.sh vendor out              # obraz linux/amd64 w układzie OCI out/, wypisuje digest
```

`fetch.sh` z ustawionym `CARGO_HOME` bierze crate'y z jego rejestru bez sieci. Idzie w wariancie
obrazu budowania dla platformy tego komputera, bo źródła od niej nie zależą. `build.sh` buduje
`linux/amd64` (maszyny TEE) albo, z trzecim argumentem `arm64`, `linux/arm64` (localnet na Macu).
Całość idzie w obrazie budowania przypiętym digestem w `image/builder`. Budowa ma `--network
none`, a repozytorium i `vendor/` są w kontenerze tylko do odczytu. Wynik wraca jako tar na
standardowe wyjście, więc wszystko poza `docker` dzieje się w przypiętym obrazie
(`image/inside.sh`). Binarka jest statyczna (static-pie, glibc), więc obraz to jedna warstwa
`usr/local/bin/aura-cell` bez bazy i bez kompresji, z `ENTRYPOINT` na binarkę. Od bajtów obrazu
nie zależy nic poza commitem i architekturą: ścieżki (`/src`, `/vendor`, `/tmp`), czasy (0),
właściciel (0:0), prawa, kolejność wpisów i JSON są stałe. Nie zależy od nich też użytkownik
kontenera (`AURA_CELL_BUILD_USER`) ani to, czy `vendor/` przyszedł z sieci, czy z rejestru.
Ścieżka repozytorium na tym komputerze też nie ma znaczenia, i to z założenia przepisu:
w kontenerze repozytorium jest zawsze w `/src`, a `vendor/` w `/vendor`. Heavy sprawdza to
w każdym przebiegu z e2e (`e2e-cell-image`): dwie budowy z dwóch klonów, jako dwaj użytkownicy,
jedna z `vendor/` z rejestru, druga z `vendor/` pobranego z sieci do osobnego `CARGO_HOME`.
Atestowany jest tylko obraz amd64. Obraz arm64 to localnet na Macu, którego heavy nie porównuje.
axmx buduje obraz localnetu tym samym przepisem.

Digest wypisany przez `build.sh` porównuje się z digestem, który przypina polityka komórki.
Raport SEV-SNP albo TDX nie niesie jednak skrótu obrazu kontenera: mierzy start maszyny (firmware,
jądro, initrd, linia poleceń). Obraz wiąże z raportem dopiero polityka agenta Kata (lista
obrazów i warstw), której skrót trafia do HOST_DATA (SNP) albo MRCONFIGID (TDX). Tego łańcucha,
raport → polityka → digest, jeszcze nie ma: dziś digest z `build.sh` dowodzi tylko, z czego
powstał obraz, który ktoś przypiął.

Wyłączony workflow `.github/workflows/image.yml` buduje tym samym przepisem obraz do GHCR.
Włączy go decyzja o publikacji.

## Testy

`cargo test`: configfs-tsm na atrapie jądra, sonda na atrapie `/proc`, nadzorca jako proces (port
zajęty dla każdej rodziny adresów i `SO_REUSEPORT` przez całą przerwę po SIGKILL części roboczej,
połączenie z przerwy obsłużone, przerwy rosnące przy szybkich awariach, sonda bez części roboczej
NotReady), serwer przez
prawdziwy TLS z klientem, który przypina klucz jak weryfikator, oraz `report_data` z wektorami
znanymi FW-279 (`tests/report-data.json`).
