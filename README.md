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
| `AURA_CELL_MANIFEST_SERVICE` | usługa manifestu poda; dostają ją strażnik i `serve`, nigdy program, a bez niej strażnik się nie uruchamia |
| `AURA_CELL_GUARD_MEMORY` | limit pamięci kontenera strażnika w bajtach; liczy z niego swoje granice strażnik, a bez niej się nie uruchamia |
| `AURA_CELL_DEV=1` | raport dev bez TEE: `DEV\0` i 64 bajty `report_data` (klasa `aura-dev-runc` localnetu) |
| `AURA_CELL_MOUNT_CONFIGFS=1` | montaż configfs, gdy go nie ma (tylko z `CAP_SYS_ADMIN` od operatora) |

Każda inna wartość niż `1` to błąd startu, tak samo oba ustawienia naraz. Najem ma jedyną formę:
pięć pól, adresy w kanonicznym bech32 łańcucha (`akash`, małe litery), liczby dziesiętne bez znaku
i zer wiodących, `dseq`, `gseq`, `oseq` różne od zera, właściciel różny od providera. Komórka bez
najmu albo z innym zapisem się nie uruchamia. Operator wystawia go z etykiet namespace'u najmu,
którego nazwa jest skrótem tego najmu.

## HTTPS

- `POST /quote` z `{"nonce": <base64 dokładnie 64 bajtów>, "bind_tls": <bool, domyślnie false>,
  "secrets": <bool, domyślnie false>}` daje `{"report", "cert_chain", "tee_platform", "auxblob",
  "tls_bound"}` (`cert_chain` zawsze pusty: łańcuch platformy pobiera weryfikujący). Z `secrets`
  (domena sekretów, FW-304) raport wiąże najem, usługę strażnika, zestaw HPKE, klucz oferty
  i nonce, a odpowiedź niesie jeszcze `"hpke_key"` i `"expires_in"` (sekundy życia klucza).
  `bind_tls` i `secrets` razem to 400. Nieznane pola to 400.
- `POST /secrets` z pakietem sekretów (`application/octet-stream`, najwyżej 4096 bajtów) otwiera
  go kluczem oferty i podaje klucz stanu i punkt kontrolny strażnikowi przez łącze. 200 to `{"outcome": "accepted" |
  "already_held", "held"}` z dowodem trzymania klucza; 409 `key_held` i 422 pozostałe odmowy
  (`<kod>: <szczegół>`); 503 to brak strażnika albo wynik nieznany.
- `GET /info` daje `{"tee_platform", "protocol_version": "6", "tls_public_key", "guard"}`;
  `guard` to `null` bez łącza ze strażnikiem albo `{"generation", "stage"}` bez powodu stanu.
  Najmu nie podaje.

Sondy kubeleta nie idą przez TLS: `serve` odpowiada im zwykłym HTTP na porcie sondy 792 (niżej
„Sonda”).

Klucz oferty (HPKE) trzyma `serve` i należy do jednej generacji łącza ze strażnikiem: ginie
z końcem łącza, więc pakiet zapieczętowany przed restartem strażnika nie otworzy się u nowego
(FW-309). Klucz żyje najwyżej 5 minut i otwiera jeden pakiet; raport dostaje nowy, gdy bieżącemu
zostaje mniej niż minuta. Domena sekretów odmawia (403) źródłom z samego poda, czyli najemcy:
połączeniom, w których którakolwiek strona to pętla zwrotna albo adres łącza lokalnego, adres
nadawcy to adres, na który przyszło, albo adres nadawcy należy do adresów poda (z `/proc/net/if_inet6`
i `/proc/net/fib_trie` przy starcie `serve`). Ma też własny limit tempa na każde źródło (IPv4 po
adresie, IPv6 po sieci /64).

Błędy to krótki tekst: 400, 403, 413 i 415 dla żądania, 429 ponad limit tempa (z `Retry-After:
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
- połączeń naraz jest najwyżej 64, z jednego źródła 16 (sam pod to jedno źródło), więc najemca
  nie zajmie miejsc nadawcy sekretów;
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
`AURA_CELL_LEASE`, zakaz exec i copy do aura-cell) idą do initdata poda,
a weryfikator sprawdza HOSTDATA (SNP) albo MRCONFIGID (TDX) względem initdata, które sam odtwarza
z najmu (open.typ w aura-spec). Do tego czasu raporty SNP i TDX są odrzucane.

Nonce, który wybrał dzwoniący, trafia do raportu tylko pod znacznikiem `nonce`. Raport bez
wiązania nie przejdzie więc za wiązanie klucza, którego komórka nie ma, nawet gdy dzwoniący poda
jako nonce wiązanie swojego klucza z cudzym nonce. Weryfikator liczy `report_data` sam z tego, co
sprawdza, a pole `tls_bound` odpowiedzi nic nie dowodzi. Najem i `report_data` komórka liczy
funkcjami SDK aury (`aura_chain_sdk::cell`), tymi samymi, które sprawdza weryfikator, na wektorach
znanych SDK (`aura/attestation/testdata/report-data.json`).
Brama providera nie przyjmuje `bind_tls` od klienta z zewnątrz: przez proxy API servera klient
nie widzi uzgodnienia TLS komórki, więc wiązania nie sprawdzi.

Zaufanie niesie wyłącznie raport. Klient (weryfikator dzwoniącego) sprawdza tylko klucz związany
raportem i nonce: że `report_data` raportu to wiązanie tego klucza z jego własnym nonce, i że serwer
w uzgodnieniu TLS ma ten klucz (SPKI certyfikatu i podpis uzgodnienia). Ważności, wystawcy ani
nazwy certyfikatu nie sprawdza. Dlatego certyfikat nie kończy się nigdy (`notAfter`
99991231235959Z, brak daty końca według RFC 5280) i nie jest odnawiany: klucz żyje tyle co proces.

## Nadzorca

Kod komórki działa tylko na Linuksie (gniazda `SOCK_SEQPACKET`, `prctl`, `/proc`). Na innym
systemie `aura-cell` kończy się od razu błędem.

`aura-cell` bez argumentów to nadzorca, PID 1 kontenera. Pierwszy krok to porty: wiąże port
komórki 8790 (jak wyżej), port strażnika 791 i port sondy 792, wszystkie na `[::]` dual-stack bez
`SO_REUSEPORT`, i trzyma te gniazda przez całe życie kontenera; nieudane wiązanie kończy start.
Potem czyta ustawienia (najem, źródło raportów, środowisko strażnika i całą jego konfigurację, tak
jak przeczyta ją strażnik): zła konfiguracja kończy start błędem bez dziecka. Dzieci to ten sam
plik wykonywalny: `aura-cell serve` podaje raporty i odpowiada sondom (dostaje gniazdo komórki
i gniazdo sondy), a `aura-cell guard` to strażnik. Bez nadzorcy port byłby wolny od awarii dziecka
do restartu kontenera przez kubelet, a proces najemcy, który dzieli sieć poda, mógłby go wtedy
zająć i odpowiadać jako komórka, jako strażnik albo jako `serve` sondom. Numer poniżej 1024 sam
tego nie zabrania, dopóki pod pozwala procesom bez roota wiązać takie porty
(`net.ipv4.ip_unprivileged_port_start = 0`, tak jest na localnecie; `1024` przychodzi w K17 S5.6).

`aura-cell guard` to strażnik aury (crate `aura-guard`, AF-Q278) w jednej binarce z komórką.
Konfigurację czyta ze swojego środowiska, wywołania przyjmuje na listenerze od nadzorcy, a klucz
stanu dostaje od `serve` łączem: `serve` otwiera pakiet funkcją `open_in_cell` SDK aury kluczem
HPKE oferty i podaje strażnikowi klucz stanu i punkt kontrolny z warunkami pakietu. Stan strażnika i jego
adresata (najem, usługa, skrót konfiguracji, nadawca, epoka) łącze niesie do `serve` od razu
i po każdej zmianie. Koniec życia strażnika, którego sam nie naprawi, kończy dziecko; nadzorca
uruchamia nowe z nowym łączem i nowym kluczem oferty.

Każde dziecko dostaje jako fd 0 swój koniec gniazda sterującego `AF_UNIX`/`SOCK_SEQPACKET`
(`control`), jedynego kanału z nadzorcą. aura-cell nie ma kodu `unsafe` (`unsafe_code =
"forbid"`), a std przekazuje dziecku bez `pre_exec` tylko deskryptory 0–2; resztę deskryptorów
nadzorca wysyła przez gniazdo sterujące (SCM_RIGHTS):
- `Start` raz po starcie: nasłuchujące gniazdo dziecka i jego koniec łącza `serve` ↔ strażnik;
- `Relink` przy każdym restarcie drugiego dziecka: nowy koniec łącza.

Wiadomość ma stałe 10 bajtów (wersja, rodzaj, generacja łącza) i dokładną liczbę deskryptorów.
Dziecko bierze je z `MSG_CMSG_CLOEXEC`, odrzuca wiadomość uciętą, o złej długości, wersji,
rodzaju albo liczbie deskryptorów i sprawdza rodzaj gniazd (`SO_TYPE`, `SO_DOMAIN`,
`SO_ACCEPTCONN`). `serve` przyjmuje listener tylko na porcie komórki i nigdy nie wiąże portu samo.
Nadzorca wysyła bez czekania i bez SIGPIPE; dziecko, które nie odbiera, zabija.

Łącze jest jedno na parę dzieci. Przy starcie dziecka nadzorca zakłada nową parę: jeden koniec
dostaje nowe dziecko, drugi działające rodzeństwo. Gdy rodzeństwo nie działa, nadzorca drugi
koniec zamyka. Nadzorca nie trzyma żadnego końca łącza, więc śmierć jednego dziecka to od razu
koniec pliku u drugiego.

Nadzorca nie obsługuje połączeń i nie czyta łącza. Każde dziecko ma własną przerwę: dziecko, które
się skończy albo w ogóle nie wystartuje (np. brak procesów albo pamięci na `fork`), wraca po
100 ms, dwa razy dłuższej przerwie po każdej kolejnej szybkiej awarii, najwyżej 5 s, i znów po
100 ms po minucie pracy. Restart jednego dziecka nie rusza drugiego ani portów. Każdy restart
trafia do dziennika z licznikiem. Połączenie z przerwy czeka w kolejce gniazda na nowe dziecko.
SIGTERM i SIGINT nadzorca daje najpierw `serve`, potem strażnikowi, czeka na każde najwyżej 10 s,
potem je zabija i kończy się. Jako PID 1 zbiera każde dziecko, które się skończy.

Dziecko dostaje środowisko jawną listą, nic poza nią nie dziedziczy:
- `serve`: każda zmienna `AURA_CELL_*` poza portami i `AURA_CELL_PORT` z portem związanym;
- strażnik: każda zmienna z przedrostkiem `AURA_GUARD_`, `KOREA_SERVER_` albo `KOREA_CALLER_`,
  `AURA_CELL_LEASE`, `AURA_CELL_MANIFEST_SERVICE`, `AURA_CELL_GUARD_MEMORY`
  i `KOREA_SERVER_LISTEN=[::]:<port strażnika>`
  (adres programu za strażnikiem to `AURA_GUARD_UPSTREAM`, a skrót programu
  `AURA_GUARD_WORKLOAD_DIGEST`, oba z koperty). Ten adres ustawia tylko
  komórka (operator, który go poda, kończy start błędem), więc wchodzi do skrótu konfiguracji
  strażnika liczonego przez nadawcę.

Pierwszy krok każdego dziecka to `PR_SET_DUMPABLE` 0 (bez zrzutów pamięci, `ptrace` i odczytu
`/proc/<pid>/environ` przez inne procesy tego użytkownika) i `oom_score_adj` 1000, więc przy braku
pamięci pada dziecko, a nie nadzorca. Klucz TLS powstaje w `serve`, więc po restarcie jest nowy;
klient i tak przypina klucz z raportu do swojego nonce. Gdy pada sam nadzorca, kontener
restartuje kubelet i okno zostaje jak bez nadzorcy, ale nadzorca nie przyjmuje żadnego wejścia
z sieci.

`AURA_CELL_PORT`, `AURA_CELL_GUARD_PORT` i `AURA_CELL_PROBE_PORT` zmieniają porty tylko w buildzie
testów (`debug_assertions`): mierzony obraz (`--release`) zawsze słucha na 8790, 791 i 792, więc ani
operator, ani provider nie przesunie portu, który potem zająłby najemca. `0` to port od systemu,
zgłoszony w wierszu `holding the ports` (pola `port`, `guard_port` i `probe_port`): nadzorca wiąże
go od razu i podaje dzieciom, więc test nadzorcy nie trzyma numeru portu, którego nikt nie związał.
`serve` przy `0` odmawia: port zna tylko nadzorca. Tak samo tylko w buildzie testów
`AURA_CELL_POD_PROBES=1` pozwala pytać port sondy z pętli zwrotnej.

## Sonda

Sondy kubeleta to `httpGet` na port sondy 792 na adresie poda (`status.podIP`), bez exec: start
procesu sondy w kontenerze przez runc przy CPU `100m` i dławieniu cgroup nie mieścił się w limicie
kubeleta. Odpowiada `serve`, zwykłym HTTP/1.1, w osobnym zadaniu z własnymi limitami:
- `GET /started` (sonda startu): 200 `ok`, gdy `serve` ma łącze ze strażnikiem, inaczej 503
  `the cell has not started: no guard`. Port sondy odpowiada dopiero, gdy `serve` zbudował serwer
  TLS i jego pętla przyjmuje połączenia, więc `ok` dowodzi też, że TLS `serve` wstał. Kolejka
  gniazda nadzorcy przyjmuje TCP także w przerwie dziecka, ale nikt na nim nie odpowiada, więc
  sonda kończy się limitem kubeleta, a nie sukcesem. Śmierć strażnika to koniec łącza u `serve`
  (503), a nowe łącze od nadzorcy znowu 200;
- `GET /ready` (sonda gotowości): 200 `ok`, gdy strażnik tego najmu ma klucz stanu, a wiązanie
  usługi wskazuje tego strażnika, inaczej 503
  `the cell is not ready: <powód>` z zamkniętej listy (np. `the guard holds no state key`), bez
  końca wiersza. W przerwie dziecka i przed dostawą klucza komórka jest więc NotReady i brama nie
  kieruje do niej ruchu, a sonda startu nie zabija komórki, która czeka na nadawcę;
- inne ścieżki 404, inne metody 405, nigdy 3xx (kubelet bierze 3xx za sukces). Ciała żądania
  `serve` nie czyta.

Limity portu sondy: najwyżej 128 rozmów naraz i 2 z jednego źródła (kolejne `serve` zamyka od
razu; źródło to adres IPv4 albo pełny adres IPv6, nie sieć /64 jak na porcie komórki),
bufor żądania 8 KiB, nagłówki i cała rozmowa najwyżej 1 s, bez keep-alive. Rozmowy sondy nie
zajmują miejsc ruchu TLS. Połączenia z samego poda (pętla zwrotna, adres łącza lokalnego, adres
poda: najemca) port sondy zamyka od razu, zanim cokolwiek przeczyta: kubelet łączy się z adresu
węzła. Gdyby jakiś CNI wysyłał ruch kubeleta z adresu łącza lokalnego, komórka byłaby zawsze
niegotowa: to bezpieczna porażka, widoczna od razu.

Wynik sondy mówi kubeletowi, kiedy kierować ruch, i nie jest dowodem tożsamości komórki: dowodem
jest raport atestacji. Operator wymaga dwóch kolejnych sukcesów sondy gotowości.

`Ready` znaczy „strażnik odpowiada”, a nie „usługa obsługuje”. Strażnik w stanie `starting`
i `refusing` też jest gotowy: na każde wywołanie odpowiada nazwaną odmową, a NotReady ukryłoby ją
za brakiem endpointów. To, czy usługa obsługuje, mówi stan strażnika w `/info` i w `x`.

## Obraz

Obraz aura-cell każdy buduje sam do tego samego skrótu (FW-278): z tego repozytorium i czterech
publicznych repozytoriów workspace'u, po których komórka sięga zależnościami ścieżkowymi (korea,
SDK aury, SDK łańcucha, strażnik; AF-Q278, droga b'). `image/sources` wymienia je z adresem
i pełnym commitem, każde pod jego ścieżką w workspace'ie, a `image/workspace/Cargo.toml` to kopia
korzenia Cargo workspace'u zawężona do nich (członkowie i zależności workspace'u, po które
sięgają). Oba pliki pisze `heavy cell-sources --write` z mirror.lock, korzenia Cargo i metadanych
Cargo, a krok `cell-sources` heavy sprawdza je w każdej migawce. Ręcznie się ich nie zmienia.
Komórka ma własny korzeń Cargo i własny `Cargo.lock`. Wersje zależności wspólnych
z workspace'em są te same, a pilnuje tego krok `cargo-locks` heavy. Na tym komputerze potrzeba
tylko `docker`, `sh`, `tar` i `git`:

```sh
image/clone.sh sources                 # źródła z image/sources, każde w swoim commicie
image/fetch.sh sources vendor          # źródła zależności z crates.io z Cargo.lock (z siecią)
image/build.sh sources vendor out      # obraz linux/amd64 w układzie OCI out/, wypisuje digest
```

`clone.sh` kończy się błędem, gdy klon źródła ma inny commit niż `image/sources`. Z drugim
argumentem bierze źródła z lokalnych klonów zamiast z adresów; to jedyna różnica. Konfiguracja
git komputera nie zmienia checkoutu: końce linii, atrybuty spoza repozytorium i dowiązania są
stałe. `fetch.sh` i `build.sh` najpierw sprawdzają źródła (`image/check.sh`): źródło, które jest
checkoutem git, musi stać na commicie z `image/sources`, bez zmian i bez plików nieśledzonych.
Katalogiem źródeł może więc być też workspace z czystymi checkoutami w tych commitach albo jego
migawka z `mctl export` (bez `.git`, tak budują heavy i axmx), której commity heavy sprawdza
z mirror.lock. Drzewo budowy składa w kontenerze `image/tree.sh`: źródła pod ich ścieżkami,
komórka pod swoją i kopia korzenia w korzeniu, bez reszty workspace'u. Crate, który sięga po
ścieżkę spoza `image/sources`, nie znajdzie jej, więc budowa kończy się błędem.

`fetch.sh` z ustawionym `CARGO_HOME` bierze crate'y z jego rejestru bez sieci. Idzie w wariancie
obrazu budowania dla platformy tego komputera, bo źródła od niej nie zależą. `build.sh` buduje
`linux/amd64` (maszyny TEE) albo, z czwartym argumentem `arm64`, `linux/arm64` (localnet na Macu).
Całość idzie w obrazie budowania przypiętym digestem w `image/builder`. Budowa ma `--network
none`, a repozytorium, `sources/` i `vendor/` są w kontenerze tylko do odczytu. Wynik wraca jako
tar na standardowe wyjście, więc wszystko poza `docker` dzieje się w przypiętym obrazie
(`image/inside.sh`). Binarka jest statyczna (static-pie, glibc), więc obraz to jedna warstwa
`usr/local/bin/aura-cell` bez bazy i bez kompresji, z `ENTRYPOINT` na binarkę. Od bajtów obrazu
nie zależy nic poza commitami komórki i jej źródeł oraz architekturą: ścieżki (`/tmp/tree`,
`/vendor`, `/tmp`), czasy (0), właściciel (0:0), prawa, kolejność wpisów i JSON są stałe. Nie
zależy od nich też użytkownik kontenera (`AURA_CELL_BUILD_USER`) ani to, czy `vendor/` przyszedł
z sieci, czy z rejestru. Ścieżki na tym komputerze też nie mają znaczenia: drzewo budowy jest
zawsze w `/tmp/tree`, a `vendor/` w `/vendor`. Heavy sprawdza to w każdym przebiegu z e2e
(`e2e-cell-image`). Nasza budowa bierze źródła z migawki workspace'u i `vendor/` z rejestru.
Druga to osoba z zewnątrz: w pustym katalogu ma tylko klony komórki i czterech źródeł (bez
korzenia i mirror.lock), klonuje je `clone.sh`, pobiera `vendor/` z sieci i buduje jako inny
użytkownik. Obie muszą dać ten sam digest i cały układ OCI. Heavy daje tej osobie klony z migawki (paczki git),
bo commity źródeł trafiają na GitHub dopiero po zielonym przebiegu; po pushu każdy powtórzy próbę
z klonami z GitHuba, bez żadnych poświadczeń git.

Commit źródła zmienia digest obrazu, więc `image/sources` trzeba pisać na nowo przy każdej
migawce, która podbija źródło; krok `cell-sources` heavy jest czerwony w każdej migawce, w której
pliki się rozjeżdżają, a `heavy test` odmawia już przed wysłaniem migawki i podaje gotowe
polecenie. Kolejność:

1. Commity źródeł w kolejności zależności: korea i SDK łańcucha, SDK aury, strażnik, każdy po
   rebase na origin.
2. Na końcu, po rebase, osobny commit aura-cell z samymi `image/sources` i `image/workspace/`,
   napisanymi przez `heavy cell-sources --write <workspace>` z czystych checkoutów źródeł. Rebase
   zmienia commity źródeł, więc ten commit powstaje dopiero po nim i jako ostatni w migawce.
3. Push: najpierw źródła, potem aura-cell, na końcu korzeń z mirror.lock migawki. `clone.sh`
   klonuje z adresów, więc commit źródła musi być na origin przed commitem komórki.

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

`cargo test`: configfs-tsm na atrapie jądra, wiadomości sterujące
(odrzucenia, `CLOEXEC`, rodzaje gniazd, nadzorca bez czekania na dziecko), nadzorca jako proces
na Linuksie (porty zajęte dla każdej rodziny adresów i `SO_REUSEPORT` przez całą przerwę po
SIGKILL dziecka, połączenie z przerwy obsłużone, drugie dziecko nietknięte z łączem nowej
generacji, przerwy rosnące przy szybkich awariach, `oom_score_adj` i nieczytelne środowisko dzieci,
sonda startu i gotowości, port sondy bez `serve` milczy, zła konfiguracja strażnika), port sondy
(obie ścieżki i ich zdania, 404 i 405, żadnej odpowiedzi 3xx, sam pod zamknięty, limity, sonda
startu po końcu łącza i po nowym łączu),
łącze na Linuksie po obu stronach (stan, odpowiedź
po id, koniec łącza, nowa generacja, każdy wynik dostawy strażnika), klucze ofert (jeden pakiet,
generacja, czas życia, prawdziwe pakiety SDK), serwer przez prawdziwy TLS na Linuksie
z klientem, który przypina klucz jak weryfikator, z domeną sekretów na atrapie strażnika
i atrapie klucza oferty, droga klucza stanu przez prawdziwy pakiet, `serve` i strażnika aury
(dowód trzymania klucza, stan w `/info`, powtórka, drugi pakiet), oraz `report_data` z najmami
wektorów znanych FW-279 z SDK aury. `tests/recipe.rs` sprawdza skrypty przepisu bez
Dockera na prawdziwych repozytoriach git (klon w commicie z `image/sources`, odmowa innego
i niepełnego commitu, `check.sh` na checkoutach i migawce, drzewo budowy z samych źródeł i jego
odmowy). Obie budowy obrazu przepisem sprawdza krok `e2e-cell-image` heavy.
