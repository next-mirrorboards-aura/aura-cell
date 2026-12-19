# aura-cell

Komórka TEE Aury: kontener, który operator stawia obok kontenera najemcy w podzie maszyny poufnej
(natywny sidecar). Podaje raport atestacji tej maszyny przez HTTPS na porcie 8790, z kluczem TLS,
który raport może wiązać (AF-Q225). Zastępuje sidecar atestacji Go z forka `aura-provider`, z tym
samym formatem odpowiedzi.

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
| `AURA_CELL_DEV=1` | raport dev bez TEE: `DEV\0` i 64 bajty `report_data` (klasa `aura-dev-runc` localnetu) |
| `AURA_CELL_MOUNT_CONFIGFS=1` | montaż configfs, gdy go nie ma (tylko z `CAP_SYS_ADMIN` od operatora) |

Każda inna wartość niż `1` to błąd startu, tak samo oba ustawienia naraz.

## HTTPS

- `POST /quote` z `{"nonce": <base64 dokładnie 64 bajtów>, "bind_tls": <bool, domyślnie false>}`
  daje `{"report", "cert_chain", "tee_platform", "auxblob", "tls_bound"}` (`cert_chain` zawsze
  pusty: łańcuch platformy pobiera weryfikujący). Nieznane pola to 400.
- `GET /info` daje `{"tee_platform", "protocol_version": "4", "tls_public_key"}`.
- `GET /healthz` daje `ok`.

Błędy to krótki tekst: 400 i 413 dla żądania, 503, gdy nie ma raportu (szczegół idzie tylko do
dziennika), 404 i 405. HTTP/1.1, TLS 1.2 i 1.3 przez rustls z aws-lc-rs; ALPN ogłasza tylko
`http/1.1`, więc klient, który prosi wyłącznie o h2, dostaje błąd uzgodnienia, a nie ciche
zejście protokołu. Uzgodnienie TLS i nagłówki mają 10 s, połączeń naraz jest najwyżej 64.

## Klucz TLS i zaufanie

Przy starcie komórka tworzy klucz ECDSA P-384, którego nigdy nie zapisuje, i certyfikat podpisany
nim samym. Z `bind_tls` raport niesie `report_data` = SHA-512(SubjectPublicKeyInfo klucza
w DER ‖ nonce).

Zaufanie niesie wyłącznie raport. Klient (weryfikator dzwoniącego) sprawdza tylko klucz związany
raportem i nonce: że `report_data` raportu to SHA-512 klucza i jego własnego nonce, i że serwer
w uzgodnieniu TLS ma ten klucz (SPKI certyfikatu i podpis uzgodnienia). Ważności, wystawcy ani
nazwy certyfikatu nie sprawdza. Dlatego certyfikat nie kończy się nigdy (`notAfter`
99991231235959Z, brak daty końca według RFC 5280) i nie jest odnawiany: klucz żyje tyle co proces.

## Sonda

`aura-cell ready` sprawdza, czy port 8790 nasłuchuje w procesie tego kontenera (gniazdo
z `/proc/net/tcp*` wśród deskryptorów procesów z `/proc`), a nie tylko, czy ktoś na nim odpowiada:
kontener najemcy dzieli sieć poda (AF-Q218 P5). Operator używa jej jako sondy startu i gotowości.

## Testy

`cargo test -p aura-cell`: configfs-tsm na atrapie jądra, sonda na atrapie `/proc`, serwer przez
prawdziwy TLS z klientem, który przypina klucz jak weryfikator, oraz zgodność raportów dev
z nagraniami sidecara Go (`tests/go-sidecar/`).
