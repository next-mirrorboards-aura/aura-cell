# Odpowiedzi sidecara atestacji Go

Odpowiedzi sidecara atestacji z forka `aura-provider` (`sidecar/attestation`, commit 404e3b1be15b)
w trybie dev (`ATTESTATION_DEV=true`), nagrane przed jego usunięciem (K16.3). Test `go_sidecar`
sprawdza, że aura-cell daje te same raporty dev i ten sam kształt JSON.

- `info.json`: `GET /info`; `tls_public_key` to klucz efemeryczny tego jednego uruchomienia.
- `quote.json`: `POST /quote` z `{"nonce": <base64 bajtów 0..63>}`.
- `quote-bind.json`: `POST /quote` z tym samym nonce i `"bind_tls": true`; raport niesie
  SHA-512(klucz z `info.json` ‖ nonce).
