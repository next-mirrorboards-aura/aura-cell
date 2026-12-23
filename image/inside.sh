#!/bin/sh
# Wnętrze image/build.sh, w przypiętym obrazie budowania bez sieci: składa drzewo budowy
# (image/tree.sh: komórka z /cell, źródła z workspace'u z /sources), buduje w nim statyczną
# binarkę aura-cell na architekturę AURA_CELL_ARCH ze źródeł zależności w /vendor i składa z niej
# obraz OCI, który wypisuje jako tar na standardowe wyjście (dziennik budowy idzie na standardowe
# wyjście błędów). Wszystko, od czego zależą bajty obrazu, jest tu stałe: ścieżki (/tmp/tree,
# /vendor, /tmp), czasy (0), właściciel (0:0), prawa, kolejność wpisów i JSON.
set -eu
umask 022

export HOME=/tmp CARGO_HOME=/tmp/cargo-home CARGO_TARGET_DIR=/tmp/target SOURCE_DATE_EPOCH=0
# Statyczna glibc: aura-cell nie rozwiązuje nazw ani nie ładuje modułów, więc obraz to sama
# binarka. --target trzyma flagi z dala od skryptów budowy i makr.
export RUSTFLAGS="-C target-feature=+crt-static --remap-path-prefix=/tmp/tree=/workspace"
case $AURA_CELL_ARCH in
amd64) target=x86_64-unknown-linux-gnu ;;
arm64) target=aarch64-unknown-linux-gnu ;;
*)
	echo "architecture $AURA_CELL_ARCH: amd64 or arm64" >&2
	exit 2
	;;
esac

at=$(sh /cell/image/tree.sh /sources /cell /tmp/tree)
cd "/tmp/tree/$at"
cargo build --release --locked --offline --target "$target" \
	--config 'source.crates-io.replace-with="vendored"' \
	--config 'source.vendored.directory="/vendor"' >&2

# Warstwa: katalogi do binarki i binarka, tar GNU bez kompresji z ustalonymi wpisami.
rootfs=/tmp/rootfs
mkdir -p "$rootfs/usr/local/bin"
cp "/tmp/target/$target/release/aura-cell" "$rootfs/usr/local/bin/aura-cell"
chmod 0755 "$rootfs/usr" "$rootfs/usr/local" "$rootfs/usr/local/bin"
# Bez prawa odczytu jądro nie robi zrzutów pamięci procesu od pierwszej instrukcji i nie pozwala go
# podejrzeć innym procesom tego użytkownika, zanim aura-cell sama o to zadba.
chmod 0111 "$rootfs/usr/local/bin/aura-cell"

oci=/tmp/oci
blobs=$oci/blobs/sha256
mkdir -p "$blobs"
tar -C "$rootfs" --format=gnu --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -cf /tmp/layer.tar usr

# blob zapisuje plik jako blob układu i ustawia digest i size. Skrót idzie przez plik, nie przez
# potok, żeby błąd sha256sum zatrzymał budowę, a nie dał pusty digest.
blob() {
	sha256sum "$1" > /tmp/blob.sha256
	digest=$(cut -d' ' -f1 /tmp/blob.sha256)
	case $digest in
	*[!0-9a-f]* | '')
		echo "no digest of $1" >&2
		exit 1
		;;
	esac
	size=$(stat -c %s "$1")
	mv "$1" "$blobs/$digest"
}

blob /tmp/layer.tar
layer=$digest layer_size=$size

printf '{"architecture":"%s","os":"linux","config":{"Entrypoint":["/usr/local/bin/aura-cell"]},"rootfs":{"type":"layers","diff_ids":["sha256:%s"]}}' \
	"$AURA_CELL_ARCH" "$layer" > /tmp/config.json
blob /tmp/config.json
config=$digest config_size=$size

printf '{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:%s","size":%s},"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"sha256:%s","size":%s}]}' \
	"$config" "$config_size" "$layer" "$layer_size" > /tmp/manifest.json
blob /tmp/manifest.json

printf '{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:%s","size":%s,"annotations":{"org.opencontainers.image.ref.name":"aura-cell"}}]}' \
	"$digest" "$size" > "$oci/index.json"
printf '{"imageLayoutVersion":"1.0.0"}' > "$oci/oci-layout"

tar -C "$oci" --format=gnu --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -cf - .
