#!/bin/sh
# Buduje obraz aura-cell z tego repozytorium, źródeł z workspace'u z katalogu sources (image/clone.sh
# albo migawka workspace'u, image/sources) i źródeł zależności z crates.io z katalogu vendor
# (image/fetch.sh) do układu OCI w katalogu out (musi nie istnieć) i wypisuje jego digest: ten sam
# na każdym komputerze dla tych samych commitów komórki i źródeł oraz architektury (FW-278).
# Architektura to amd64 (domyślna, maszyny TEE) albo arm64 (localnet na Macu). Źródła sprawdza
# najpierw image/check.sh. Na tym komputerze potrzeba tylko docker, sh i tar (i git, gdy źródła
# są checkoutami): budowa i składanie obrazu idą w przypiętym obrazie budowania (image/builder)
# bez sieci, z repozytorium i oboma katalogami źródeł tylko do odczytu, a układ OCI wraca na
# standardowe wyjście jako tar.
# AURA_CELL_BUILD_USER (uid:gid, domyślnie 0:0) to użytkownik kontenera; digest od niego nie zależy.
set -eu

if [ $# -lt 3 ] || [ $# -gt 4 ]; then
	echo "usage: image/build.sh <sources> <vendor> <out> [amd64|arm64]" >&2
	exit 2
fi

repo=$(cd "$(dirname "$0")/.." && pwd)
builder=$(cat "$repo/image/builder")
sources=$(cd "$1" && pwd)
vendor=$(cd "$2" && pwd)
out=$3
arch=${4:-amd64}

case $arch in
amd64 | arm64) ;;
*)
	echo "architecture $arch: amd64 or arm64" >&2
	exit 2
	;;
esac

if [ -e "$out" ]; then
	echo "$out exists" >&2
	exit 1
fi
sh "$repo/image/check.sh" "$sources"

archive=$(mktemp)
trap 'rm -f "$archive"' EXIT
docker run --rm --platform "linux/$arch" --network none --user "${AURA_CELL_BUILD_USER:-0:0}" \
	--volume "$repo:/cell:ro" --volume "$sources:/sources:ro" --volume "$vendor:/vendor:ro" \
	--env AURA_CELL_ARCH="$arch" "$builder" sh /cell/image/inside.sh > "$archive"

mkdir -p "$out"
tar -C "$out" -xf "$archive"

digest=$(sed -n 's/.*"digest":"\(sha256:[0-9a-f]\{64\}\)".*/\1/p' "$out/index.json")
if [ -z "$digest" ]; then
	echo "$out/index.json names no manifest" >&2
	exit 1
fi
echo "$digest"
