#!/bin/sh
# Buduje obraz aura-cell z tego repozytorium i źródeł zależności z katalogu vendor (image/fetch.sh)
# do układu OCI w katalogu out (musi nie istnieć) i wypisuje jego digest: ten sam na każdym
# komputerze dla tego samego commita i architektury (FW-278). Architektura to amd64 (domyślna,
# maszyny TEE) albo arm64 (localnet na Macu). Na tym komputerze potrzeba tylko docker, sh i tar:
# budowa i składanie obrazu idą w przypiętym obrazie budowania (image/builder) bez sieci,
# z repozytorium i źródłami tylko do odczytu, a układ OCI wraca na standardowe wyjście jako tar.
# AURA_CELL_BUILD_USER (uid:gid, domyślnie 0:0) to użytkownik kontenera; digest od niego nie zależy.
set -eu

if [ $# -lt 2 ] || [ $# -gt 3 ]; then
	echo "usage: image/build.sh <vendor> <out> [amd64|arm64]" >&2
	exit 2
fi

repo=$(cd "$(dirname "$0")/.." && pwd)
builder=$(cat "$repo/image/builder")
vendor=$(cd "$1" && pwd)
out=$2
arch=${3:-amd64}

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

archive=$(mktemp)
trap 'rm -f "$archive"' EXIT
docker run --rm --platform "linux/$arch" --network none --user "${AURA_CELL_BUILD_USER:-0:0}" \
	--volume "$repo:/src:ro" --volume "$vendor:/vendor:ro" --workdir /src \
	--env AURA_CELL_ARCH="$arch" "$builder" sh /src/image/inside.sh > "$archive"

mkdir -p "$out"
tar -C "$out" -xf "$archive"

digest=$(sed -n 's/.*"digest":"\(sha256:[0-9a-f]\{64\}\)".*/\1/p' "$out/index.json")
if [ -z "$digest" ]; then
	echo "$out/index.json names no manifest" >&2
	exit 1
fi
echo "$digest"
