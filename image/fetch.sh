#!/bin/sh
# Pobiera do katalogu vendor (musi nie istnieć) źródła wszystkich zależności z Cargo.lock, dla
# wszystkich platform. Robi to cargo w przypiętym obrazie budowania (image/builder), w wariancie
# platformy tego komputera: źródła od niej nie zależą, a localnet na Macu ma już ten wariant
# i nie pobiera innego. Na tym komputerze potrzeba więc tylko docker, sh i tar. Z CARGO_HOME pobiera bez sieci, z jego rejestru
# (registry/index i registry/cache tylko do odczytu); bez niego z crates.io. Repozytorium jest
# w kontenerze tylko do odczytu, a źródła wracają na standardowe wyjście jako tar, więc pliki na
# tym komputerze należą do tego, kto woła.
set -eu

if [ $# -ne 1 ]; then
	echo "usage: image/fetch.sh <vendor>" >&2
	exit 2
fi

repo=$(cd "$(dirname "$0")/.." && pwd)
builder=$(cat "$repo/image/builder")
vendor=$1

if [ -e "$vendor" ]; then
	echo "$vendor exists" >&2
	exit 1
fi

set -- --rm --volume "$repo:/src:ro" --workdir /src --env HOME=/tmp --env CARGO_HOME=/tmp/cargo-home
offline=
if [ -n "${CARGO_HOME:-}" ]; then
	set -- "$@" --network none \
		--volume "$CARGO_HOME/registry/index:/tmp/cargo-home/registry/index:ro" \
		--volume "$CARGO_HOME/registry/cache:/tmp/cargo-home/registry/cache:ro"
	offline=--offline
fi

archive=$(mktemp)
trap 'rm -f "$archive"' EXIT
docker run "$@" "$builder" \
	sh -c "cargo vendor --locked $offline --versioned-dirs --quiet /tmp/vendor >/dev/null && tar -C /tmp/vendor -cf - ." > "$archive"

mkdir -p "$vendor"
tar -C "$vendor" -xf "$archive"
