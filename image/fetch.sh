#!/bin/sh
# Pobiera do katalogu vendor (musi nie istnieć) źródła wszystkich zależności z crates.io z Cargo.lock,
# dla wszystkich platform. Źródła z workspace'u (image/sources) bierze z katalogu sources: z klonów
# image/clone.sh albo z migawki workspace'u, w której leżą pod tymi samymi ścieżkami; sprawdza je
# najpierw image/check.sh. Robi to cargo w przypiętym obrazie budowania (image/builder),
# w wariancie platformy tego komputera: źródła od niej nie zależą, a localnet na Macu ma już ten
# wariant i nie pobiera innego. Na tym komputerze potrzeba więc tylko docker, sh i tar (i git, gdy
# źródła są checkoutami). Z CARGO_HOME pobiera bez sieci, z jego rejestru (registry/index
# i registry/cache tylko do odczytu); bez niego z crates.io. Repozytorium i źródła są w kontenerze
# tylko do odczytu (drzewo budowy składa image/tree.sh), a pobrane źródła wracają na standardowe
# wyjście jako tar, więc pliki na tym komputerze należą do tego, kto woła. Każdy może je czytać
# (niektóre paczki crates.io, np. fnv, mają pliki tylko dla właściciela), bo image/build.sh idzie
# jako dowolny użytkownik (AURA_CELL_BUILD_USER).
set -eu

if [ $# -ne 2 ]; then
	echo "usage: image/fetch.sh <sources> <vendor>" >&2
	exit 2
fi

repo=$(cd "$(dirname "$0")/.." && pwd)
builder=$(cat "$repo/image/builder")
sources=$(cd "$1" && pwd)
vendor=$2

if [ -e "$vendor" ]; then
	echo "$vendor exists" >&2
	exit 1
fi
sh "$repo/image/check.sh" "$sources"

set -- --rm --volume "$repo:/cell:ro" --volume "$sources:/sources:ro" --env HOME=/tmp \
	--env CARGO_HOME=/tmp/cargo-home
offline=
if [ -n "${CARGO_HOME:-}" ]; then
	set -- "$@" --network none \
		--volume "$CARGO_HOME/registry/index:/tmp/cargo-home/registry/index:ro" \
		--volume "$CARGO_HOME/registry/cache:/tmp/cargo-home/registry/cache:ro"
	offline=--offline
fi

archive=$(mktemp)
trap 'rm -f "$archive"' EXIT
docker run "$@" "$builder" sh -c "at=\$(sh /cell/image/tree.sh /sources /cell /tmp/tree) &&
	cd \"/tmp/tree/\$at\" &&
	cargo vendor --locked $offline --versioned-dirs --quiet /tmp/vendor >/dev/null &&
	chmod -R a+rX /tmp/vendor &&
	tar -C /tmp/vendor -cf - ." > "$archive"

mkdir -p "$vendor"
tar -C "$vendor" -xf "$archive"
