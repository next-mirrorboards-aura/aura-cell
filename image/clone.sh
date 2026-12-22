#!/bin/sh
# Klonuje do katalogu sources (musi nie istnieć) każde źródło z image/sources pod jego ścieżką
# w workspace'ie, w jego commicie, i kończy się błędem, gdy klon ma inny commit. Z drugim
# argumentem from klonuje źródło ścieżki P z from/P (lokalny klon albo paczka git, dopóki
# repozytoria źródeł są prywatne), a bez niego z adresu w image/sources; poza adresem nic się nie
# zmienia. Katalog sources to potem pierwszy argument image/fetch.sh i image/build.sh. Na tym
# komputerze potrzeba sh i git. Konfiguracja git tego komputera nie zmienia bajtów checkoutu:
# końce linii, atrybuty spoza repozytorium i dowiązania są stałe.
set -eu

if [ $# -lt 1 ] || [ $# -gt 2 ]; then
	echo "usage: image/clone.sh <sources> [<from>]" >&2
	exit 2
fi

repo=$(cd "$(dirname "$0")/.." && pwd)
sources=$1
from=${2:-}

if [ -e "$sources" ]; then
	echo "$sources exists" >&2
	exit 1
fi
mkdir -p "$sources"

# git bez konfiguracji systemu i użytkownika, z końcami linii i dowiązaniami jak w blobach.
git() {
	GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null command git -c core.autocrlf=false \
		-c core.eol=lf -c core.symlinks=true -c core.attributesFile=/dev/null "$@"
}

while read -r kind path url commit || [ -n "$kind" ]; do
	case $kind in
	'' | '#'*) continue ;;
	cell) continue ;;
	source) ;;
	*)
		echo "image/sources: a line of kind $kind" >&2
		exit 1
		;;
	esac
	case $commit in
	*[!0-9a-f]* | '')
		echo "image/sources: $path is at $commit, not a full commit" >&2
		exit 1
		;;
	esac
	if [ ${#commit} -ne 40 ]; then
		echo "image/sources: $path is at $commit, not a full commit" >&2
		exit 1
	fi
	origin=$url
	if [ -n "$from" ]; then
		origin=$from/$path
	fi
	git clone --quiet --no-checkout "$origin" "$sources/$path"
	git -C "$sources/$path" checkout --quiet --detach "$commit"
	cloned=$(git -C "$sources/$path" rev-parse HEAD)
	if [ "$cloned" != "$commit" ]; then
		echo "$path: the clone of $origin is at $cloned, not $commit" >&2
		exit 1
	fi
done < "$repo/image/sources"
