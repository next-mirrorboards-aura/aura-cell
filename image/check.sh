#!/bin/sh
# Sprawdza na komputerze budującym, przed image/fetch.sh i image/build.sh, że katalog sources ma
# każde źródło z image/sources pod jego ścieżką, a źródło, które jest checkoutem git (klon
# image/clone.sh albo workspace), stoi na commicie z image/sources bez zmian w śledzonych plikach
# i bez plików nieśledzonych. Źródło bez .git to migawka workspace'u z mctl export, której commity
# heavy sprawdza z mirror.lock (krok cell-sources). Do checkoutów potrzeba git.
set -eu

if [ $# -ne 1 ]; then
	echo "usage: image/check.sh <sources>" >&2
	exit 2
fi

repo=$(cd "$(dirname "$0")/.." && pwd)
sources=$1

while read -r kind path url commit || [ -n "$kind" ]; do
	case $kind in
	source) ;;
	*) continue ;;
	esac
	if [ ! -d "$sources/$path" ]; then
		echo "image/sources names $path at $commit, which is not in $sources" >&2
		exit 1
	fi
	if [ ! -e "$sources/$path/.git" ]; then
		continue
	fi
	head=$(git -C "$sources/$path" rev-parse HEAD)
	if [ "$head" != "$commit" ]; then
		echo "$sources/$path is at $head, image/sources names $commit" >&2
		exit 1
	fi
	if [ -n "$(git -C "$sources/$path" status --porcelain --untracked-files=all)" ]; then
		echo "$sources/$path has changes or files that are not committed" >&2
		exit 1
	fi
done < "$repo/image/sources"
