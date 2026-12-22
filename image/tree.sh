#!/bin/sh
# Wnętrze image/fetch.sh i image/build.sh, w przypiętym obrazie budowania: składa w katalogu
# tree (musi nie istnieć) drzewo budowy komórki i wypisuje ścieżkę komórki w nim. Drzewo to
# workspace bez reszty workspace'u: każde źródło z image/sources pod jego ścieżką z katalogu
# sources, komórka z katalogu cell pod ścieżką z wiersza cell i kopia korzenia Cargo
# (image/workspace/Cargo.toml) w korzeniu, wszystko bez .git i target. Crate, który sięga po
# ścieżkę spoza image/sources, nie znajdzie jej w drzewie, więc budowa kończy się błędem.
# Commity źródeł sprawdza wcześniej, na komputerze budującym, image/check.sh.
set -eu

if [ $# -ne 3 ]; then
	echo "usage: image/tree.sh <sources> <cell> <tree>" >&2
	exit 2
fi

sources=$1
cell=$2
tree=$3

if [ -e "$tree" ]; then
	echo "$tree exists" >&2
	exit 1
fi

# copy kopiuje katalog $1 do $2 bez .git i target, z prawami i bez właściciela. Przez plik, nie
# potok: błąd odczytu któregoś pliku kończy kopię błędem.
copy() {
	mkdir -p "$2"
	tar -C "$1" --exclude=./.git --exclude=./target -cf "$tree.tar" .
	tar -C "$2" --no-same-owner -xf "$tree.tar"
	rm -f "$tree.tar"
}

at=
while read -r kind path url commit || [ -n "$kind" ]; do
	case $kind in
	'' | '#'*) continue ;;
	cell) at=$path ;;
	source)
		if [ ! -d "$sources/$path" ]; then
			echo "image/sources names $path at $commit, which is not in $sources" >&2
			exit 1
		fi
		copy "$sources/$path" "$tree/$path"
		;;
	*)
		echo "image/sources: a line of kind $kind" >&2
		exit 1
		;;
	esac
done < "$cell/image/sources"

if [ -z "$at" ]; then
	echo "image/sources names no path of the cell" >&2
	exit 1
fi
copy "$cell" "$tree/$at"
cp "$cell/image/workspace/Cargo.toml" "$tree/Cargo.toml"
echo "$at"
