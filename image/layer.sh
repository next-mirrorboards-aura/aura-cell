#!/bin/sh
# Wnętrze image/inside.sh: składa z binarki aura-cell warstwę obrazu w pliku layer: katalogi do binarki
# i binarkę, tar GNU bez kompresji ze stałymi wpisami (czas 0, właściciel 0:0, prawa i kolejność).
# Binarka ma w warstwie 0111: bez prawa odczytu jądro nie robi zrzutów pamięci procesu od pierwszej
# instrukcji i nie pozwala go podejrzeć innym procesom tego użytkownika, zanim aura-cell sama
# o to zadba. Na dysku budującego musi dać się odczytać, bo tar czyta ją bez praw roota.
set -eu
umask 022

if [ $# -ne 2 ]; then
	echo "usage: image/layer.sh <binary> <layer>" >&2
	exit 2
fi

binary=$1
layer=$2

rootfs=$(mktemp -d)
trap 'rm -rf "$rootfs"' EXIT
mkdir -p "$rootfs/usr/local/bin"
cp "$binary" "$rootfs/usr/local/bin/aura-cell"
chmod 0755 "$rootfs/usr" "$rootfs/usr/local" "$rootfs/usr/local/bin" "$rootfs/usr/local/bin/aura-cell"

# entries woła tar z tym, co w każdym wpisie jest takie samo.
entries() {
	tar -C "$rootfs" --format=gnu --no-recursion --mtime=@0 --owner=0 --group=0 --numeric-owner "$@"
}
entries -cf "$layer" usr usr/local usr/local/bin
entries --mode=0111 -rf "$layer" usr/local/bin/aura-cell
