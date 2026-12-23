#!/bin/sh
# Sprawdza zbudowany obraz tak, jak działa w podzie: `aura-cell` i `aura-cell guard` w dwóch
# kontenerach z osobnymi przestrzeniami procesów, wspólną siecią i gniazdem na wspólnym wolumenie.
# Po drugiej stronie gniazda jądro podaje wtedy pid 0, czego test w jednym kontenerze nie pokaże.
# Strażnik ma dostać swój port (`/guarded` to 200), a proces innego użytkownika nie (503).
# Bierze układ OCI z image/build.sh; binarka idzie w przypiętym obrazie budowania (image/builder),
# w sieci bez wyjścia na zewnątrz. O sondę pyta czwarty kontener, bo komórka nie odpowiada na nią
# połączeniom z własnego poda. Wszystko, co zakłada, ma przedrostek `aura-cell-apart-` i znika na końcu.
set -eu

if [ $# -ne 1 ]; then
	echo "usage: image/apart.sh <image>" >&2
	exit 2
fi

repo=$(cd "$(dirname "$0")/.." && pwd)
builder=$(cat "$repo/image/builder")
image=$(cd "$1" && pwd)
name="aura-cell-apart-$$"

unpacked=$(mktemp -d)
clean() {
	docker rm -f "$name-guard" "$name-cell" "$name-pod" "$name-node" >/dev/null 2>&1 || true
	docker network rm "$name-net" >/dev/null 2>&1 || true
	docker volume rm -f "$name-run" >/dev/null 2>&1 || true
	rm -rf "${unpacked:?}"
}
trap clean EXIT
trap 'exit 1' HUP INT TERM

for blob in "$image"/blobs/sha256/*; do
	tar -C "$unpacked" -xf "$blob" 2>/dev/null || true
done
binary=$(find "$unpacked" -type f -name aura-cell)
if [ ! -f "$binary" ]; then
	echo "$image has no single aura-cell" >&2
	exit 1
fi
chmod 755 "$unpacked"

# container <nazwa> <użytkownik> <reszta argumentów docker run>: kontener poda jak u operatora.
container() {
	suffix=$1
	user=$2
	shift 2
	docker run --detach --name "$name-$suffix" --user "$user:$user" --read-only --cap-drop ALL \
		--security-opt no-new-privileges --network "container:$name-pod" \
		--volume "$binary:/usr/local/bin/aura-cell:ro" --env-file "$repo/image/apart.env" "$@" >/dev/null
}

# status <ścieżka>: status odpowiedzi portu sond aura-cell, `000` bez odpowiedzi.
status() {
	docker exec "$name-node" bash -c "exec 3<>/dev/tcp/$name-pod/792 && printf 'GET $1 HTTP/1.1\r\nhost: a\r\nconnection: close\r\n\r\n' >&3 && read -r _ code _ <&3 && echo \$code" 2>/dev/null || echo 000
}

# becomes <status>: czeka najwyżej 20 s, aż `/guarded` da ten status.
becomes() {
	tries=0
	until [ "$(status /guarded)" = "$1" ]; do
		tries=$((tries + 1))
		if [ "$tries" -ge 40 ]; then
			echo "/guarded gives $(status /guarded), want $1" >&2
			docker logs "$name-cell" >&2 || true
			docker logs "$name-guard" >&2 || true
			exit 1
		fi
		sleep 0.5
	done
}

docker volume create "$name-run" >/dev/null
docker network create --internal "$name-net" >/dev/null
docker run --detach --name "$name-node" --network "$name-net" "$builder" sleep 300 >/dev/null
docker run --detach --name "$name-pod" --network "$name-net" --sysctl net.ipv4.ip_unprivileged_port_start=0 \
	--volume "$name-run:/run/aura-cell" "$builder" sh -c 'chown 64790:64790 /run/aura-cell && exec sleep 300' >/dev/null
container cell 64790 --volume "$name-run:/run/aura-cell" --env AURA_CELL_DEV=1 "$builder" /usr/local/bin/aura-cell
becomes 503

guard() {
	container guard "$1" --volume "$name-run:/run/aura-cell:ro" --tmpfs /var/lib/aura-guard:mode=1777 \
		--tmpfs /run/aura-guard:mode=1777 "$builder" /usr/local/bin/aura-cell guard
}

# Inny użytkownik niż strażnik: komórka odmawia i mówi komu.
guard 64791
tries=0
until docker logs "$name-cell" 2>&1 | grep -q 'the user 64791 is not the guard'; do
	tries=$((tries + 1))
	if [ "$tries" -ge 40 ]; then
		echo "the cell did not refuse the user 64791" >&2
		docker logs "$name-cell" >&2
		exit 1
	fi
	sleep 0.5
done
becomes 503
docker rm -f "$name-guard" >/dev/null

guard 64792
if [ "$(docker exec "$name-cell" readlink /proc/self/ns/pid)" = "$(docker exec "$name-guard" readlink /proc/self/ns/pid)" ]; then
	echo "both containers share the namespace of processes" >&2
	exit 1
fi
becomes 200
echo "aura-cell and its guard meet across two containers"
