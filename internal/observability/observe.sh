#!/bin/sh
# Usage: observe <full container ID>. Exits 0 when the container's cgroup is
# gone, non-zero if it cannot observe.
die() {
	echo "stairgate-observer: $1" >&2
	exit 1
}

case ${1-} in
'' | *[!0-9a-f]*) die "invalid container ID" ;;
esac
[ ${#1} -eq 64 ] || die "a full 64-digit container ID is required"

# cgroupfs driver: .../<id>. systemd driver: .../docker-<id>.scope.
cgroup=$(find /sys/fs/cgroup -type d \( -name "$1" -o -name "docker-$1.scope" \) -prune 2>/dev/null)
[ -n "$cgroup" ] || die "no cgroup for this container"
[ "$(printf '%s\n' "$cgroup" | wc -l)" -eq 1 ] || die "more than one cgroup for this container"
# On cgroup v2 the ID is the inode number of the directory.
id=$(stat -c %i "$cgroup") || die "cannot read the cgroup ID"

# $$ is the process that becomes bpftrace. SIGINT makes it drain its buffer.
(
	while [ -d "$cgroup" ]; do sleep 0.5; done
	kill -INT $$
	sleep 10
	kill -KILL $$
) &

export __BPFTRACE_NOTIFY_PROBES_ATTACHED=1
exec bpftrace -B line -f json /observer.bt "$id"
