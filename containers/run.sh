#!/bin/sh
# Run one audit session in a disposable container. See containers/README.md.
#
#   containers/run.sh <repo-path> <output-dir> [-- command and arguments]
#
# The repository is mounted read-only at /audit/repo and the output directory read-write at /audit/out.
# Without a command, it starts a shell. Settings, from the environment:
#   CONTAINER_ENGINE        docker (default) or podman
#   SECURITY_AUDIT_IMAGE    image name (default security-audit)
#   SECURITY_AUDIT_ENV      names of the variables to pass in, for the model provider login
#                           (default ANTHROPIC_API_KEY OPENAI_API_KEY; only the ones that are set are passed;
#                           an empty value passes none)
#   SECURITY_AUDIT_NETWORK  a network for --network, for example one that has only an egress proxy (default bridge)
#   SECURITY_AUDIT_MEMORY, SECURITY_AUDIT_CPUS, SECURITY_AUDIT_PIDS, SECURITY_AUDIT_TMPFS   limits
#   SECURITY_AUDIT_USER     uid:gid in the container (default: yours, so the output files are yours)
set -eu

usage() { echo "usage: $0 <repo-path> <output-dir> [-- command and arguments]" >&2; exit 2; }
die() { echo "run.sh: $*" >&2; exit 2; }

[ $# -ge 2 ] || usage
repo_arg=$1
out_arg=$2
shift 2
if [ $# -gt 0 ]; then
  [ "$1" = "--" ] || usage
  shift
fi

# Resolve the paths before anything is created. CDPATH and a leading - cannot change what cd does.
resolve() { CDPATH='' cd -P -- "$1" && pwd -P; }
[ -d "$repo_arg" ] || die "not a directory: $repo_arg"
repo=$(resolve "$repo_arg") || die "cannot read the directory: $repo_arg"
if [ -d "$out_arg" ]; then
  out=$(resolve "$out_arg") || die "cannot read the directory: $out_arg"
else
  parent=$(dirname -- "$out_arg")
  [ -d "$parent" ] || die "the parent of the output directory does not exist: $parent"
  parent=$(resolve "$parent") || die "cannot read the directory: $parent"
  out=${parent%/}/$(basename -- "$out_arg")
fi
home=$(resolve "$HOME")

# The mount syntax splits at commas. Do not mount the host home or a directory that holds it.
for dir in "$repo" "$out"; do
  case $dir in *,*) die "a path with a comma is not supported: $dir" ;; esac
  case $home/ in "${dir%/}"/*) die "$dir is or holds your home directory: give a directory below it" ;; esac
done
# The repository must stay read-only: the output directory must not be it, hold it, or be inside it.
[ "$repo" != "$out" ] || die "the output directory must not be the repository"
case $repo/ in "$out"/*) die "the output directory must not hold the repository" ;; esac
case $out/ in "$repo"/*) die "the output directory must not be inside the repository" ;; esac
mkdir -p -- "$out"

engine=${CONTAINER_ENGINE:-docker}
user=${SECURITY_AUDIT_USER:-$(id -u):$(id -g)}
uid=${user%%:*}
gid=${user#*:}

# "$@" holds the command. Put the image before it, then the run options before the image.
set -- "${SECURITY_AUDIT_IMAGE:-security-audit}" "$@"
set -- --rm --init \
  --read-only \
  --cap-drop ALL \
  --security-opt no-new-privileges \
  --pids-limit "${SECURITY_AUDIT_PIDS:-1024}" \
  --memory "${SECURITY_AUDIT_MEMORY:-6g}" \
  --cpus "${SECURITY_AUDIT_CPUS:-2}" \
  --user "$user" \
  --tmpfs "/tmp:rw,exec,nosuid,nodev,size=${SECURITY_AUDIT_TMPFS:-1g}" \
  --tmpfs "/home/auditor:rw,exec,nosuid,nodev,size=${SECURITY_AUDIT_TMPFS:-1g},uid=$uid,gid=$gid,mode=0700" \
  --env HOME=/home/auditor \
  --workdir /home/auditor \
  --mount "type=bind,src=$repo,dst=/audit/repo,readonly" \
  --mount "type=bind,src=$out,dst=/audit/out" \
  "$@"

# podman: keep your uid inside the container, so that the bind mounts are writable as you.
[ "$engine" != podman ] || set -- --userns=keep-id "$@"
[ -z "${SECURITY_AUDIT_NETWORK:-}" ] || set -- --network "$SECURITY_AUDIT_NETWORK" "$@"
[ ! -t 0 ] || [ ! -t 1 ] || set -- -it "$@"

# Pass each named variable by name only, so that its value is not on the command line. Unset ones are skipped.
set -f
for name in ${SECURITY_AUDIT_ENV-ANTHROPIC_API_KEY OPENAI_API_KEY}; do
  case $name in *[!A-Za-z0-9_]* | [0-9]*) die "not a variable name: $name" ;; esac
  if eval "[ -n \"\${$name+x}\" ]"; then set -- --env "$name" "$@"; fi
done

exec "$engine" run "$@"
