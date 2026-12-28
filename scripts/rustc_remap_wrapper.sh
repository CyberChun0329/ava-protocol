#!/bin/sh
set -eu

real_rustc="${AVA_REAL_RUSTC:-rustc}"
is_probe=0
has_crate=0
for arg in "$@"; do
  case "$arg" in
    -vV|--version|--print|--print=*) is_probe=1 ;;
    --crate-name|--crate-name=*) has_crate=1 ;;
  esac
done

if [ "$has_crate" -eq 0 ] || [ "$is_probe" -eq 1 ] || [ -z "${AVA_RUST_REMAP_ARGS:-}" ]; then
  exec "$real_rustc" "$@"
fi

# Prepend --remap-path-prefix args in original order ahead of all caller rustc
# flags so more specific remaps override broader ones and caller flags (from
# wrappers, Cargo config, or env rustflags) stay last-match-wins.
n=$#
old_ifs=$IFS
IFS=$(printf '\037')
set -f
for r in $AVA_RUST_REMAP_ARGS; do
  if [ -n "$r" ]; then
    set -- ${1+"$@"} "$r"
  fi
done
set +f
IFS=$old_ifs

i=0
while [ "$i" -lt "$n" ]; do
  arg="$1"
  shift
  set -- ${1+"$@"} "$arg"
  i=$((i + 1))
done

exec "$real_rustc" "$@"
