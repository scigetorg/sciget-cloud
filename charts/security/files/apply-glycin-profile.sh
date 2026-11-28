#!/usr/bin/env bash
# Run in the host namespaces. An optional filesystem root supports offline tests.
set -euo pipefail
root=${1:-}
profile="$root/etc/apparmor.d/notebook"
state="$root/run/neurocloud-glycin"
policy="$root/sys/kernel/security/apparmor/policy/profiles"

test -f "$profile"
test "$(grep -Ec '^[[:space:]]*profile notebook([[:space:]]|$)' "$profile")" = 1
test "$(grep -Ec '^}[[:space:]]*$' "$profile")" = 1

kernel_hash() {
  local entry algorithm digest
  for entry in "$policy"/notebook.*; do
    if test -f "$entry/name" && test "$(cat "$entry/name")" = notebook; then
      # Newer kernels expose sha256; older Ubuntu kernels expose sha1.
      for algorithm in sha256 sha1; do
        if test -f "$entry/$algorithm"; then
          digest=$(cat "$entry/$algorithm")
          test -n "$digest"
          printf '%s:%s\n' "$algorithm" "$digest"
          return
        fi
      done
      return 1
    fi
  done
  return 1
}

source_hash=$(sha256sum "$profile" | cut -d ' ' -f 1)
loaded_hash=$(kernel_hash)
mkdir -p "$state"
chmod 0700 "$state"
stamp="$source_hash $loaded_hash"
if test -f "$state/loaded" && test "$(cat "$state/loaded")" = "$stamp"; then
  exit 0
fi

candidate=$(mktemp "$state/notebook.XXXXXX")
trap 'rm -f "$candidate"' EXIT
awk '
  /^}[[:space:]]*$/ {
    print "  # Neurocloud Glycin overlay; retain the original notebook profile."
    print "  pivot_root oldroot=/tmp/oldroot/ /tmp/,"
    print "  pivot_root oldroot=/newroot/ /newroot/,"
  }
  { print }
' "$profile" > "$candidate"
# Do not load a stale snapshot if SPO regenerated its source during this check.
test "$source_hash" = "$(sha256sum "$profile" | cut -d ' ' -f 1)"
apparmor_parser --skip-cache -I "$root/etc/apparmor.d" -r "$candidate"
loaded_hash=$(kernel_hash)
printf '%s %s\n' "$source_hash" "$loaded_hash" > "$state/loaded"
echo "Loaded scoped Glycin root pivots into notebook; SPO source unchanged"
