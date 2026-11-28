#!/usr/bin/env bash

set -euo pipefail

secret_file="config/secrets.yaml"

checksum() {
  if command -v md5sum >/dev/null 2>&1; then
    md5sum "$1" | awk '{print $1}'
  else
    md5 -q "$1"
  fi
}

before_checksum="$(checksum "$secret_file")"
backup_file="$(mktemp)"
cp -p "$secret_file" "$backup_file"
cleanup() {
  rm -f "$backup_file"
}
trap cleanup EXIT

SOPS_AGE_KEY_FILE="${SOPS_AGE_KEY_FILE:-keys.txt}" sops edit "$secret_file"

if [ "$before_checksum" != "$(checksum "$secret_file")" ]; then
  # Ciphertext is authenticated against its complete YAML path. Never
  # re-indent or re-parent encrypted values after SOPS has written them.
  if ! SOPS_AGE_KEY_FILE="${SOPS_AGE_KEY_FILE:-keys.txt}" \
    sops --decrypt "$secret_file" >/dev/null; then
    cp -p "$backup_file" "$secret_file"
    echo "Secret edit failed round-trip validation; restored the original file." >&2
    exit 1
  fi
fi
