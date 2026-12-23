# Identify the Athena files behind a vocabulary load or a Usagi index build.
# The seed Job and the Usagi index Job both use this function, so equal values
# mean both read identical files. Vocabulary content is never copied or printed.
vocab_fingerprint() {
  local dir="$1" name sum
  for name in CONCEPT.csv CONCEPT_ANCESTOR.csv CONCEPT_RELATIONSHIP.csv CONCEPT_SYNONYM.csv VOCABULARY.csv; do
    if [ -f "${dir}/${name}" ]; then
      sum="$(sha256sum < "${dir}/${name}")" || return 1
      printf '%s  %s\n' "${sum%% *}" "$name"
    else
      printf 'missing  %s\n' "$name"
    fi
  done | sha256sum | cut -d' ' -f1
}
