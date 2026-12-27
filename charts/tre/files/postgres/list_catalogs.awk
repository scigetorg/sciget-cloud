# Prints the OIDs in shared_catalogs, with a comma between two. Prints none, and fails, unless the last
# line is there and has their number: a list that was read in part must not pass for a shorter one.
/^[0-9]/ { oids = oids (count++ ? "," : "") $1 }
{ last = $0 }
END {
  if (last != "# These are " count " relations.") exit 1
  print oids
}
