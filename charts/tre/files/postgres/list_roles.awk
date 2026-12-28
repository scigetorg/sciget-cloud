# Prints a regular expression for the names of the roles in session_roles, for Postgres, awk and bash. Prints none,
# and fails, unless the last line is there and has their number: one that is empty or cut would match others too.
/^tre_[a-z]+_ / { roles = roles (count++ ? "|" : "") $1 }
{ last = $0 }
END {
  if (!count || last != "# These are " count " prefixes.") exit 1
  print "^(" roles ")"
}
