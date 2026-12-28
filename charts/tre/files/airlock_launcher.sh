exec >/dev/null 2>&1 </dev/null
set -eu
printf %s "$TRE_CODE" > /tmp/code
hash=`sha256sum < /tmp/code`
PGOPTIONS= psql -X -q -v ON_ERROR_STOP=1 -c "SELECT airlock.start_run('$TRE_POD_UID', $TRE_GENERATION, '$TRE_ENTRYPOINT', '${hash%% *}')"
entrypoint=$TRE_ENTRYPOINT
unset TRE_CODE TRE_GENERATION TRE_ENTRYPOINT TRE_POD_UID
cd /out
case $entrypoint in
  psql) exec psql -X -v ON_ERROR_STOP=1 -f /tmp/code ;;
  python3) exec python3 /tmp/code ;;
esac
exit 1
