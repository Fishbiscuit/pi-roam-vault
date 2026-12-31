# No caller command strings. The process receives a closed operation and fixed argv.
source "$AI_VAULT_HOME/shell/ai-sandbox.zsh" || exit 1
if [[ "$1" != stop ]]; then cd "$ROAM_SOURCE" || exit 1; fi
case "$1" in
  copy) vault --name "$ROAM_VM" --copy --no-proxy /usr/bin/true || exit 1 ;;
  pull) vault-pull --name "$ROAM_VM" "$2" || exit 1 ;;
  stop) vault-stop "$ROAM_VM" || exit 1 ;;
  providers)
    vault --name "$ROAM_VM" --copy /usr/bin/python3 -I -B -c "$2" || exit 1 ;;
  run)
    service=()
    if [[ -n "$ROAM_SERVICE" ]]; then service=(--service "$ROAM_SERVICE"); fi
    vault --name "$ROAM_VM" --copy --no-proxy "${service[@]}" /usr/bin/python3 -I -B -c "$2" || exit 1 ;;
  *) exit 1 ;;
esac
