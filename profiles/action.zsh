# All arguments and ROAM_PROFILE_* fields come from the private Python companion.
source "$AI_VAULT_HOME/shell/ai-sandbox.zsh" || exit 1
operation="$1"
shift
typeset -a providers rules guest shared
if [[ "${ROAM_PROFILE_SHARED:-0}" == 1 ]]; then
  shared=(--shared)
fi
if [[ ${ROAM_PROFILE_AI:-0} != 1 ]]; then
  providers=(--no-proxy)
fi
for name in ${(s:,:)ROAM_PROFILE_SERVICES}; do
  rules+=(--service "$name")
done
if [[ -n "$ROAM_PROFILE_GITHUB" ]]; then
  rules+=(--github "$ROAM_PROFILE_GITHUB")
fi

case "$operation" in
  live-run|linux-copy-run|macos-run)
    vm="$1"
    shift
    guest=("$@")
    if [[ -n "$ROAM_PROFILE_GUARD" ]]; then
      guest=(/bin/bash -c "$ROAM_PROFILE_GUARD" _ "${ROAM_PROFILE_AI:-0}" "$ROAM_PROFILE_SCOPES" "$@")
    fi
    if [[ "$operation" == live-run ]]; then
      vault "${shared[@]}" --name "$vm" "${providers[@]}" "${rules[@]}" -- "${guest[@]}"
    elif [[ "$operation" == linux-copy-run ]]; then
      vault "${shared[@]}" --name "$vm" --copy "${providers[@]}" "${rules[@]}" -- "${guest[@]}"
    else
      vault --os macos --name "$vm" --copy "${providers[@]}" "${rules[@]}" -- "${guest[@]}"
    fi
    ;;
  live-stop|linux-copy-stop) vault-stop "$1" ;;
  live-repair|linux-copy-repair)
    [[ $# == 1 && "$1" =~ '^roam(opt|name|share)-[a-z0-9][a-z0-9-]{0,12}$' ]] || exit 1
    vault-repair "$1"
    ;;
  linux-copy-pull) vault-pull "${shared[@]}" --name "$1" "$2" ;;
  macos-stop) vault-stop --os macos "$1" ;;
  macos-pull) vault-pull --os macos --name "$1" "$2" ;;
  ephemeral-*)
    # Pinned upstream ai-tmp exposes built-in AI provider keys only.
    [[ ${#rules} == 0 ]] || exit 1
    # Apple's CLI resolves a cached reference first. A loopback-only name prevents
    # fallback to a public registry if another process removes the inspected image.
    function container() {
      [[ $# -ge 6 && "$1" == run && "$2" == --rm
         && "${argv[-3]}" == ai-ephemeral && "${argv[-2]}" == bash && "${argv[-1]}" == -s ]] || return 1
      argv[-3]="127.0.0.1:1/pi-roam/ai-ephemeral:local"
      "$ROAM_CONTAINER" "$@"
    }
    if [[ "$operation" == ephemeral-copy ]]; then
      ai-tmp --copy "${providers[@]}" shell -s
    elif [[ "$operation" == ephemeral-live ]]; then
      ai-tmp . "${providers[@]}" shell -s
    elif [[ "$operation" == ephemeral-empty ]]; then
      ai-tmp "${providers[@]}" shell -s
    else
      exit 1
    fi
    ;;
  *) exit 1 ;;
esac
