# Runs wholly inside the guest. It never prints a token.
set +x
providers="$1"
scopes="$2"
shift 2

require_proxy() {
  printf '%s\n' 'The requested AI Vault proxy capability is unavailable.' >&2
  exit 78
}

is_capability() {
  [[ "$1" =~ ^ai_cap_[a-f0-9]{48}$ ]]
}

has_endpoint() {
  case "$1" in
    http://*) return 0 ;;
    *) return 1 ;;
  esac
}

if [ "$providers" = 1 ]; then
  found=0
  for prefix in ANTHROPIC OPENAI GEMINI OPENROUTER OLLAMA; do
    key="$(printenv "${prefix}_API_KEY")"
    if [ "$prefix" = GEMINI ]; then
      endpoint="$(printenv GOOGLE_GENERATIVE_AI_BASE_URL)"
    else
      endpoint="$(printenv "${prefix}_BASE_URL")"
    fi
    if is_capability "$key" && has_endpoint "$endpoint"; then
      found=1
    fi
  done
  [ "$found" = 1 ] || require_proxy
fi

if [ -n "$scopes" ]; then
  is_capability "${AI_VAULT_TOKEN:-}" || require_proxy
  IFS=, read -r -a requested <<< "$scopes"
  for scope in "${requested[@]}"; do
    label="$(printf '%s' "$scope" | LC_ALL=C tr '[:lower:]-' '[:upper:]_')"
    endpoint="$(printenv "AI_VAULT_${label}_URL")"
    has_endpoint "$endpoint" || require_proxy
  done
fi

exec "$@"
