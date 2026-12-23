#!/usr/bin/env bash
# Runs the Python and TypeScript agent API clients against a real daemon:
# builds owlid, registers a test agent in a throwaway Owlid folder, loads
# the invoice-bot demo's business rules, and serves the agent API on
# loopback. The agent key lives only in this script's environment.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
work="${OWLID_SDK_WORK:-$(mktemp -d)}"
mkdir -p "$work/home"
port="${OWLID_SDK_PORT:-7349}"
exe="$work/owlid"
[ "${OS:-}" = "Windows_NT" ] && exe="$exe.exe"

(cd "$root" && go build -o "$exe" ./cmd/owlid)
export OWLID_HOME="$work/home" OWLID_NO_DESKTOP=1 OWLID_BIN="$exe"
printf 'ui_port: -1\nbackup: { enabled: false }\nagent_api:\n  addr: 127.0.0.1:%s\n' "$port" > "$OWLID_HOME/config.yaml"
cp "$root/examples/invoice-bot/policy.yaml" "$OWLID_HOME/policy.yaml"

OWLID_AGENT_KEY="$("$exe" agents add sdk-bot --owner maria --process accounts-payable | grep -o 'owlid_agent_[A-Za-z0-9_-]*')"
export OWLID_AGENT_KEY OWLID_URL="http://127.0.0.1:$port"

"$exe" daemon --log "$work/daemon.log" &
daemon=$!
trap 'kill $daemon 2>/dev/null || true' EXIT
for _ in $(seq 1 50); do
  curl -s -o /dev/null "$OWLID_URL/v1/whoami" && break
  sleep 0.2
done

echo "== python"
(cd "$root/sdk/python" && python -m unittest discover -s tests -v)
echo "== typescript"
(cd "$root/sdk/typescript" && node --test test/*.test.ts)
