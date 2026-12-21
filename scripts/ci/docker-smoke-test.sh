#!/usr/bin/env bash
# Container smoke test for the backend image.
#
# Checks, in order:
#   1. The image builds.
#   2. The image runs as a non-root user and its config carries no credentials.
#   3. No secrets, local environments, caches or tests are in the image.
#   4. The container starts without any configuration and /health answers.
#   5. Every process in the running container is non-root, and running it wrote no caches.
#
# Usage (from the repository root):
#   scripts/ci/docker-smoke-test.sh                    # build and check
#   scripts/ci/docker-smoke-test.sh --plant-canaries   # CI only: first create fake secrets and
#                                                      # caches in backend/ to prove they are
#                                                      # kept out of the image
#
# --plant-canaries refuses to run if any canary path already exists, so a developer's real
# backend/.env is never overwritten. It removes only the files it created.
set -euo pipefail

IMAGE="argos-api:smoke"
CONTAINER="argos-smoke-$$"
PORT="${SMOKE_PORT:-18000}"
CANARY="ARGOS_SMOKE_CANARY_7f3a9c"
BACKEND="backend"
PLANT=false
[[ "${1:-}" == "--plant-canaries" ]] && PLANT=true

CANARY_FILES=(.env .env.local .env.production)
CANARY_DIRS=(.venv venv __pycache__ .pytest_cache .mypy_cache .ruff_cache htmlcov)
CANARY_EXTRA=(.coverage)
# Nested inside workspace sources the Dockerfile copies; directories are created if missing.
NESTED_CANARIES=(
  packages/argos-core/src/argos_core/.env
  services/api/src/argos_api/__pycache__/smoke_canary.cpython-313.pyc
  services/ingestion/src/argos_ingestion/tests/smoke_canary.txt
)
created=()

fail() { echo "SMOKE FAIL: $*" >&2; exit 1; }
pass() { echo "ok - $*"; }

cleanup() {
  docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
  for path in "${created[@]+"${created[@]}"}"; do rm -rf "$BACKEND/$path"; done
}
trap cleanup EXIT

[[ -f "$BACKEND/Dockerfile" ]] || fail "run from the repository root"

if $PLANT; then
  for path in "${CANARY_FILES[@]}" "${CANARY_DIRS[@]}" "${CANARY_EXTRA[@]}" "${NESTED_CANARIES[@]}"; do
    [[ -e "$BACKEND/$path" ]] && fail "--plant-canaries: $BACKEND/$path already exists; refusing to touch it"
  done
  for path in "${CANARY_FILES[@]}"; do
    printf 'OPENAI_API_KEY=sk-%s\n' "$CANARY" > "$BACKEND/$path"; created+=("$path")
  done
  for path in "${CANARY_DIRS[@]}"; do
    mkdir -p "$BACKEND/$path"; printf '%s\n' "$CANARY" > "$BACKEND/$path/canary.txt"; created+=("$path")
  done
  for path in "${CANARY_EXTRA[@]}"; do
    printf '%s\n' "$CANARY" > "$BACKEND/$path"; created+=("$path")
  done
  for path in "${NESTED_CANARIES[@]}"; do
    mkdir -p "$(dirname "$BACKEND/$path")"
    printf 'OPENAI_API_KEY=sk-%s\n' "$CANARY" > "$BACKEND/$path"; created+=("$path")
  done
  pass "planted canary secrets and caches in $BACKEND/"
fi

# 1. Build
docker build --quiet -t "$IMAGE" "$BACKEND" >/dev/null
pass "image builds"

# 2. Image configuration
user="$(docker image inspect --format '{{.Config.User}}' "$IMAGE")"
[[ -n "$user" && "$user" != "root" && "$user" != "0" ]] || fail "image user is '${user:-<unset>}'"
pass "image user is '$user'"

if docker image inspect --format '{{json .Config.Env}}' "$IMAGE" | grep -Eq 'OPENAI_API_KEY|_SECRET|_TOKEN'; then
  fail "image environment contains credential variables"
fi
pass "image environment has no credential variables"

# 3. Image filesystem (inspected as root so nothing is hidden by permissions)
docker run --rm --user 0 --entrypoint sh -e CANARY="$CANARY" "$IMAGE" -c '
  set -eu
  bad=""
  for p in .env .env.local .env.production .env.example .venv venv tests .pytest_cache \
           .mypy_cache .ruff_cache .coverage htmlcov .git Dockerfile; do
    [ -e "/app/$p" ] && bad="$bad /app/$p"
  done
  found_tests="$(find /app /opt/venv -type d -name tests -path "*argos*" | head -n 5)"
  [ -n "$found_tests" ] && bad="$bad $found_tests"
  found_cache="$(find /app -name __pycache__ -o -name "*.pyc" | head -n 5)"
  [ -n "$found_cache" ] && bad="$bad $found_cache"
  env_files="$(find / -xdev \( -name ".env" -o -name ".env.*" \) -not -path "/proc/*" 2>/dev/null | head -n 5)"
  [ -n "$env_files" ] && bad="$bad $env_files"
  if grep -rIl "$CANARY" /app /opt /home /root /tmp 2>/dev/null | head -n 5 | grep -q .; then
    bad="$bad canary-content"
  fi
  if [ -n "$bad" ]; then echo "unexpected in image:$bad"; exit 1; fi
' || fail "image contains secrets, environments, caches or tests"
pass "image contains no secrets, local environments, caches or tests"

# 4. Startup with no configuration, and /health
docker run -d --name "$CONTAINER" -p "127.0.0.1:$PORT:8000" "$IMAGE" >/dev/null
health=""
for _ in $(seq 1 30); do
  if health="$(curl -fsS "http://127.0.0.1:$PORT/health" 2>/dev/null)"; then break; fi
  sleep 1
done
if [[ -z "$health" ]]; then
  docker logs "$CONTAINER" >&2 || true
  fail "/health did not answer within 30s"
fi
[[ "$(docker inspect --format '{{.State.Running}}' "$CONTAINER")" == "true" ]] || fail "container exited"
echo "$health" | grep -q '"status":"healthy"' || fail "unexpected /health body: $health"
pass "container starts without configuration; /health -> $health"

# 4b. The Phase 1 pipeline works in the image: bundled scenarios load, the simulation runs, and
# /analyze answers deterministically with no API key.
sim="$(curl -fsS -X POST -H 'Content-Type: application/json' \
  -d '{"scenario_id":"brute_force_c2","seed":7}' "http://127.0.0.1:$PORT/api/simulations")" \
  || fail "POST /api/simulations failed"
echo "$sim" | grep -q '"event_count":300' || fail "unexpected simulation result: $sim"
echo "$sim" | grep -q '"generation_id":"[0-9a-f]\{32\}"' || fail "simulation has no generation_id"
curl -fsS "http://127.0.0.1:$PORT/api/incidents" | grep -q '"verdict":"malicious"' \
  || fail "the simulated attack was not assessed as malicious"
pass "scenario simulation and investigation run in the image"
analyze="$(curl -fsS -X POST -H 'Content-Type: application/json' \
  -d '{"logs":"2026-06-28 02:21:09 LOGIN_SUCCESS user=admin ip=185.220.101.45"}' \
  "http://127.0.0.1:$PORT/analyze")" || fail "POST /analyze failed without an API key"
echo "$analyze" | grep -q '"narrative_source":"template"' || fail "unexpected /analyze body"
pass "/analyze works without an API key"

# 5. Runtime: no process runs as root, and running wrote no caches into /app
root_procs="$(docker exec "$CONTAINER" sh -c '
  for s in /proc/[0-9]*/status; do
    uid="$(awk "/^Uid:/{print \$2}" "$s" 2>/dev/null)"
    [ "$uid" = "0" ] && echo "$s"
  done; true')"
[[ -z "$root_procs" ]] || fail "processes running as root: $root_procs"
pass "no container process runs as root (uid $(docker exec "$CONTAINER" id -u))"

if [[ -n "$(docker exec "$CONTAINER" find /app -name __pycache__ -o -name '*.pyc')" ]]; then
  fail "the running app wrote bytecode caches into /app"
fi
pass "no caches written to /app at runtime"

echo "Docker smoke test passed."
