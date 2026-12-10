#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$root"
mkdir -p reports
rm -f reports/{semgrep,gitleaks,dependencies,image,zap}.json reports/sbom.cdx.json

docker run --rm -v "$root:/src:ro" -w /src semgrep/semgrep:1.188.0 \
  semgrep scan --metrics=off --config semgrep.yml --exclude fixtures --json app.py gate.py > reports/semgrep.json

# Findings exit successfully here so policy can evaluate them. A tool error still
# interrupts collection. Never publish raw files that might contain source data.
docker run --rm -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0=/src \
  -v "$root:/src:ro" -v "$root/reports:/reports" zricethezav/gitleaks:v8.30.1 \
  git /src --redact=100 --exit-code 0 --report-format json --report-path /reports/gitleaks.json

docker run --rm -v "$root/requirements.txt:/src/requirements.txt:ro" aquasec/trivy:0.77.0 \
  fs --scanners vuln --format json /src > reports/dependencies.json
docker image save securepipeline:candidate -o reports/candidate.tar
trap 'rm -f reports/candidate.tar' EXIT
docker run --rm -v "$root/reports:/reports:ro" aquasec/trivy:0.77.0 \
  image --input /reports/candidate.tar --format json > reports/image.json
docker run --rm -v "$root/reports:/reports:ro" aquasec/trivy:0.77.0 \
  image --input /reports/candidate.tar --format cyclonedx > reports/sbom.cdx.json

# Run ZAP passive checks against this workflow's own app on an internal network.
docker pull ghcr.io/zaproxy/zaproxy:stable
network="securepipeline-$RANDOM-$RANDOM"
container="$network-app"
docker network create --internal "$network" >/dev/null
trap 'docker rm -f "$container" >/dev/null 2>&1 || true; docker network rm "$network" >/dev/null 2>&1 || true; rm -f reports/candidate.tar' EXIT
docker run --detach --network "$network" --network-alias dashboard --name "$container" \
  --read-only --cap-drop ALL --security-opt no-new-privileges securepipeline:candidate >/dev/null
for attempt in {1..15}; do
  if docker exec "$container" /usr/bin/python3 -c "from urllib.request import urlopen; urlopen('http://127.0.0.1:8000/healthz', timeout=2).close()"; then
    break
  fi
  if [[ "$attempt" == 15 ]]; then exit 1; fi
  sleep 1
done
mkdir -p reports/zap-work
cp zap.yaml reports/zap-work/plan.yaml
docker run --rm --user "$(id -u):$(id -g)" -e HOME=/zap/wrk \
  --network "$network" -v "$root/reports/zap-work:/zap/wrk:rw" ghcr.io/zaproxy/zaproxy:stable \
  zap.sh -cmd -dir /zap/wrk -autorun /zap/wrk/plan.yaml
cp reports/zap-work/zap.json reports/zap.json

