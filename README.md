# SecurePipeline

A DevSecOps portfolio project that collects defensive scanner results, evaluates an explicit release policy, and presents the outcome in a FastAPI dashboard and standalone HTML report.

![Running SecurePipeline dashboard displaying a blocked gate with synthetic scanner data](docs/dashboard.png)

```mermaid
flowchart LR
    A[Source and dependency manifest] --> B[Semgrep and Gitleaks]
    A --> C[Docker build]
    C --> D[Trivy and CycloneDX]
    C --> E[Local ZAP passive checks]
    B --> F[Release policy]
    D --> F
    E --> F
    F --> G[HTML and JSON reports]
    F -->|Pass on main| H[Isolated Kind deployment]
```

## Run locally

From the repository root in WSL2 with Docker Desktop integration, or from a Bash shell with access to Docker:

```bash
python -m pip install -r requirements.txt httpx==0.28.1
python -m unittest discover -s tests -v
docker build -t securepipeline:candidate .
bash scan.sh
python gate.py
docker compose up --build
```

Open http://localhost:8000. The HTML and JSON reports appear under `reports/`. Review scanner errors before evaluating results. If the gate returns exit code 1, treat the candidate as blocked. The Compose command serves the dashboard for local inspection.

## Release gate

`policy.json` sets maximum finding counts by severity. Missing or malformed required reports block deployment. The five report sources are Semgrep, Gitleaks, Trivy dependency, Trivy image and ZAP passive checks. ZAP makes requests to two fixed pages inside a Docker network without external routing. Raw reports stay local. The CI artifact contains the consolidated report, JSON summary and CycloneDX SBOM. Counts are scanner observations and may include overlapping findings.

The workflow runs a local Kind rollout on successful pushes to main. It does not publish an image or target remote infrastructure. For manual verification on a machine with Kind and kubectl:

```bash
python gate.py && kind create cluster && kind load docker-image securepipeline:candidate && kubectl apply -f k8s/local.yaml
kubectl -n securepipeline create configmap security-report --from-file=security.html=reports/security.html
kubectl -n securepipeline rollout status deployment/dashboard
kubectl -n securepipeline port-forward service/dashboard 8080:8000
```

The deployment mounts the report read-only from the ConfigMap. Kind's default networking may not enforce NetworkPolicy. Use a policy-capable CNI when verifying ingress and egress isolation.

## Demonstration and troubleshooting

Run `python demo_gate.py` for a synthetic blocked-to-passed case that checks the real CLI exit codes and writes two HTML reports under `reports/demo/`. The static rule fixture under `fixtures/` contains a TLS verification misconfiguration. Scan that file explicitly with `semgrep scan --config semgrep.yml fixtures/tls_check.py`, then repeat with the insecure argument removed in a temporary copy. The application never imports the fixture.

If an image cannot be pulled, confirm registry access and Docker Desktop status. If the dashboard has no report, check the bind mount and run the gate. If any scanner stops, fix the collection error and rerun from an empty report set. If Kind reports `ErrImageNeverPull`, load `securepipeline:candidate` into that cluster before applying the deployment.

See [SECURITY.md](SECURITY.md) for the threat model.

