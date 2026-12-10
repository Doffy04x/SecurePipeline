# Reporting a vulnerability

Use GitHub private vulnerability reporting when enabled or contact the maintainer privately. Include affected versions, impact, and enough detail to reproduce safely. Remove credentials and customer data before sharing evidence.

## Threat model

Pull-request contents and scanner records cross separate trust boundaries. Pull-request jobs receive a read-only token, and checkout credentials are not persisted. Report rendering escapes all finding identifiers, and public artifacts exclude raw scanner payloads. Runtime defaults include a nonroot identity, a read-only filesystem, a restrictive CSP, and no outbound connections from Kubernetes workloads when the cluster's CNI enforces the supplied policy.

Residual risks include compromised scanner images, mutable image tags, scanner coverage gaps, stale advisory databases, and users deploying an image manually outside the CI gate.

The multi-stage container build installs Python packages in a Chainguard builder and copies only the application and its runtime dependencies into a minimal Wolfi Python image. Both base images are pinned by digest. The final image omits the builder shell and package manager.
