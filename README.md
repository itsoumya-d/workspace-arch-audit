# workspace-arch-audit

After this, platform engineers can validate declarative remote developer and AI agent workspace topologies across AWS, GCP, Azure, and Kubernetes with one deterministic offline command (`python3 -m env_audit audit manifest.json`) before cloud provisioning starts.

## Why it exists

Self-hosted developer workspace and autonomous agent platforms fail enterprise onboarding when infrastructure manifests bundle single-node PostgreSQL databases, run older engine versions (`< 13`), skip wildcard TLS/DNS ingress, leave agent egress ungoverned without a firewall boundary, or omit provisioner sandboxing. `workspace-arch-audit` turns deployment architecture checks into versioned rule packs locked to official cloud documentation (`sources.lock.json`) and exits non-zero in CI when blockers exist.

## Benchmark & verification

Measured via `python3 -m env_audit benchmark` and `python3 -m unittest discover -s tests -v`:

| Metric | Before (no preflight check) | After (`workspace-arch-audit`) |
| --- | --- | --- |
| Judged misconfigurations caught (`benchmarks/cases.json`) | `0/6` (`0.00` recall) | **`6/6` (`1.00` recall)** |
| Unit & CLI exit-code suite | `0` tests | **`7/7` passing (`0.105s`)** |
| Commands from clean clone to first result | Manual multi-console checklist | **`1` (`python3 -m env_audit benchmark`)** |

## Quick start (zero third-party dependencies, Python 3.12+)

```bash
git clone https://github.com/itsoumya-d/workspace-arch-audit.git
cd workspace-arch-audit

# Run full unit & CLI test suite
python3 -m unittest discover -s tests -v

# Run the judged 6-case misconfiguration benchmark
python3 -m env_audit benchmark
```

Audit a manifest programmatically:

```python
from env_audit import audit_manifest

report = audit_manifest({
    "deployment_name": "prod-cluster",
    "target": "aws",
    "control_plane": {"replicas": 2, "tls_enabled": True, "wildcard_dns": True},
    "database": {"mode": "external_managed", "engine_version": 15, "iam_auth": True},
    "provisioner": {"isolated_daemons": 2, "sandboxed": True},
    "ai_governance": {"agent_firewall_enabled": True},
})
print(report.ready, report.risk_score, report.blocker_count)
```

Exit codes for CI pipelines (`python3 -m env_audit audit <file.json>`):
- `0`: deployment topology passed with zero blockers
- `1`: one or more `blocker` findings triggered
- `2`: missing, empty, or malformed manifest / unsupported target pack

## Covered cloud target packs

Rules live purely as data under `packs/<target>/rules.json`, each linking to its official vendor documentation in [`sources.lock.json`](./sources.lock.json):

| Target | Pack File | Key Checks Covered | Rules As Of |
| --- | --- | --- | --- |
| AWS | [`packs/aws/rules.json`](./packs/aws/rules.json) | Multi-AZ RDS external PostgreSQL, PG `>=13`, IAM DB auth, TLS ingress, VPC/egress firewall, provisioner sandboxing | 2026-12-20 |
| GCP | [`packs/gcp/rules.json`](./packs/gcp/rules.json) | Cloud SQL HA PostgreSQL, PG `>=13`, Workload Identity IAM DB auth, Managed Certs TLS, VPC Service Controls egress, gVisor provisioner | 2026-12-20 |
| Azure | [`packs/azure/rules.json`](./packs/azure/rules.json) | PostgreSQL Flexible Server HA, PG `>=13`, Entra Managed Identity DB auth, App Gateway Key Vault TLS, UDR Azure Firewall egress, AKS sandboxing | 2026-12-20 |
| Kubernetes | [`packs/kubernetes/rules.json`](./packs/kubernetes/rules.json) | External HA DB, PG `>=13`, wildcard DNS (`*.dev`), Ingress TLS, default-deny egress `NetworkPolicy`, external provisioner daemons | 2026-12-20 |

## How rules stay current & human approval loop

When onboarding engagements expose a new failure pattern or a pinned documentation source in `sources.lock.json` changes, maintainers add a failing fixture case to `benchmarks/cases.json` and an explicit, human-reviewed rule under `packs/<target>/rules.json` — rules are never auto-mutated at runtime.

## Stack & operational limits

- **Stack:** Pure Python 3.12 standard library (`json`, `dataclasses`, `argparse`, `unittest`) so pre-sales and CI environments run in `<0.15s` without virtualenvs or third-party packages.
- **Limits:** Evaluates static JSON deployment manifests offline rather than invoking `terraform plan`, AWS/GCP/Azure cloud APIs, or live Kubernetes `kubectl` cluster probes, and does not cover air-gapped container registry mirroring rules yet.
