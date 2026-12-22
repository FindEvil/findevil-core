# AWS prod uses Terraform, ECR, and image deploys; Pilot stays on the VM

Find Evil **Forensics (Enterprise)** production runs on a dedicated **AWS** account
(private VPC, Graviton hosts, Tailscale access). **Pilot** on the existing Oracle ARM VM
keeps the release model in [ADR 0001](0001-pilot-release-pipeline.md): git checkout on the
box, Compose build on the host, manual **Deploy to Pilot** — no Terraform, no container
registry, and no change to Pilot CI in that ADR.

## Decision

- **AWS prod only:** Infrastructure as code lives under `infra/` (Terraform). GitHub Actions
  uses **OIDC** (one-click CloudFormation bootstrap under `infra/bootstrap/`) — no long-lived
  AWS keys in the repo. `terraform plan` runs on infra pull requests; `terraform apply`
  requires the **`aws-prod-apply`** GitHub Environment with Ryan as required reviewer.
- **Enterprise images:** Forensics **linux/arm64** images publish to **AWS ECR** via GitHub
  OIDC (Enterprise release workflow), recorded by immutable digest. Prod deploy workflows pull
  by digest using the EC2 instance role — not static GitHub tokens on hosts.
- **Core / Pilot boundary:** `infra/**`, Terraform, deploy automation, and enterprise-only
  modules are stripped from Find Evil **Core** exports (`export/core-denylist.txt`).
  Core keeps local Compose dev paths that do not describe AWS prod.

## Consequences

- Two release planes coexist: Pilot (ADR 0001) and AWS Forensics prod (this ADR). Docs and
  workflows must say which plane they target.
- Builders add AWS footprint resources in later Terraform tickets; nothing applies without
  Ryan's explicit approval gates.
- ECR and Terraform are **Enterprise / private repository** concerns; they are not prerequisites
  for publishing Find Evil Core.

## Related

- Parent program: GitHub issue #659 (AWS Forensics prod)
- Edition split: GitHub issue #678 (Core / Forensics boundary)