# Multi-Cloud Incident Response Containment Bot (Go)

An automated SOAR security containment service written in **Go** (`net/http`, goroutines/channels, `aws-sdk-go-v2`, and GCP IAM/Compute REST APIs). Processes incoming security alerts concurrently through blast-radius safety guardrails before isolating compromised **AWS** and **GCP** identities and compute instances.

## Architecture & Security Controls

* **Cloud-Agnostic `CloudProvider` Interface:** Abstracts containment playbooks behind a single Go interface implemented by both `AWSProvider` and `GCPProvider`.
* **Concurrent Worker Pool & Audit Trail:** Buffers alerts through a Go channel (`jobsCh`) processed by worker goroutines while maintaining a thread-safe (`sync.RWMutex`) incident ledger.
* **Safety & Blast-Radius Guardrails:**
  * **Protected Allowlist & Tag/Label Checks:** Blocks automated actions against critical assets (`break-glass-admin`, `terraform-admin@prod.iam.gserviceaccount.com`), AWS instances tagged `ir:protected=true`, and GCP VMs labeled `ir-protected=true`.
  * **Per-Minute Rate Limiter:** Trips `BLOCKED_BY_RATE_LIMIT` when containment actions exceed the safety threshold (`5/min`), preventing runaway false-positive outages.
  * **Dry-Run Mode:** Supports `dry_run: true` simulation without mutating cloud resources.
* **AWS Playbooks (`aws-sdk-go-v2`):** Disables active IAM access keys (`Inactive`) + attaches an inline `DenyAll` policy (`IR-Quarantine-DenyAll`), and moves compromised EC2 instances exclusively into `ir-quarantine-sg` with all outbound egress rules revoked.
* **GCP Playbooks (IAM + Compute v1):** Disables active `USER_MANAGED` Service Account keys via `:disable`, ensures a priority-100 `EGRESS` `DENY all` VPC firewall rule (`ir-quarantine-deny-egress`), and updates Compute VM network tags (`setTags` with optimistic `fingerprint` locking) to `["ir-quarantined"]`.

## API Endpoints

* `GET /health` — Service health, enabled clouds (`aws`, `gcp`), and incident count
* `GET /guardrails` — Current protected allowlist and rate-limiter status
* `GET /incidents` — Immutable audit log of contained and guardrail-blocked alerts
* `POST /alerts` — Submits an incident alert (`cloud`, `playbook`, `target`, `reason`, `dry_run`)

## Project Files

* `main.go` — Go HTTP server, worker pool, guardrails, `CloudProvider` interface, and `AWSProvider`
* `gcp_provider.go` — `GCPProvider` for Service Account key revocation and GCE firewall/tag isolation
* `main_test.go` — Multi-cloud test suite verified against live Moto AWS (`127.0.0.1:5000`) and a local GCP REST test server
* `Dockerfile` — Multi-stage build deploying a static binary into Google Distroless (`gcr.io/distroless/static-debian12:nonroot`)

## Local Verification

1. Start local AWS emulation (Moto):

    podman run -d --name moto-ir -p 127.0.0.1:5000:5000 docker.io/motoserver/moto:latest

2. Run the multi-cloud Go test suite:

    AWS_ENDPOINT_URL=http://127.0.0.1:5000 go test -v ./...

Verified output:

    [TEST 1] Protected allowlist blocked aws/break-glass-admin -> BLOCKED_BY_GUARDRAIL
    [TEST 1] Protected allowlist blocked gcp/terraform-admin@prod.iam.gserviceaccount.com -> BLOCKED_BY_GUARDRAIL
    [TEST 2] Blast-radius rate limiter tripped on 3rd action/min
    [TEST 3] AWS IAM contained dev-ci-bot-1796656340924848615 -> key AKIARZPUZDIKFVUVFILD Inactive + DenyAll attached
    [TEST 4] AWS EC2 i-afd0b5ccb16e07052 quarantined into zero-egress ir-quarantine-sg
    [TEST 5] AWS protected EC2 i-3ae3de15733af835e untouched -> BLOCKED_BY_GUARDRAIL
    [TEST 6a] GCP Service Account key-999 disabled via :disable
    [TEST 6b] GCP VM gce-web-01 quarantined -> firewall=ir-quarantine-deny-egress tags=[ir-quarantined]
    [TEST 6c] GCP protected VM gce-db-primary untouched -> BLOCKED_BY_GUARDRAIL
    PASS
