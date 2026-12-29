# ch58 Secure Production Deployment Pipeline

A release pipeline for an agent service in a healthcare claims platform (synthetic). It records a
build with its image digest and a redacted log, scans the packages against a synthetic advisory table,
runs policy and contract checks, stops at a security approval gate, deploys blue/green to the idle
slot, and rolls back in one step. No model is in the release path.

## Architecture and flow diagrams

Components ([full diagram](docs/architecture.md)):

```mermaid
flowchart LR
    API["app/main.py FastAPI"] --> Pipe["app/agent.py ReleasePipeline"]
    MCP["app/mcp_server.py FastMCP"] --> Pipe
    Pipe --> Tools["app/tools.py checks, approval, deploy"]
    Tools --> Store["app/store.py"]
```

Request flow for one release run ([full diagram](docs/request-flow.md)):

```mermaid
sequenceDiagram
    participant Caller
    participant API
    participant Pipe
    participant Store
    Caller->>API: POST /v1/releases
    API->>Pipe: run
    Pipe->>Store: scan, checks, approval gate, deploy
    Pipe-->>API: release record
    API-->>Caller: 200 ReleaseOut
```

Agent (release pipeline) states ([full diagram](docs/agentic-flow.md)):

```mermaid
stateDiagram-v2
    [*] --> scan
    scan --> blocked : blocking finding
    scan --> checks : no blocking finding
    checks --> failed_checks : a check fails
    checks --> approval : all checks pass
    approval --> awaiting_approval : no approver recorded
    approval --> deploy : approver recorded
    awaiting_approval --> scan : run again after approval
```

MCP tool invocations and role checks ([full diagram](docs/mcp-agent-invocations.md)):

```mermaid
sequenceDiagram
    participant Client as "MCP client"
    participant MCP as "app/mcp_server.py"
    participant Tools as "app/tools.py"
    Client->>MCP: release.approve
    MCP->>Tools: approve_release
    Tools->>Tools: require security_reviewer and refuse the run_by user
```

## Architecture

```
POST /v1/builds      -> build record: digest, manifest, test report, log with secrets redacted
POST /v1/releases    -> LangGraph pipeline (app/agent.py):
    scan --(high or critical finding)--> blocked
         --> policy + contract checks --(any failure)--> failed_checks
         --> approval gate --(no approver recorded)--> awaiting_approval
         --> deploy to idle slot --(health probe fails)--> deploy_failed | switch traffic --> deployed
POST /v1/releases/{id}/approval -> security reviewer only; the release engineer cannot approve their own run
POST /v1/rollbacks   -> switch the live slot back to the previous one; timed against the 5 minute budget
```

| File | Role |
|---|---|
| `app/agent.py` | `ReleasePipeline`: the LangGraph workflow with the gates |
| `app/tools.py` | Build record, redaction, policy and contract checks, scanner and secret interfaces, approval, blue/green, rollback |
| `app/llm.py` | Optional summariser for the release note only; it never decides a release |
| `app/store.py` | `MemoryStore` (tests) and `PostgresStore` (compose) |
| `app/seed.py` | Synthetic staff, the production environment (blue live at 1.2.2), synthetic advisories |
| `app/main.py` | FastAPI routes, error envelope `{code, message}`, Swagger at `/docs` |
| `app/mcp_server.py` | FastMCP server with the same tool functions |

Roles (from the store, via `X-Principal-Id`): `release_engineer` (builds, runs releases), `security_reviewer`
(approves), `on_call` (rolls back; release engineers may too). Unknown principals are refused.

Checks run on each release: image pinned by digest, no wildcard IAM, encryption at rest, no public
ingress (0.0.0.0/0), health endpoint `/health/live`, semantic version, no secret in the manifest; contract
checks need passing unit tests (no failures, at least one test) and a passing contract run, and at least one contract path.

Scanner: `OfflineScanner` checks packages against a synthetic advisory table (`SYN-2026-*` ids, not real
CVEs). `InspectorScanner` (Amazon Inspector) and `SecretsManagerProvider` (AWS Secrets Manager) sit behind
the same interfaces and are not exercised.

## Endpoints

Swagger UI: `http://localhost:19058/docs`. OpenAPI: `/openapi.json` (10 paths).

| Method | Path | Role | Purpose |
|---|---|---|---|
| GET | `/health/live` | none | Liveness |
| GET | `/health/ready` | none | Readiness |
| GET | `/v1/me` | any | Caller and role |
| POST | `/v1/builds` | release engineer | Record a build (201) |
| GET | `/v1/builds/{build_id}` | any | One build with its redacted log |
| POST | `/v1/releases` | release engineer | Run the pipeline for a build |
| GET | `/v1/releases` | any | All releases |
| GET | `/v1/releases/{release_id}` | any | One release with findings, checks and approver |
| POST | `/v1/releases/{release_id}/approval` | security reviewer | Approve a release awaiting approval |
| POST | `/v1/rollbacks` | on-call or release engineer | Roll back one step |
| GET | `/v1/environments/prod` | any | Which slot is live |

## MCP tools

| Tool | Arguments | Role |
|---|---|---|
| `build.record` | `principal_id`, `commit`, `manifest`, `test_report` | release engineer |
| `release.run` | `principal_id`, `build_id` | release engineer |
| `release.approve` | `principal_id`, `release_id`, `note` | security reviewer |
| `rollback.run` | `principal_id` | on-call or release engineer |
| `environment.status` | `principal_id` | any |

## Run with Docker Compose

```
docker compose up --build
curl http://localhost:19058/health/live
curl -H "X-Principal-Id: OC-001" http://localhost:19058/v1/environments/prod
```

Ports: API `19058`, Postgres `25058` (pgvector image, local demo password only).

## Tests

```
pytest -q tests/unit --cov=app --cov-report=term
```

Measured: **41 tests passed**, total line coverage **93%** of `app/`. The PostgresStore class, the Bedrock
summariser, the Inspector scanner and the Secrets Manager provider are excluded with `# pragma: no cover`.

Acceptance criteria as tests: `test_high_severity_finding_blocks_the_pipeline`, `test_no_secret_appears_in_build_logs`,
`test_rollback_completes_within_the_five_minute_budget` (timed with an injected clock, not a live rollback),
`test_release_records_the_approver_and_deploys`. Safety rules: only a security reviewer approves, the person
who ran a release cannot approve it, deploy happens only after the approval gate, a failed health probe keeps the
live slot, wildcard IAM / public ingress / unencrypted / unpinned / secret-bearing manifests fail checks, and
the rollback role check holds.

Verified in Docker Compose (this project): `GET /health/live` returned `{"status":"ok"}` (200);
`GET /v1/environments/prod` showed blue live at 1.2.2 (200); `POST /v1/builds` returned a digest and a log
with the secret redacted (201); `POST /v1/releases` stopped at `awaiting_approval` (200); approval by the
release engineer returned 403; approval by the security reviewer recorded the approver (200); the second run
returned `deployed` with the approver recorded (200); `POST /v1/rollbacks` switched back to blue within budget
(200, 0.002 s); `/openapi.json` listed 10 paths.

## Not exercised

- AWS CodePipeline, CodeBuild, ECR, Amazon Inspector, CloudFormation/CDK and Secrets Manager are not called.
  The scanner, the secret source and the deploy target are offline stand-ins behind interfaces. Blue/green is
  a record switch in the store, not a real load balancer or ECS deployment.
- Amazon Inspector image findings are not read; the advisory table is synthetic.
- "Rollback completes in under 5 minutes": measured for the in-process switch only, not for a live rollback
  in an AWS account.
- No runtime threat detection and no infrastructure as code.
- No production readiness is claimed from these tests.
