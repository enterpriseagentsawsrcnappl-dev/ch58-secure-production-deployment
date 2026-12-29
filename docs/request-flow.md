# Request flow: release run

This sequence follows one `POST /v1/releases` request from the release engineer through the API, the LangGraph pipeline, the tools and the store, back to the response. The pipeline stops early at a blocking scan finding, a failed check or a missing approver, and the release record is written in every case. The same flow runs through the `release.run` MCP tool.

```mermaid
sequenceDiagram
    participant Caller as Release engineer
    participant API as "app/main.py"
    participant Pipe as "app/agent.py ReleasePipeline"
    participant Tools as "app/tools.py"
    participant Store as "app/store.py"
    participant Summ as "app/llm.py"
    Caller->>API: POST /v1/releases with build_id
    API->>Pipe: run(principal, build_id)
    Pipe->>Tools: require_role release_engineer
    Pipe->>Tools: get_build(build_id)
    Pipe->>Store: put release status running
    Pipe->>Tools: scan_build with scanner
    alt blocking finding
        Pipe->>Store: release status blocked
    else no blocking finding
        Pipe->>Tools: policy_checks and contract_checks
        alt any check fails
            Pipe->>Store: release status failed_checks
        else all checks pass
            alt no approver recorded
                Pipe->>Store: release status awaiting_approval
            else approver recorded
                Pipe->>Tools: deploy_to_inactive
                Pipe->>Store: release status deployed or deploy_failed
            end
        end
    end
    Pipe->>Summ: release_note(release)
    Pipe->>Store: put release with trace and note
    Pipe-->>API: release record
    API-->>Caller: 200 ReleaseOut
```
