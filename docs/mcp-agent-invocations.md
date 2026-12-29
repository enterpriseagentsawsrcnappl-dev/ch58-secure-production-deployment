# MCP tool invocations and checks

This sequence shows how an MCP client calls the FastMCP tools in `app/mcp_server.py` and where each role check and approval rule runs. Every tool receives `principal_id`, and the tool function in `app/tools.py` checks the role before it acts. The `release.approve` path refuses the person who ran the release, and the release pipeline only deploys after an approver is recorded.

```mermaid
sequenceDiagram
    participant Client as "MCP client"
    participant MCP as "app/mcp_server.py"
    participant Tools as "app/tools.py"
    participant Pipe as "app/agent.py"
    participant Store as "app/store.py"
    Client->>MCP: build.record principal_id commit manifest test_report
    MCP->>Tools: create_build
    Tools->>Tools: require_role release_engineer
    Tools->>Store: put build
    Client->>MCP: release.run principal_id build_id
    MCP->>Pipe: run
    Pipe->>Tools: require_role release_engineer
    Pipe->>Pipe: scan, policy, approval gate, deploy
    Pipe->>Store: put release
    Client->>MCP: release.approve principal_id release_id note
    MCP->>Tools: approve_release
    Tools->>Tools: require_role security_reviewer
    Tools->>Tools: refuse if principal is the run_by user
    Tools->>Store: put release with approver
    Client->>MCP: rollback.run principal_id
    MCP->>Tools: rollback
    Tools->>Tools: require_role on_call or release_engineer
    Tools->>Store: put environment and event
    Client->>MCP: environment.status principal_id
    MCP->>Tools: require_role any role then get_environment
```
