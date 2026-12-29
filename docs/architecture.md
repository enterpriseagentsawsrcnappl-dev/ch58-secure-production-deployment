# Architecture: components

This diagram shows the components of the release pipeline and how they relate. The FastAPI routes and the FastMCP server both call the same tool functions in `app/tools.py`, and the release run goes through the LangGraph `ReleasePipeline`. The scanner and the secret provider are offline stand-ins behind interfaces; Amazon Inspector and AWS Secrets Manager are named in the README but are not called.

```mermaid
flowchart LR
    Client["Caller with X-Principal-Id"]
    MCPClient["MCP client"]
    API["app/main.py FastAPI routes"]
    MCP["app/mcp_server.py FastMCP tools"]
    Pipe["app/agent.py ReleasePipeline LangGraph"]
    Tools["app/tools.py build, checks, approval, deploy, rollback"]
    Scanner["OfflineScanner stand-in for Amazon Inspector"]
    Secrets["OfflineSecrets stand-in for AWS Secrets Manager"]
    Summ["app/llm.py summariser for release note only"]
    Store["app/store.py MemoryStore or PostgresStore"]
    Seed["app/seed.py synthetic staff, prod environment, advisories"]
    Client --> API
    MCPClient --> MCP
    API --> Pipe
    API --> Tools
    MCP --> Pipe
    MCP --> Tools
    Pipe --> Tools
    Pipe --> Scanner
    Pipe --> Summ
    Tools --> Secrets
    Tools --> Store
    Pipe --> Store
    Seed --> Store
```
