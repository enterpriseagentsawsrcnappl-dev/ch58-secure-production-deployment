# Agentic flow: release pipeline states

This state diagram shows the LangGraph release pipeline in `app/agent.py` and the release statuses it writes. No model chooses a transition; each edge is decided by deterministic checks in `app/tools.py`. A release reaches `deployed` only after an approver is recorded by the security reviewer.

```mermaid
stateDiagram-v2
    [*] --> running : release record opened
    running --> scan
    scan --> blocked : high or critical finding
    scan --> policy : no blocking finding
    state "policy and contract checks" as policy
    policy --> failed_checks : any check fails
    policy --> approval : all checks pass, status checks_passed
    approval --> awaiting_approval : no approver recorded
    approval --> deploy : approver recorded
    awaiting_approval --> scan : run again after security approval
    deploy --> deployed : health probe passes, traffic switched
    deploy --> deploy_failed : health probe fails, live slot kept
    deployed --> rolled_back : rollback to previous slot
    blocked --> [*]
    failed_checks --> [*]
    deploy_failed --> [*]
    rolled_back --> [*]
    deployed --> [*]
    awaiting_approval --> [*]
```
