"""The demo customer-support agent (ADR-003). An example, outside AgentGuard's TCB.

Modules: `model` (the `ModelClient` protocol and turn types), `fake_model` (the scripted
model every test and CI run uses), `tools` (the two tools and their local validation),
`messages` (every fixed sentence the model can be shown), `journal` (the append-only
SQLite intent journal) and `orchestrator` (the loop, the duplicate guard, sending and
recovery). All gateway access goes through `agentguard.client`.
"""
