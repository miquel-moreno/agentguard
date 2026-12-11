"""The demo customer-support agent (ADR-003). An example, outside AgentGuard's TCB.

Modules: `model` (the `ModelClient` protocol and turn types), `fake_model` (the scripted
model every test and CI run uses), `anthropic_model` (the real adapter, the only importer
of the `anthropic` SDK), `prompts` (its fixed system prompt), `config` (configuration
from the environment and the factory), `tools` (the two tools and their local
validation), `messages` (every fixed sentence the model can be shown), `journal` (the
append-only SQLite intent journal), `orchestrator` (the loop, the duplicate guard,
sending and recovery) and `scenarios` (S1-S10 as data). All gateway access goes through
`agentguard.client`.
"""
