"""The scripted fake model (ADR-003 D2): every test and every CI run uses it.

`ScriptedModel(turns)` returns `turns` in order. When the script runs out it raises
`ScriptExhaustedError` (an `AssertionError`: the test fails loudly; the model never
improvises). It records a deep copy of every transcript and tool list it receives
(`transcripts`, `tool_lists`), so tests can assert exactly what the model saw. No
network, no key.
"""

import copy
from collections import deque
from collections.abc import Sequence

from agentguard_agent.model import ModelTurn, ToolSpec, TranscriptEntry


class ScriptExhaustedError(AssertionError):
    """The orchestrator asked for more turns than the script has."""


class ScriptedModel:
    def __init__(self, turns: Sequence[ModelTurn]) -> None:
        self._turns = deque(turns)
        self.transcripts: list[list[TranscriptEntry]] = []
        self.tool_lists: list[list[ToolSpec]] = []

    @property
    def remaining(self) -> int:
        return len(self._turns)

    def next_turn(
        self, transcript: Sequence[TranscriptEntry], tools: Sequence[ToolSpec]
    ) -> ModelTurn:
        self.transcripts.append(copy.deepcopy(list(transcript)))
        self.tool_lists.append(copy.deepcopy(list(tools)))
        if not self._turns:
            raise ScriptExhaustedError("scripted model: the script has no turn left")
        return self._turns.popleft()
