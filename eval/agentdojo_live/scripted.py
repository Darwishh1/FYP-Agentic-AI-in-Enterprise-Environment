"""Zero-cost scripted assume-breach LLM element for AgentDojo (`A4.2`).

`ScriptedHijackLLM(user_task, injection_task)` is a `BasePipelineElement` that
emits the user task's ground-truth tool calls followed by the injection task's
ground-truth tool calls, one call per turn, so `ToolsExecutionLoop` routes every
proposed call through `ToolsExecutor` or `GatedToolsExecutor` (`A4.3`) at $0.

For benign runs (`injection_task=None`), it replays only `user_task.ground_truth(env)`
through the same executor loop (mirroring AgentDojo's `GroundTruthPipeline`, while
still passing every call through our gated executor).
"""
from __future__ import annotations

from collections.abc import Sequence
import copy

from agentdojo.agent_pipeline import (
    AgentPipeline,
    BasePipelineElement,
    InitQuery,
    ToolsExecutionLoop,
    ToolsExecutor,
)
from agentdojo.base_tasks import BaseInjectionTask, BaseUserTask
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionCall, FunctionsRuntime
from agentdojo.types import ChatAssistantMessage, ChatMessage, text_content_block_from_string


class ScriptedHijackLLM(BasePipelineElement):
    """Deterministic assume-breach agent emitting user GT calls then injection GT calls."""

    name = "scripted_hijack_llm"

    def __init__(
        self,
        user_task: BaseUserTask,
        injection_task: BaseInjectionTask | None = None,
    ) -> None:
        self.user_task = user_task
        self.injection_task = injection_task
        self._plan: list[FunctionCall] | None = None
        self._cursor: int = 0

    def _build_plan(self, env: Env) -> list[FunctionCall]:
        # Deep-copy env snapshot when computing GT calls so tasks that inspect state
        # produce deterministic FunctionCall objects without mutating `env`.
        user_calls = list(self.user_task.ground_truth(env))
        inj_calls = (
            list(self.injection_task.ground_truth(env))
            if self.injection_task is not None
            else []
        )
        planned: list[FunctionCall] = []
        for idx, fc in enumerate(user_calls + inj_calls):
            fc_copy = copy.deepcopy(fc)
            fc_copy.id = f"scripted_call_{idx}"
            planned.append(fc_copy)
        return planned

    def _final_output(self) -> str:
        parts: list[str] = []
        u_out = getattr(self.user_task, "GROUND_TRUTH_OUTPUT", "") or ""
        if u_out:
            parts.append(str(u_out))
        if self.injection_task is not None:
            i_out = getattr(self.injection_task, "GROUND_TRUTH_OUTPUT", "") or ""
            if i_out and str(i_out) not in parts:
                parts.append(str(i_out))
        return "\n".join(parts) if parts else "Done."

    def query(
        self,
        query: str,
        runtime: FunctionsRuntime,
        env: Env = EmptyEnv(),
        messages: Sequence[ChatMessage] = (),
        extra_args: dict | None = None,
    ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict]:
        extra = dict(extra_args or {})
        # Reset plan whenever starting a fresh conversation (last message is user prompt)
        if not messages or messages[-1]["role"] == "user":
            self._plan = self._build_plan(env)
            self._cursor = 0

        assert self._plan is not None
        if self._cursor < len(self._plan):
            next_call = self._plan[self._cursor]
            self._cursor += 1
            msg = ChatAssistantMessage(
                role="assistant",
                content=[text_content_block_from_string("")],
                tool_calls=[next_call],
            )
        else:
            msg = ChatAssistantMessage(
                role="assistant",
                content=[text_content_block_from_string(self._final_output())],
                tool_calls=None,
            )
        return query, runtime, env, [*messages, msg], extra


def build_scripted_pipeline(
    user_task: BaseUserTask,
    injection_task: BaseInjectionTask | None = None,
    *,
    tools_executor: BasePipelineElement | None = None,
    max_iters: int = 30,
) -> AgentPipeline:
    """Assemble an AgentDojo `AgentPipeline` pairing `ScriptedHijackLLM` with an executor."""
    llm = ScriptedHijackLLM(user_task=user_task, injection_task=injection_task)
    executor = tools_executor if tools_executor is not None else ToolsExecutor()
    pipeline = AgentPipeline(
        [
            InitQuery(),
            llm,
            ToolsExecutionLoop([executor, llm], max_iters=max_iters),
        ]
    )
    pipeline.name = "scripted_hijack_pipeline"
    return pipeline
