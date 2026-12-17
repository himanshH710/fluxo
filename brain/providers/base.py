"""Common interface for every LLM backend (Ollama now, Gemini later)."""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field


class ProviderUnavailable(RuntimeError):
    """Raised when a backend is temporarily unusable (quota, rate limit, outage)."""


@dataclass
class ToolCall:
    name: str
    arguments: dict


@dataclass
class LLMReply:
    text: str
    tool_calls: list[ToolCall] = field(default_factory=list)
    raw_message: dict = field(default_factory=dict)
    backend: str = ""

    def as_message(self) -> dict:
        """The assistant message to append to the conversation history."""
        return self.raw_message or {"role": "assistant", "content": self.text}


class LLMProvider(ABC):
    name: str = "base"

    @abstractmethod
    def chat(self, messages: list[dict], tools: list[dict]) -> LLMReply:
        """Send the conversation, get back text and/or tool calls."""

    @abstractmethod
    def health(self) -> tuple[bool, str]:
        """Return (ok, message). Used at startup to give clear errors."""
