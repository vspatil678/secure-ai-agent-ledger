from typing import Callable

MAX_TEXT_CHARS = 100_000


class ToolRegistry:
    """Allow-list of tools. Nothing outside this registry can be executed."""

    def __init__(self):
        self._tools: dict[str, Callable[[dict], dict]] = {}

    def register(self, name: str, func: Callable[[dict], dict]) -> None:
        self._tools[name] = func

    def get(self, name: str):
        return self._tools.get(name)


def word_count(arguments: dict) -> dict:
    text = arguments.get("text")
    if not isinstance(text, str):
        raise ValueError("'text' must be a string")
    if len(text) > MAX_TEXT_CHARS:
        raise ValueError("'text' is too long")
    return {"word_count": len(text.split())}


def default_registry() -> ToolRegistry:
    registry = ToolRegistry()
    registry.register("text.word_count", word_count)
    return registry