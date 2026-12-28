from langchain_ollama import ChatOllama

from .config import Settings


def make_llm(settings: Settings | None = None):
    """Local Ollama model. Thinking mode is off: it is slow and adds nothing for structured review output."""
    s = settings or Settings()
    return ChatOllama(model=s.model, base_url=s.ollama_url, temperature=0, num_ctx=s.num_ctx, reasoning=False)
