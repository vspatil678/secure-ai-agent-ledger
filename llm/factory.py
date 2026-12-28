from langchain_core.language_models.chat_models import BaseChatModel
from langchain_google_genai import ChatGoogleGenerativeAI
from langchain_ollama import ChatOllama


def settings_for_provider(settings, provider: str | None):
    selected = (provider if provider is not None else settings.LLM_PROVIDER).strip().lower()
    if selected not in ("ollama", "gemini"):
        raise ValueError(f"Unsupported LLM provider: {selected}")
    if selected == "gemini" and not settings.GOOGLE_API_KEY.strip():
        raise ValueError("Google Gemini requires GOOGLE_API_KEY in the server configuration.")
    return settings.model_copy(update={"LLM_PROVIDER": selected})


def create_llm(settings) -> BaseChatModel:
    provider = settings.LLM_PROVIDER.strip().lower()

    if provider == "gemini":
        if not settings.GOOGLE_API_KEY:
            raise ValueError(
                "GOOGLE_API_KEY is required when LLM_PROVIDER=gemini"
            )

        return ChatGoogleGenerativeAI(
            model=settings.GEMINI_MODEL,
            google_api_key=settings.GOOGLE_API_KEY,
            temperature=0
        )

    if provider == "ollama":
        return ChatOllama(
            model=settings.OLLAMA_MODEL,
            base_url=settings.OLLAMA_BASE_URL,
            temperature=0
        )

    raise ValueError(
        f"Unsupported LLM provider: {settings.LLM_PROVIDER}"
    )

def llm_identity(settings) -> dict:
    """Provider and model names for the audit record. Never includes credentials."""
    provider = settings.LLM_PROVIDER.strip().lower()
    model = {"gemini": settings.GEMINI_MODEL, "ollama": settings.OLLAMA_MODEL}.get(provider, "")
    return {"llm_provider": provider, "llm_model": model}