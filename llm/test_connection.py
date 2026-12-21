from llm.factory import create_llm
from backend.app.core.config import settings


def main():
    print(f"Selected provider: {settings.LLM_PROVIDER}")

    llm = create_llm(settings)

    response = llm.invoke(
        "Explain what an AI agent is in one sentence."
    )

    print("LLM Response:")
    print(response.content)


if __name__ == "__main__":
    main()