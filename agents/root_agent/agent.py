from llm.factory import create_llm
from backend.app.core.config import settings

# What this does ? -> The Root Agent:

"""
Receives the workflow state.
Loads the configured LLM.
Sends the user request to the model.
Returns the response.
Updates the execution status.
"""

def root_agent(state: dict) -> dict:
    llm = create_llm(settings)

    prompt = f"""
    You are the Root AI Agent in a secure multi-agent system.

    Your responsibility is to understand user requests
    and provide clear, accurate responses.

    User Request:
    {state['user_input']}
    """

    response = llm.invoke(prompt)

    return {
        "response": response.content,
        "execution_status": "completed"
    }