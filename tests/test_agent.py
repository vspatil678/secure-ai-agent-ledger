from uuid import uuid4

from agents.orchestration.graph import create_agent_graph


def main():
    workflow = create_agent_graph()

    initial_state = {
        "workflow_id": str(uuid4()),
        "user_input": "Explain why AI agent audit logging is important.",
        "response": "",
        "execution_status": "pending"
    }

    result = workflow.invoke(initial_state)

    print("Workflow ID:", result["workflow_id"])
    print("Status:", result["execution_status"])
    print("Response:", result["response"])


if __name__ == "__main__":
    main()