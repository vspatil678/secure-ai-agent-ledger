from langgraph.graph import StateGraph, START, END

from agents.orchestration.state import AgentState
from agents.root_agent.agent import root_agent

# LangGraph workflow.
# This function creates and compiles the agent graph for the workflow.
def create_agent_graph():
    graph = StateGraph(AgentState)

    graph.add_node("root_agent", root_agent)

    graph.add_edge(START, "root_agent")
    graph.add_edge("root_agent", END)

    return graph.compile()