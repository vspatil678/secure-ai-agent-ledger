from langgraph.graph import END, START, StateGraph

from agents.analysis_agent.agent import analysis_agent
from agents.orchestration.state import AgentState
from agents.research_agent.agent import research_agent
from agents.root_agent.agent import root_finalize, root_plan

# LangGraph workflow.
# This function creates and compiles the agent graph for the workflow.
def create_agent_graph():
    graph = StateGraph(AgentState)

    graph.add_node("root_plan", root_plan)
    graph.add_node("research_agent", research_agent)
    graph.add_node("analysis_agent", analysis_agent)
    graph.add_node("root_finalize", root_finalize)

    graph.add_edge(START, "root_plan")
    graph.add_edge("root_plan", "research_agent")
    graph.add_edge("research_agent", "analysis_agent")
    graph.add_edge("analysis_agent", "root_finalize")
    graph.add_edge("root_finalize", END)

    return graph.compile()