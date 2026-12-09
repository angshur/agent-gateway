"""Ad-buying pack (stub) for spend-control experiments.

The full version will wrap a public ad-buying sandbox, to measure how many overspends and
mis-scaled budgets a policy layer prevents. Interface defined here; one fake tool for now.
"""
from mcp.server.mcpserver import MCPServer

server = MCPServer("adbuy")
CAMPAIGNS = {"CMP-1": {"daily_budget": 500, "account_cap": 2000}}


@server.tool()
def set_daily_budget(campaign_id: str, daily_budget: int) -> str:
    """Set a campaign's daily budget (a write that spends money)."""
    c = CAMPAIGNS.get(campaign_id)
    if not c:
        return "Unknown campaign."
    c["daily_budget"] = daily_budget
    return f"{campaign_id} daily budget set to ${daily_budget:,}."


if __name__ == "__main__":
    server.run()
