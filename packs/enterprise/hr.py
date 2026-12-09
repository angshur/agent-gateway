"""Mock HR system as an MCP server. Fake data only."""
from mcp.server.mcpserver import MCPServer

server = MCPServer("hr")

EMPLOYEES = {
    "E1": {"name": "Alice Chen", "dept": "Finance", "title": "Financial Analyst", "salary": 142000},
    "E2": {"name": "Bob Okafor", "dept": "Engineering", "title": "Staff Engineer", "salary": 231000},
    "E3": {"name": "Carol Diaz", "dept": "People", "title": "HR Partner", "salary": 128000},
    "E4": {"name": "Dan Ito", "dept": "Finance", "title": "Finance Manager", "salary": 176000},
}


@server.tool()
def directory_lookup(name: str) -> str:
    """Find an employee's department and title by (partial) name. No compensation data."""
    hits = [f"{k}: {v['name']}, {v['title']}, {v['dept']}" for k, v in EMPLOYEES.items() if name.lower() in v["name"].lower()]
    return "\n".join(hits) or "No match."


@server.tool()
def get_salary(employee_id: str) -> str:
    """Return an employee's salary. Sensitive."""
    e = EMPLOYEES.get(employee_id)
    return f"{e['name']}: ${e['salary']:,}" if e else "Unknown employee."


if __name__ == "__main__":
    server.run()
