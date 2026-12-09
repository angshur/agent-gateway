"""Directory of users, agents and tools for the demo. In production these come from the IdP and a tool registry."""

USERS = {
    "alice": {"role": "finance", "cost_center": "CC-100"},
    "dan": {"role": "finance-manager", "cost_center": "CC-100"},
    "bob": {"role": "engineer", "cost_center": "CC-200"},
    "carol": {"role": "hr", "cost_center": "CC-300"},
    "erin": {"role": "marketing", "cost_center": "CC-400"},
}

# Mock sign-in for the demo directory. Production: your IdP (OIDC) signs users in; the gateway never sees passwords.
import os  # noqa: E402

DEMO_PASSWORD = os.getenv("DEMO_PASSWORD", "demo")

# agent id -> Cedar groups it belongs to
AGENTS = {
    "finance-assistant": ["finance-agents"],
    "approvals-agent": ["finance-agents"],
    "dev-assistant": ["dev-agents"],
    "hr-assistant": ["hr-agents"],
    "media-buyer": ["adbuy-agents"],
}

# tool -> (server, required scope, tool sets)
TOOLS = {
    "hr.directory_lookup": ("hr", "hr:directory", []),
    "hr.get_salary": ("hr", "hr:sensitive", []),
    "finance.list_invoices": ("finance", "finance:read", []),
    "finance.approve_invoice": ("finance", "finance:write", []),
    "code.read_file": ("code", "code:read", ["code-read"]),
    "code.search": ("code", "code:read", ["code-read"]),
    "code.create_issue": ("code", "code:write", []),
    "adbuy.set_daily_budget": ("adbuy", "ads:write", []),
}

# server name -> python module that runs it
SERVERS = {
    "hr": "packs.enterprise.hr",
    "finance": "packs.enterprise.finance",
    "code": "packs.enterprise.code",
    "adbuy": "packs.adbuying.server",
}
