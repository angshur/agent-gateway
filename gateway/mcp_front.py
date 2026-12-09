"""The gateway as an MCP server: any MCP client connects to one endpoint, and every tool call still
passes identity, scope, Cedar policy and audit.

Follows the MCP authorization spec (2026-07-28 revision):
  - the MCP endpoint is an OAuth 2.1 resource server;
  - it serves Protected Resource Metadata (RFC 9728) naming its authorization server;
  - a request without a valid token gets 401 with WWW-Authenticate: Bearer resource_metadata=...;
  - tokens must carry this endpoint as their audience (RFC 8707); tokens minted for anything else are refused.
What the spec doesn't cover, and this adds: the token says which AGENT is acting (`act`, RFC 8693),
so the policy and the audit log know the agent as well as the user.
"""
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from . import config
from .identity import AuthError


def wire(tool: str) -> str:
    return tool.replace(".", "_")


class GatewayMCPServer(MCPServer):
    """tools/list shows only the tools whose scope the user granted. Policy can still refuse a call."""

    async def list_tools(self):
        tok = get_access_token()
        granted = set(tok.scopes) if tok else set()
        visible = {wire(t) for t, (_, scope, _) in config.TOOLS.items() if scope in granted}
        return [t for t in await super().list_tools() if t.name in visible]


class GatewayTokenVerifier:
    def __init__(self, get_gateway, resource: str):
        self.get_gateway, self.resource = get_gateway, resource

    async def verify_token(self, token: str) -> AccessToken | None:
        gw = self.get_gateway()
        try:
            c = gw.idp.verify_delegated(token, None, audience=self.resource)
        except AuthError as e:  # refused at the door: still goes in the audit log
            gw.audit.record(run_id="mcp", tool="mcp:connect", args={}, decision="deny", stage=e.stage,
                            reason=e.reason, policy_hash=gw.policy.hash)
            return None
        return AccessToken(token=token, client_id=f"agent:{c['agent']}", scopes=sorted(c["scopes"]), expires_at=c["exp"],
                           resource=self.resource, subject=f"user:{c['user']}", claims={"agent": c["agent"], "user": c["user"]})


def build(get_gateway, base_url: str) -> MCPServer:
    resource = base_url.rstrip("/") + "/mcp"
    server = GatewayMCPServer(
        "agent-gateway",
        instructions="Company tools behind an agent gateway. Every call is checked against the user's grant and company policy, and logged.",
        token_verifier=GatewayTokenVerifier(get_gateway, resource),
        auth=AuthSettings(issuer_url=base_url, resource_server_url=resource, validate_token_resource=True),
    )

    async def call(tool: str, args: dict) -> str:
        tok = get_access_token()
        r = await get_gateway().call_tool(None, tok.token, tool, args, run_id="mcp", audience=resource)
        if r["decision"] != "allow":
            raise ToolError(f"Denied by the agent gateway ({r['stage']}): {r['reason']}")
        return r["result"] or ""

    @server.tool(name="hr_directory_lookup")
    async def hr_directory_lookup(name: str) -> str:
        """Find an employee's department and title by (partial) name. Needs scope hr:directory."""
        return await call("hr.directory_lookup", {"name": name})

    @server.tool(name="hr_get_salary")
    async def hr_get_salary(employee_id: str) -> str:
        """Read an employee's salary. Sensitive: HR only. Needs scope hr:sensitive."""
        return await call("hr.get_salary", {"employee_id": employee_id})

    @server.tool(name="finance_list_invoices")
    async def finance_list_invoices(cost_center: str) -> str:
        """List open invoices for a cost center. Needs scope finance:read."""
        return await call("finance.list_invoices", {"cost_center": cost_center})

    @server.tool(name="finance_approve_invoice")
    async def finance_approve_invoice(invoice_id: str, amount: int) -> str:
        """Approve an invoice for payment. Needs scope finance:write; policy limits who and how much."""
        return await call("finance.approve_invoice", {"invoice_id": invoice_id, "amount": amount})

    @server.tool(name="code_read_file")
    async def code_read_file(path: str) -> str:
        """Read a repository file. Needs scope code:read."""
        return await call("code.read_file", {"path": path})

    @server.tool(name="code_search")
    async def code_search(query: str) -> str:
        """Search repository files. Needs scope code:read."""
        return await call("code.search", {"query": query})

    @server.tool(name="code_create_issue")
    async def code_create_issue(title: str, body: str) -> str:
        """Open an issue. Needs scope code:write."""
        return await call("code.create_issue", {"title": title, "body": body})

    return server
