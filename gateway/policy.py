"""Cedar policy check. Default deny; returns the ids of the policies that decided."""
import hashlib
import re
from pathlib import Path

import cedarpy

from . import config

POLICY_DIR = Path(__file__).resolve().parent.parent / "policies"


class Policy:
    def __init__(self, policy_dir: Path = POLICY_DIR):
        self.text = "\n".join(p.read_text() for p in sorted(policy_dir.glob("*.cedar")))
        # cedarpy reports positional ids (policy0, policy1...); map them to our @id annotations.
        self.ids = re.findall(r'@id\("([^"]+)"\)', self.text)
        self.hash = hashlib.sha256(self.text.encode()).hexdigest()[:12]
        self.entities = self._entities()

    @staticmethod
    def _entities() -> list[dict]:
        ents = []
        for agent, groups in config.AGENTS.items():
            ents.append({"uid": {"type": "Agent", "id": agent}, "attrs": {}, "parents": [{"type": "Group", "id": g} for g in groups]})
        for tool, (_, _, sets) in config.TOOLS.items():
            ents.append({"uid": {"type": "Tool", "id": tool}, "attrs": {}, "parents": [{"type": "ToolSet", "id": s} for s in sets]})
        return ents

    def add_agent(self, agent: str, groups: list[str]) -> None:
        """Agents that appear at runtime (apps that register themselves over OAuth)."""
        self.entities = [e for e in self.entities if e["uid"] != {"type": "Agent", "id": agent}]
        self.entities.append({"uid": {"type": "Agent", "id": agent}, "attrs": {}, "parents": [{"type": "Group", "id": g} for g in groups]})

    def _name(self, pid: str) -> str:
        m = re.fullmatch(r"policy(\d+)", pid)
        return self.ids[int(m.group(1))] if m and int(m.group(1)) < len(self.ids) else pid

    def check(self, agent: str, user: str, scopes: set, tool: str, args: dict) -> tuple[bool, list[str], str]:
        u = config.USERS.get(user, {})
        context = {
            "user": {"id": user, "role": u.get("role", "unknown"), "cost_center": u.get("cost_center", "none")},
            "scopes": sorted(scopes),
            "args": {k: v for k, v in args.items() if isinstance(v, (str, int, bool))},
        }
        req = {"principal": {"type": "Agent", "id": agent}, "action": {"type": "Action", "id": "call"},
               "resource": {"type": "Tool", "id": tool}, "context": context}
        r = cedarpy.is_authorized(req, self.text, self.entities)
        reasons = [self._name(p) for p in r.diagnostics.reasons]
        errors = [str(e) for e in r.diagnostics.errors]
        allowed = r.decision == cedarpy.Decision.Allow
        if allowed:
            why = "permitted by " + ", ".join(reasons)
        elif reasons:
            why = "forbidden by " + ", ".join(reasons)
        else:
            why = "no policy permits this call (default deny)"
        if errors:
            why += f" [policy errors: {'; '.join(errors)}]"
        return allowed, reasons, why
