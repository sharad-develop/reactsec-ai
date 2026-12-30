"""Policy check for tool calls: a client for the policy engine, and a stub engine."""


class StubOPA:
    """DEMO ONLY: an in-process stand-in for OPA."""

    ROLE_TOOLS = {
        "viewer": {"read_file"},
        "analyst": {"read_file", "create_bar_chart"},
        "admin": {"read_file", "create_bar_chart", "bash"},
    }
    AGENT_TOOLS = {
        "sales-agent": {"read_file", "create_bar_chart"},
    }

    def query(self, path, input):
        if path == "sales/authz/allowed_tools":
            user_tools = set()
            for role in input["principal"]["roles"]:
                user_tools.update(self.ROLE_TOOLS.get(role, set()))
            agent_tools = self.AGENT_TOOLS.get(input["principal"]["agent"], set())
            return sorted(user_tools & agent_tools & set(input["tools"]))

        if path != "sales/authz/decision":
            raise LookupError(f"unknown rule {path}")
        tool, args = input["tool"], input["args"]
        if tool not in input["allowed_tools"]:
            return {"allow": False, "reason": "tool is not available"}
        allow = {"allow": True, "reason": "ok"}
        if tool == "read_file":
            if args["path"] in input["principal"]["readable_files"]:
                return allow
            return {"allow": False, "reason": "file not allowed"}
        if tool == "create_bar_chart":
            labels, values = args["labels"], args["values"]
            if isinstance(labels, list) and isinstance(values, list) and len(labels) == len(values) <= 20:
                return allow
            return {"allow": False, "reason": "chart needs matching labels and values, at most 20"}
        return {"allow": False, "reason": "default deny"}  # includes bash


class Policy:
    """Asks the policy engine about one tool call and validates the answer. Fails closed."""

    def __init__(self, client):
        self.client = client  # anything with query(path, input), e.g. reactsec.OPAClient

    def allowed_tools(self, ctx, registered_tools):
        try:
            result = self.client.query(
                "sales/authz/allowed_tools",
                {"principal": ctx.principal(), "tools": list(registered_tools)},
            )
        except Exception:
            return frozenset()  # fail closed
        if not isinstance(result, list):
            return frozenset()
        return frozenset(result) & frozenset(registered_tools)

    def decide(self, ctx, tool, args, allowed_tools):
        try:
            decision = self.client.query(
                "sales/authz/decision",
                {
                    "principal": ctx.principal(),
                    "tool": tool,
                    "args": args,
                    "allowed_tools": list(allowed_tools),
                },
            )
        except Exception as e:
            return self._deny(f"policy engine unavailable: {type(e).__name__}")
        if not (isinstance(decision, dict) and isinstance(decision.get("allow"), bool)):
            return self._deny("policy engine returned an invalid decision")
        return decision

    @staticmethod
    def _deny(reason):
        return {"allow": False, "reason": reason}
