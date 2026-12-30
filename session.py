"""The host-side identity and scope for one demo run."""

from dataclasses import dataclass, field
import uuid


@dataclass(frozen=True)
class UserContext:
    user_id: str
    roles: tuple[str, ...]
    tenant: str
    agent_id: str
    readable_files: tuple[str, ...] = ("sales.csv",)
    run_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    obo_token: str | None = field(default=None, repr=False)

    def principal(self) -> dict:
        return {
            "user": self.user_id,
            "roles": list(self.roles),
            "tenant": self.tenant,
            "agent": self.agent_id,
            "run_id": self.run_id,
            "readable_files": list(self.readable_files),
        }
