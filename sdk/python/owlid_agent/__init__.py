"""Owlid agent API client: ask Owlid before an autonomous agent acts.

    from owlid_agent import Owlid, Denied

    owlid = Owlid()                      # OWLID_URL, OWLID_AGENT_KEY
    with owlid.run("invoice-2026-0412"):
        owlid.check("erp.pay_invoice", {"amount": 25000, "vendor": "Acme"})
        pay_invoice(...)                 # only after Owlid allowed it

check() returns when Owlid allows the action. When a person must decide it
waits for the answer and sends the same action again in the same run, which
Owlid then allows once. A deny, a declined approval or a timeout raises
Denied. Standard library only. See docs/deploy/agents.md.
"""

from __future__ import annotations

import contextlib
import contextvars
import functools
import json
import os
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Iterator, Optional

__all__ = ["Owlid", "Decision", "OwlidError", "Denied", "Unauthorized"]
__version__ = "0.1.0"

_run: contextvars.ContextVar[Optional[str]] = contextvars.ContextVar("owlid_run", default=None)


class OwlidError(Exception):
    """The agent API could not be used (unreachable, bad request)."""


class Unauthorized(OwlidError):
    """The key is unknown, disabled, or the agent is suspended."""


class Denied(OwlidError):
    """Owlid did not allow the action. decision says why."""

    def __init__(self, message: str, decision: Optional["Decision"] = None):
        super().__init__(message)
        self.decision = decision


@dataclass
class Decision:
    id: str
    outcome: str  # allow, deny or pending
    reason: str
    tier: str = ""
    rule_id: str = ""
    request_id: str = ""
    approvers: list = field(default_factory=list)

    @property
    def allowed(self) -> bool:
        return self.outcome == "allow"


class Owlid:
    def __init__(self, url: Optional[str] = None, key: Optional[str] = None, timeout: float = 30,
                 on_behalf_of: Optional[str] = None):
        self.url = (url or os.environ.get("OWLID_URL") or "http://127.0.0.1:7341").rstrip("/")
        self._key = key or os.environ.get("OWLID_AGENT_KEY") or ""
        if not self._key:
            raise OwlidError("no agent key: pass key= or set OWLID_AGENT_KEY (from `owlid agents add`)")
        self.timeout = timeout
        self.on_behalf_of = on_behalf_of

    # -- runs ---------------------------------------------------------------

    @contextlib.contextmanager
    def run(self, run_id: Optional[str] = None) -> Iterator[str]:
        """Tie the checks inside to one run (one task). An approval allows
        the same action once in its run only."""
        token = _run.set(run_id or str(uuid.uuid4()))
        try:
            yield _run.get()
        finally:
            _run.reset(token)

    # -- the API ------------------------------------------------------------

    def whoami(self) -> dict:
        return self._call("GET", "/v1/whoami")

    def decide(self, tool: str, args: Optional[dict] = None, *, kind: Optional[str] = None,
               command: Optional[str] = None, paths: Optional[list] = None, urls: Optional[list] = None,
               run_id: Optional[str] = None, on_behalf_of: Optional[str] = None, via: Optional[list] = None) -> Decision:
        """Ask once. Returns allow, deny or pending; never waits."""
        action: dict[str, Any] = {"tool": tool}
        for k, v in (("kind", kind), ("args", args), ("command", command), ("paths", paths), ("urls", urls)):
            if v is not None:
                action[k] = v
        body: dict[str, Any] = {"action": action}
        run = run_id or _run.get()
        if run:
            body["run_id"] = run
        who = on_behalf_of or self.on_behalf_of
        if who:
            body["on_behalf_of"] = who
        if via:
            body["via"] = via
        d = self._call("POST", "/v1/decide", body)
        return Decision(id=d.get("id", ""), outcome=d.get("outcome", "deny"), reason=d.get("reason", ""),
                        tier=d.get("tier", ""), rule_id=d.get("rule_id", ""), request_id=d.get("request_id", ""),
                        approvers=d.get("approvers") or [])

    def request(self, request_id: str) -> dict:
        """Where a pending request stands: pending, approved, denied, unknown."""
        return self._call("GET", f"/v1/requests/{urllib.request.quote(request_id)}")

    def check(self, tool: str, args: Optional[dict] = None, *, wait: float = 900, poll: float = 5,
              on_pending: Optional[Callable[[Decision], None]] = None, **kwargs: Any) -> Decision:
        """Return when Owlid allows the action; raise Denied otherwise.

        Pending waits up to `wait` seconds for a person, then sends the same
        action again in the same run (allowed once). Without a run, one is
        made for this check so the retry matches."""
        if not (kwargs.get("run_id") or _run.get()):
            kwargs["run_id"] = str(uuid.uuid4())
        d = self.decide(tool, args, **kwargs)
        if d.outcome == "pending":
            if on_pending:
                on_pending(d)
            state, deadline = "pending", time.monotonic() + wait
            while state == "pending" and time.monotonic() < deadline:
                time.sleep(poll)
                state = self.request(d.request_id).get("state", "unknown")
            if state != "approved":
                raise Denied(f"Owlid: request {d.request_id} is {state}", d)
            d = self.decide(tool, args, **kwargs)
        if not d.allowed:
            raise Denied(d.reason, d)
        return d

    def guard(self, tool: Optional[str] = None, *, args: Optional[Callable[..., dict]] = None, **check_kwargs: Any):
        """Decorate a tool function so it runs only when Owlid allows it.

            @owlid.guard("erp.pay_invoice")
            def pay_invoice(invoice: str, amount: float): ...

        The function's keyword arguments are what Owlid sees, unless args=
        maps the call to them."""
        def wrap(fn: Callable) -> Callable:
            name = tool or fn.__name__

            @functools.wraps(fn)
            def inner(*a: Any, **kw: Any) -> Any:
                seen = args(*a, **kw) if args else dict(kw)
                self.check(name, seen, **check_kwargs)
                return fn(*a, **kw)
            return inner
        return wrap

    # -- transport ------------------------------------------------------------

    def _call(self, method: str, path: str, body: Optional[dict] = None) -> dict:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.url + path, data=data, method=method, headers={
            "Authorization": "Bearer " + self._key, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as res:
                return json.load(res)
        except urllib.error.HTTPError as e:
            try:
                detail = json.load(e).get("error") or e.reason
            except ValueError:
                detail = e.reason
            if e.code == 401:
                raise Unauthorized(f"Owlid refused the key: {detail}") from None
            if e.code == 404 and path.startswith("/v1/requests/"):
                return {"state": "unknown"}
            raise OwlidError(f"Owlid agent API {e.code}: {detail}") from None
        except urllib.error.URLError as e:
            raise OwlidError(f"Owlid agent API unreachable at {self.url}: {e.reason}") from None

    def __repr__(self) -> str:  # never show the key
        return f"Owlid(url={self.url!r})"
