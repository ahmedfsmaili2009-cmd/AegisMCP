"""Five fixed, read-only queries. The host grants the scope and disclosure set."""

import json
import re
from dataclasses import dataclass

from .common import dumps
from .ingestion import CFG
from .models import NAMES
from .store import readonly, record

TOOLS = (
    "compare_models",
    "missing_fields",
    "evidence_row",
    "explain_model",
    "review_plan",
)


@dataclass(frozen=True)
class Scope:
    cid: int = 44
    budget: int = 20
    model: str = "RF"
    variant: str = "original"
    revealed: frozenset = frozenset()

    def __post_init__(self):
        if (
            type(self.cid) is not int
            or self.cid not in CFG["test"]
            or type(self.budget) is not int
            or self.budget not in CFG["budgets"]
            or self.model not in NAMES
            or self.variant not in ("original", "masked")
        ):
            raise ValueError("Invalid session scope")


class Reader:
    def __init__(self, folder, scope):
        self.db = readonly(folder / "study.sqlite")
        self.scope = scope
        self.run_id, metadata = self.db.execute("SELECT run_id, metadata FROM runs").fetchone()
        self.workflow = json.loads(metadata).get("workflow", "reference")

    def check(self, name, args):
        s = self.scope
        if name not in TOOLS or type(args) is not dict:
            raise ValueError("Unknown request")
        if name == "evidence_row":
            if (
                set(args) != {"evidence_id"}
                or type(args["evidence_id"]) is not str
                or not re.fullmatch(f"C{s.cid}-[0-9]{{4,7}}", args["evidence_id"])
            ):
                raise ValueError("Invalid evidence scope")
        elif (
            set(args) != {"capture", "budget"}
            or type(args["capture"]) is not int
            or type(args["budget"]) is not int
            or (args["capture"], args["budget"]) != (s.cid, s.budget)
        ):
            raise ValueError("Request outside session")

    def query(self, name, args):
        self.check(name, args)
        s = self.scope
        c, k, v, m = s.cid, s.budget, s.variant, s.model

        def metrics(mode, model):
            return record(
                self.db,
                "SELECT payload FROM metrics WHERE cid=? AND variant=? AND model=? AND budget=?",
                (c, mode, model, k),
            )

        if name == "compare_models":
            return {model: metrics(v, model) for model in NAMES}
        if name == "missing_fields":
            return {
                model: {
                    "original": metrics("original", model)["H"],
                    "masked": metrics("masked", model)["H"],
                    "delta": metrics("masked", model)["delta_hits"],
                }
                for model in NAMES
            }
        if name == "explain_model":
            return dict(
                model=m,
                variant="original",
                scope="global AUC change, not individual causation",
                **record(
                    self.db,
                    "SELECT payload FROM explanations WHERE id=?",
                    (f"{c}/{m}",),
                ),
            )
        if name == "review_plan":
            row = record(
                self.db, "SELECT payload FROM cases WHERE id=?", (f"{c}/{v}/{m}/{k}",)
            )
            row.pop("examples")  # avoid hinting which missed row has a positive label
            return row
        eid = args["evidence_id"]
        obj = record(
            self.db,
            "SELECT payload FROM evidence WHERE cid=? AND variant=? AND eid=?",
            (c, v, eid),
        )
        if eid in s.revealed:
            obj["truth"] = self.db.execute(
                "SELECT truth FROM labels WHERE eid=?", (eid,)
            ).fetchone()[0]
        return obj


def server(reader):
    from mcp.server.fastmcp import FastMCP

    class StrictServer(FastMCP):
        async def call_tool(self, name, arguments):
            reader.check(name, arguments)
            return await super().call_tool(name, arguments)

    app = StrictServer("AegisMCP", log_level="ERROR")

    @app.tool(structured_output=False)
    def compare_models(capture: int, budget: int) -> str:
        """Metrics for the session's capture and budget."""
        return dumps(
            reader.query("compare_models", {"capture": capture, "budget": budget})
        )

    @app.tool(structured_output=False)
    def missing_fields(capture: int, budget: int) -> str:
        """Change under the fixed masking experiment."""
        return dumps(
            reader.query("missing_fields", {"capture": capture, "budget": budget})
        )

    @app.tool(structured_output=False)
    def evidence_row(evidence_id: str) -> str:
        """Sanitized evidence. Only the host may authorize label disclosure."""
        return dumps(reader.query("evidence_row", {"evidence_id": evidence_id}))

    @app.tool(structured_output=False)
    def explain_model(capture: int, budget: int) -> str:
        """Global importance on unmodified inputs."""
        return dumps(
            reader.query("explain_model", {"capture": capture, "budget": budget})
        )

    @app.tool(structured_output=False)
    def review_plan(capture: int, budget: int) -> str:
        """Propose a queue without changing state."""
        return dumps(reader.query("review_plan", {"capture": capture, "budget": budget}))

    return app


async def invoke(client, name, args):
    out = await client.call_tool(name, args)
    if out.isError:
        raise ValueError("MCP rejected request")
    return json.loads(out.content[0].text)
