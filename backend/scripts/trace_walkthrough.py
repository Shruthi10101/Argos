"""Show one event's path through the services from the traces in Jaeger.

    uv run python scripts/trace_walkthrough.py [--jaeger http://127.0.0.1:16686] [--out FILE]

Run a simulation through the Compose API first (docs/OPERATIONS.md, "Observability"). The
script reads the last hour of ``argos-api`` traces through Jaeger's API, picks the trace that
reaches the most services, and prints the parent chain of each investigation span: the HTTP
request, the ingestion command, the event detection processed, and the incident update the
investigator consumed, with each hop's Kafka topic, partition, offset and message ID.
"""

from __future__ import annotations

import argparse
import json
import urllib.parse
import urllib.request
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any


def _value(attribute: dict[str, Any]) -> Any:
    return next(iter(attribute["value"].values()), None)


def fetch(jaeger: str, service: str, hours: float) -> list[tuple[str, dict[str, Any]]]:
    now = datetime.now(UTC)
    query = urllib.parse.urlencode(
        {
            "query.service_name": service,
            "query.start_time_min": (now - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "query.start_time_max": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "query.search_depth": "50",
        }
    )
    url = f"{jaeger}/api/v3/traces?{query}"
    with urllib.request.urlopen(url, timeout=30) as response:  # noqa: S310 - local viewer
        data = json.load(response)
    spans = []
    for resource in data.get("result", {}).get("resourceSpans", []):
        name = next(
            _value(a) for a in resource["resource"]["attributes"] if a["key"] == "service.name"
        )
        for scope in resource["scopeSpans"]:
            spans += [(name, span) for span in scope["spans"]]
    return spans


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--jaeger", default="http://127.0.0.1:16686")
    parser.add_argument("--hours", type=float, default=1.0)
    parser.add_argument("--chains", type=int, default=2)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)

    by_trace: dict[str, dict[str, tuple[str, dict[str, Any]]]] = {}
    for service, span in fetch(args.jaeger, "argos-api", args.hours):
        by_trace.setdefault(span["traceId"], {})[span["spanId"]] = (service, span)
    if not by_trace:
        print("no argos-api traces in Jaeger; run a simulation through the API first")
        return 1
    trace_id, spans = max(
        by_trace.items(), key=lambda kv: (len({s for s, _ in kv[1].values()}), len(kv[1]))
    )
    services = sorted({s for s, _ in spans.values()})
    print(f"trace {trace_id}: {len(spans)} spans across {', '.join(services)}")
    chains = []
    ends = [
        (s, span)
        for s, span in spans.values()
        if s == "argos-investigation" and span["name"].endswith("incident.updated")
    ]
    for _service, end in sorted(ends, key=lambda x: int(x[1]["startTimeUnixNano"]))[: args.chains]:
        chain = []
        current: dict[str, Any] | None = end
        while current is not None:
            service = spans[current["spanId"]][0]
            attributes = {a["key"]: _value(a) for a in current.get("attributes", [])}
            chain.append(
                {
                    "service": service,
                    "span": current["name"],
                    "duration_ms": round(
                        (int(current["endTimeUnixNano"]) - int(current["startTimeUnixNano"])) / 1e6,
                        1,
                    ),
                    **{
                        k: v
                        for k, v in attributes.items()
                        if k.startswith(("messaging.", "argos.", "http."))
                    },
                }
            )
            parent = current.get("parentSpanId")
            current = spans[parent][1] if parent and parent in spans else None
        chain.reverse()
        chains.append(chain)
        print()
        for hop in chain:
            where = ""
            if "messaging.destination.name" in hop:
                where = (
                    f"{hop['messaging.destination.name']}/{hop['messaging.kafka.partition']}/"
                    f"{hop['messaging.kafka.offset']}  message {hop['messaging.message.id']}"
                )
            print(f"  {hop['service']:<20} {hop['span']:<40} {where}")
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        report = {"trace_id": trace_id, "spans": len(spans), "services": services}
        report["chains"] = chains
        args.out.write_text(json.dumps(report, indent=2) + "\n")
    return 0 if len(services) >= 4 else 1


if __name__ == "__main__":
    raise SystemExit(main())
