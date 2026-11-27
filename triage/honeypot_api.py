"""Local authenticated API for Cowrie sources, sessions and original evidence."""

from .honeypot import digest
from .validation import json_document, object_fields


def dispatch(handler, hp, path, query):
    value = lambda key, default="": query.get(key, [default])[0]
    parts = path.strip("/").split("/")
    method = handler.command
    if method == "GET" and path == "/api/honeypot":
        handler.send(
            200,
            hp.overview(
                value("q"),
                value("outcome"),
                value("severity"),
                int(value("offset", "0")),
                int(value("limit", "50")),
            ),
        )
    elif method == "GET" and path == "/api/honeypot/sources":
        handler.send(200, hp.sources())
    elif method == "POST" and path == "/api/honeypot/sources":
        document = object_fields(json_document(handler.body()), ("path", "name"))
        lab = document.get("lab", False)
        if type(lab) is not bool:
            raise ValueError("lab must be a boolean")
        identifier = hp.add_source(document["path"], document["name"], lab)
        hp.poll(identifier)
        handler.send(201, dict(id=identifier))
    elif (
        method == "PATCH"
        and len(parts) == 4
        and parts[:3] == ["api", "honeypot", "sources"]
    ):
        document = object_fields(json_document(handler.body()), ("enabled",))
        hp.source_state(parts[3], document["enabled"])
        handler.send(200, dict(id=parts[3]))
    elif (
        method == "GET"
        and len(parts) == 5
        and parts[:3] == ["api", "honeypot", "sources"]
        and parts[4] == "rejections"
    ):
        handler.send(200, hp.rejections(parts[3]))
    elif method == "POST" and path == "/api/honeypot/import":
        raw = handler.body()
        if not raw.endswith(b"\n"):
            raise ValueError(
                "Cowrie JSONL imports must end with a newline, as written by the sensor"
            )
        destination = hp.store.directory / "inbox" / (digest(raw) + ".jsonl")
        destination.parent.mkdir(parents=True, exist_ok=True)
        if not destination.exists():
            destination.write_bytes(raw)
        identifier = hp.add_source(
            str(destination), value("name", "Imported Cowrie log")
        )
        hp.poll(identifier)
        handler.send(201, dict(id=identifier))
    elif (
        method == "GET"
        and len(parts) == 4
        and parts[:3] == ["api", "honeypot", "sessions"]
    ):
        handler.send(
            200,
            hp.session(parts[3], int(value("offset", "0")), int(value("limit", "100"))),
        )
    elif (
        method == "PATCH"
        and len(parts) == 4
        and parts[:3] == ["api", "honeypot", "sessions"]
    ):
        document = object_fields(json_document(handler.body()), ("status", "version"))
        handler.send(
            200,
            hp.annotate(
                parts[3], status=document["status"], version=document["version"]
            ),
        )
    elif (
        method == "POST"
        and len(parts) == 5
        and parts[:3] == ["api", "honeypot", "sessions"]
        and parts[4] == "notes"
    ):
        document = object_fields(json_document(handler.body()), ("text",))
        handler.send(201, hp.annotate(parts[3], text=document["text"]))
    elif (
        method == "GET"
        and len(parts) == 5
        and parts[:3] == ["api", "honeypot", "sessions"]
        and parts[4] == "report"
    ):
        kind = value("format", "html")
        result = hp.report(parts[3], value("lang", "en"), kind)
        types = dict(
            html="text/html; charset=utf-8",
            json="application/json; charset=utf-8",
            md="text/markdown; charset=utf-8",
            jsonl="application/x-ndjson",
        )
        handler.send(
            200,
            result,
            types[kind],
            None if kind == "html" else f"session-{parts[3]}.{kind}",
        )
    elif (
        method == "GET"
        and len(parts) == 5
        and parts[:3] == ["api", "honeypot", "events"]
        and parts[4] == "raw"
    ):
        handler.send(
            200, hp.raw(parts[3]), "application/x-ndjson", f"cowrie-{parts[3]}.json"
        )
    else:
        handler.send(404, dict(error="Honeypot route not found"))
