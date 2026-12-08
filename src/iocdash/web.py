"""Flask dashboard. Runs on 127.0.0.1 only by default.

    python -m iocdash serve            # http://127.0.0.1:5000

In the container image the app is served by waitress on 0.0.0.0 inside the container;
docker-compose.yml publishes it on 127.0.0.1 of the host only.
"""
from __future__ import annotations

import os

from flask import Flask, Response, render_template, request

from . import __version__, export
from .enrich import Enricher, summary
from .providers.online import all_online

MAX_INPUT = 200_000  # characters


def create_app(enricher: Enricher | None = None, online_enricher: Enricher | None = None) -> Flask:
    app = Flask(__name__)
    app.jinja_env.autoescape = True  # templates end in .j2, which Flask would not escape by default
    offline = enricher or Enricher.default()
    online = online_enricher or Enricher.default(online=True)
    online_available = any(p.available for p in all_online())

    def analyse(form):
        text = (form.get("text") or "")[:MAX_INPUT]
        case = (form.get("case") or "untitled case").strip()[:80]
        use_online = form.get("online") == "on" and (online_available or online_enricher is not None)
        return text, case, (online if use_online else offline).run(text)

    @app.get("/healthz")
    def healthz():
        return {"status": "ok", "version": __version__, "online_sources": online_available}

    @app.get("/")
    def index():
        return render_template("dashboard.html.j2", results=None, summary=None, text="", case="", static=False,
                               version=__version__, online_available=online_available, generated="")

    @app.post("/analyze")
    def analyze():
        text, case, results = analyse(request.form)
        return render_template("dashboard.html.j2", results=[r.to_dict() for r in results], summary=summary(results), text=text,
                               case=case, static=False, version=__version__, online_available=online_available,
                               generated=export._now())

    @app.post("/export/<fmt>")
    def export_case(fmt: str):
        _, case, results = analyse(request.form)
        slug = "".join(c if c.isalnum() else "-" for c in case.lower()).strip("-") or "case"
        if fmt == "csv":
            body, mime = export.to_csv(results), "text/csv"
        elif fmt == "json":
            body, mime = export.to_json(results, case), "application/json"
        elif fmt == "md":
            body, mime = export.to_markdown(results, case), "text/markdown"
        else:
            return Response("unknown format", status=400)
        return Response(body, mimetype=mime, headers={"Content-Disposition": f'attachment; filename="ioc-{slug}.{fmt}"'})

    return app


def serve(host: str = "127.0.0.1", port: int = 5000) -> None:
    create_app().run(host=host, port=port, debug=os.environ.get("IOCDASH_DEBUG") == "1")
