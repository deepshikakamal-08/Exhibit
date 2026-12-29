"""Web API for Exhibit A. Text in the answers comes from untrusted logs: screens must show it as text, not HTML."""
import json
import mimetypes
import sqlite3
from itertools import chain
from typing import Annotated

from fastapi import Body, FastAPI, HTTPException, Query, UploadFile
from fastapi.responses import JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from . import cases, report
from . import config as c
from .analyse import CaseError
from .guard import OnlyThisLaptop
from .search import SearchError

mimetypes.add_type("text/javascript", ".js")  # some Windows setups register .js as plain text


class PlainJson(JSONResponse):
    """Plain ASCII, so a log line with half a character in it can still be sent. One such line must not hide a whole case."""

    def render(self, content):
        return json.dumps(content, allow_nan=False, separators=(",", ":")).encode()


app = FastAPI(title="Exhibit A engine", default_response_class=PlainJson)
app.add_middleware(OnlyThisLaptop)


def answer(get_files, stream, short):
    """The finished case, or with stream=true one JSON line per finished step and the case as the last line."""
    try:
        steps = cases.create_steps(get_files(), short)
        first = next(steps)  # problems with the upload show up before the first step ends
    except CaseError as problem:
        raise HTTPException(400, str(problem))
    if not stream:
        *_, (_, case) = steps
        return case
    lines = (json.dumps({"step": name, "value": value}) + "\n" for name, value in chain([first], steps))
    return StreamingResponse(lines, media_type="application/x-ndjson")


@app.post("/cases")
def upload(files: list[UploadFile], stream: bool = False, short: bool = False):
    return answer(lambda: [(f.filename or "", cases.read_upload(f.file)) for f in files[:c.MAX_FILES + 1]], stream, short)


@app.post("/cases/live")
def live(stream: bool = False, short: bool = False):
    return answer(cases.snapshot, stream, short)


@app.get("/live")
def live_status():
    return cases.live_status()


@app.exception_handler(sqlite3.Error)
def database_problem(request, problem):
    return PlainJson({"detail": f"The database of saved cases cannot be read ({problem}). New logs can still be investigated."}, 503)


@app.exception_handler(ValueError)
def wrong_request(request, problem):
    if not isinstance(problem, (CaseError, SearchError)):  # only these two have messages meant for the screen
        raise problem
    return PlainJson({"detail": str(problem)}, 400)


def found(answered):
    if answered is None:
        raise HTTPException(404, "No such case")
    return answered


@app.get("/cases")
def past_cases():
    return cases.past()


@app.get("/cases/{case_id}")
def get_case(case_id: str, short: bool = False):
    return found(cases.report_case(case_id, short))


@app.get("/cases/{case_id}/events")
def events(case_id: str, search: str = "", flagged: bool = False, page: Annotated[int, Query(ge=0, le=10**6)] = 0):
    """One page of lines, in time order. The search language is in search.py."""
    return found(cases.page(case_id, search, flagged, page))


@app.get("/cases/{case_id}/missing")
def missing_lines(case_id: str, before: str):
    """Lines of the previous run that are gone, for the screen. It is asked after the analysis, which never uses an earlier run."""
    return found(cases.gone_since(before, case_id))


@app.post("/cases/{case_id}/lines")
def some_lines(case_id: str, ids: Annotated[list[str], Body(max_length=1000)]):
    """Lines by their id, for evidence that is not on the screen yet."""
    return {"events": found(cases.lines(case_id, ids))}


@app.post("/cases/{case_id}/report")
def write_report(case_id: str):
    return report.write(get_case(case_id))


if c.WEB.is_dir():
    app.mount("/", StaticFiles(directory=c.WEB, html=True))
else:
    @app.get("/")
    def not_built():
        return {"detail": "The web screen is not built. In the web folder run: npm ci, then npm run build"}
