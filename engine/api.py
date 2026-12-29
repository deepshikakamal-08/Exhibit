"""Web API for Exhibit A. Text in the answers comes from untrusted logs: screens must show it as text, not HTML."""
import json
import mimetypes
from itertools import chain

from fastapi import FastAPI, HTTPException, UploadFile
from fastapi.responses import StreamingResponse
from fastapi.staticfiles import StaticFiles

from . import cases, report
from . import config as c
from .analyse import CaseError

mimetypes.add_type("text/javascript", ".js")  # some Windows setups register .js as plain text
app = FastAPI(title="Exhibit A engine")


def answer(get_files, stream):
    """The finished case, or with stream=true one JSON line per finished step and the case as the last line."""
    try:
        steps = cases.create_steps(get_files())
        first = next(steps)  # problems with the upload show up before the first step ends
    except CaseError as problem:
        raise HTTPException(400, str(problem))
    if not stream:
        *_, (_, case) = steps
        return case
    lines = (json.dumps({"step": name, "value": value}) + "\n" for name, value in chain([first], steps))
    return StreamingResponse(lines, media_type="application/x-ndjson")


@app.post("/cases")
def upload(files: list[UploadFile], stream: bool = False):
    return answer(lambda: [(f.filename or "", f.file.read(c.MAX_FILE_BYTES + 1)) for f in files[:c.MAX_FILES + 1]], stream)


@app.post("/cases/live")
def live(stream: bool = False):
    return answer(cases.snapshot, stream)


@app.get("/live")
def live_status():
    return cases.live_status()


@app.get("/cases/{case_id}")
def get_case(case_id: str):
    case = cases.report_case(case_id)
    if not case:
        raise HTTPException(404, "No such case")
    return case


@app.post("/cases/{case_id}/report")
def write_report(case_id: str):
    return report.write(get_case(case_id))


if c.WEB.is_dir():
    app.mount("/", StaticFiles(directory=c.WEB, html=True))
else:
    @app.get("/")
    def not_built():
        return {"detail": "The web screen is not built. In the web folder run: npm ci, then npm run build"}
