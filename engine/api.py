"""Web API for Exhibit A. Text in the answers comes from untrusted logs: screens must show it as text, not HTML."""
import mimetypes

from fastapi import FastAPI, HTTPException, UploadFile
from fastapi.staticfiles import StaticFiles

from . import cases
from . import config as c
from .analyse import CaseError

mimetypes.add_type("text/javascript", ".js")  # some Windows setups register .js as plain text
app = FastAPI(title="Exhibit A engine")


@app.post("/cases")
def upload(files: list[UploadFile]):
    try:
        return cases.create([(f.filename or "", f.file.read(c.MAX_FILE_BYTES + 1)) for f in files[:c.MAX_FILES + 1]])
    except CaseError as problem:
        raise HTTPException(400, str(problem))


@app.post("/cases/live")
def live():
    try:
        return cases.create(cases.snapshot())
    except CaseError as problem:
        raise HTTPException(400, str(problem))


@app.get("/cases/{case_id}")
def get_case(case_id: str):
    case = cases.report_case(case_id)
    if not case:
        raise HTTPException(404, "No such case")
    return case


if c.WEB.is_dir():
    app.mount("/", StaticFiles(directory=c.WEB, html=True))
else:
    @app.get("/")
    def not_built():
        return {"detail": "The web screen is not built. In the web folder run: npm ci, then npm run build"}
