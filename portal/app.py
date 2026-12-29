"""Fake exam portal: a login page and a marks page. Demo system, fake data."""
import os
import secrets
import subprocess
import sys
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI, Form, Request
from fastapi.responses import RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware

from . import config as c
from . import logs, marks

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(SessionMiddleware, secret_key=secrets.token_hex(32))  # new key each start, never stored
templates = Jinja2Templates(Path(__file__).parent / "templates")


def log(request, response, action, user, file_action, path, pid=None, ppid=None, command=None):
    size = len(response.body) + sum(len(k) + len(v) + 4 for k, v in response.raw_headers)
    dst_ip, dst_port = request.scope["server"]
    logs.write({
        "action": action, "user": user, "file_action": file_action, "path": path,
        "src_ip": request.client.host, "src_port": request.client.port,
        "dst_ip": dst_ip, "dst_port": dst_port, "bytes": size,
        "pid": pid or os.getpid(), "ppid": ppid or os.getppid(),
        "command": command or f"portal {action}",
    })
    return response


def login_page(request, error="", username="", status=200):
    return templates.TemplateResponse(request, "login.html", {
        "hint": c.HINT, "error": error, "username": username}, status_code=status)


def marks_page(request, user, message="", status=200):
    return templates.TemplateResponse(request, "marks.html", {
        "user": user, "rows": marks.read_marks(), "subjects": c.SUBJECTS, "message": message}, status_code=status,
        # Without this, a phone may show a saved copy on refresh or Back, and that view is never logged
        headers={"Cache-Control": "no-store"})


@app.get("/")
def show_login(request: Request):
    return login_page(request)


@app.post("/login")
def login(request: Request, username: str = Form(""), password: str = Form("")):
    user = logs.clean(username)
    if marks.password_ok(user, password):
        request.session["user"] = user
        return log(request, RedirectResponse("/marks", 303), "login_ok", user, "read", "data/users.json")
    page = login_page(request, "Wrong user name or password", username[:64], 401)
    return log(request, page, "login_failed", user, "read", "data/users.json")


@app.get("/marks")
def view_marks(request: Request):
    user = request.session.get("user")
    if not user:
        return RedirectResponse("/", 303)
    page = marks_page(request, user, request.session.pop("message", ""))
    return log(request, page, "view_marks", user, "read", "data/marks.csv")


@app.post("/edit")
def edit_mark(request: Request, student: str = Form(""), subject: str = Form(""), mark: str = Form("")):
    user = request.session.get("user")
    if not user:
        return RedirectResponse("/", 303)
    valid = mark.isascii() and mark.isdigit() and len(mark) <= 3 and int(mark) <= 100
    if student not in c.STUDENTS or subject not in c.SUBJECTS or not valid:
        return marks_page(request, user, "Not saved: choose a student, a subject and a mark from 0 to 100", 400)
    marks.set_mark(student, subject, int(mark))
    request.session["message"] = f"Saved: {student} {subject} is now {int(mark)}"
    # Go back to the marks page, so a refresh there is logged as a view and does not send the edit again
    return log(request, RedirectResponse("/marks", 303), "edit_mark", user, "modify", f"data/marks.csv#{student}.{subject}")


@app.get("/download")
def download_marks(request: Request):
    user = request.session.get("user")
    if not user:
        return RedirectResponse("/", 303)
    name = f"marks_{datetime.now(c.IST):%Y%m%d_%H%M%S}_{secrets.token_hex(2)}.zip"
    target = c.EXPORTS / name
    args = ["python.exe", "portal/zip_marks.py", str(c.MARKS), str(target)]
    if c.DATA.is_relative_to(c.ROOT):  # short relative paths, so the log is easy to read
        args[2:] = [p.relative_to(c.ROOT).as_posix() for p in (c.MARKS, target)]
    # A real child process: its real pid and command go into process.jsonl
    child = subprocess.Popen(args, executable=sys.executable, cwd=c.ROOT, stderr=subprocess.PIPE)
    _, error = child.communicate(timeout=30)
    if child.returncode != 0:
        raise RuntimeError(f"zip process failed: {error.decode(errors='replace')}")
    response = Response(target.read_bytes(), media_type="application/zip",
                        headers={"Content-Disposition": f'attachment; filename="{name}"'})
    return log(request, response, "download_marks", user, "export", f"data/exports/{name}",
               pid=child.pid, ppid=os.getpid(), command=subprocess.list2cmdline(args))
