"""Who may talk to the engine: only its own screen, on this laptop.

Another website open in the same browser can send requests to 127.0.0.1 too, or point its own name there. The browser tells both apart:
Host is the name in the address bar, and Origin is the site that a request comes from.
"""
from starlette.responses import JSONResponse

NAMES = ("127.0.0.1", "localhost")


class OnlyThisLaptop:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            problem = refused(scope)
            if problem:
                await JSONResponse({"detail": problem}, 403)(scope, receive, send)
                return
        await self.app(scope, receive, send)


def refused(scope):
    """Why this request is refused, or None. The port is the one the engine really listens on."""
    own = {f"{name}:{scope['server'][1]}" for name in NAMES}
    hosts, origins = ([value.decode("latin-1").lower() for name, value in scope["headers"] if name == wanted] for wanted in (b"host", b"origin"))
    if len(hosts) != 1 or hosts[0] not in own:
        return "Open the engine as 127.0.0.1 or localhost, on this laptop."
    # Browsers always send an Origin with a POST from another site. Commands such as curl send none
    if scope["method"] not in ("GET", "HEAD") and any(o not in {f"http://{x}" for x in own} for o in origins):
        return "This request came from another website, so it was refused."
    return None
