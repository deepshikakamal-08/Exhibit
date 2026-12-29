"""Start the engine: python -m engine. Only this laptop can reach it."""
import uvicorn

from . import config as c

if __name__ == "__main__":
    uvicorn.run("engine.api:app", host="127.0.0.1", port=c.PORT)
