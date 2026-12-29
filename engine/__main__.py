"""Start the engine: python -m engine. Only this laptop can reach it."""
import uvicorn

from . import config as c

if __name__ == "__main__":
    print(f"\nEXHIBIT A: open http://127.0.0.1:{c.PORT}\n", flush=True)
    uvicorn.run("engine.api:app", host="127.0.0.1", port=c.PORT, log_level="warning")
