"""IntelForge entry point."""

import os

import uvicorn

from backend.config import settings

if __name__ == "__main__":
    # Auto-reload for local dev; disabled on cloud (PORT is set by the host).
    use_reload = settings.reload or (
        not os.getenv("PORT") and settings.host in ("127.0.0.1", "localhost")
    )
    uvicorn.run(
        "backend.main:app",
        host=settings.host,
        port=settings.port,
        reload=use_reload,
    )
