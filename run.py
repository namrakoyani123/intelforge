"""IntelForge entry point."""

import os

import uvicorn

from backend.config import settings

if __name__ == "__main__":
    # Reload spawns extra processes on Windows and can leave stale servers
    # bound to the port after code changes. Opt in with INTELFORGE_RELOAD=1.
    use_reload = settings.reload or os.getenv("INTELFORGE_RELOAD") == "1"
    uvicorn.run(
        "backend.main:app",
        host=settings.host,
        port=settings.port,
        reload=use_reload,
    )
