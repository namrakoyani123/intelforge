"""Per-browser session isolation for investigations."""

from fastapi import Header, HTTPException

SESSION_HEADER = "X-IntelForge-Session"


def get_session_id(
    x_intelforge_session: str | None = Header(default=None, alias=SESSION_HEADER),
) -> str:
    if not x_intelforge_session or len(x_intelforge_session.strip()) < 8:
        raise HTTPException(
            status_code=400,
            detail="Missing session. Refresh the page to start a private workspace.",
        )
    return x_intelforge_session.strip()
