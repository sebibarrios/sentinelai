from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.db.session import get_db

router = APIRouter(tags=["health"])


@router.get("/health")
def health(db: Session = Depends(get_db)) -> JSONResponse:
    try:
        db.execute(text("SELECT 1"))
        # The knowledge base needs pgvector; report it so a misconfigured database is
        # caught at deploy time, not when someone first asks the assistant a question.
        vector = db.scalar(text("SELECT 1 FROM pg_extension WHERE extname = 'vector'"))
        if not vector:
            return JSONResponse(
                {"status": "degraded", "database": "ok", "vector_search": "missing"},
                status_code=503,
            )
        return JSONResponse({"status": "ok", "database": "ok", "vector_search": "ok"})
    except Exception:
        return JSONResponse({"status": "degraded", "database": "unreachable"}, status_code=503)
