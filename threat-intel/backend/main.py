"""FastAPI application and scheduled global threat intelligence collection."""

from __future__ import annotations

import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Literal

from apscheduler.schedulers.background import BackgroundScheduler
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware

from collector import run_collection_cycle
from db import get_stats, init_db, query_threats

load_dotenv(Path(__file__).with_name(".env"))
logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
LOGGER = logging.getLogger("threat_intel")
SCHEDULER = BackgroundScheduler(timezone="UTC")


def _configured_origins() -> list[str]:
    """Parse the explicitly configured browser origins."""
    raw_origins = os.getenv(
        "CORS_ORIGINS",
        "http://localhost:5173,http://127.0.0.1:5173",
    )
    return [
        origin.strip().rstrip("/")
        for origin in raw_origins.split(",")
        if origin.strip()
    ]


@asynccontextmanager
async def lifespan(_: FastAPI):
    """Initialize storage and start the immediate/recurring collector job."""
    init_db()
    SCHEDULER.add_job(
        run_collection_cycle,
        trigger="interval",
        minutes=30,
        next_run_time=None,
        id="threat-intelligence-collection",
        replace_existing=True,
        max_instances=1,
        coalesce=True,
    )
    SCHEDULER.start()
    SCHEDULER.add_job(
        run_collection_cycle,
        trigger="date",
        id="threat-intelligence-initial-collection",
    )
    try:
        yield
    finally:
        SCHEDULER.shutdown(wait=False)


app = FastAPI(
    title="ZeroShield Global Threat Intelligence",
    description="Public threat feeds collected into a local SQLite database.",
    version="1.0.0",
    lifespan=lifespan,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=_configured_origins(),
    allow_credentials=False,
    allow_methods=["GET"],
    allow_headers=["*"],
)


@app.get("/threats")
def get_threats(
    threat_type: Literal["vulnerability", "news", "ioc"] | None = Query(
        default=None,
        alias="type",
    ),
    limit: int = Query(default=50, ge=1, le=200),
) -> list[dict[str, Any]]:
    """Return recent collected threats, optionally filtered by type."""
    try:
        return query_threats(threat_type, limit)
    except Exception as error:
        LOGGER.exception("Could not read threat records")
        raise HTTPException(
            status_code=503,
            detail="Threat intelligence storage is temporarily unavailable.",
        ) from error


@app.get("/stats")
def get_threat_stats() -> dict[str, Any]:
    """Return current dashboard summary counts and collection time."""
    try:
        return get_stats()
    except Exception as error:
        LOGGER.exception("Could not read threat statistics")
        raise HTTPException(
            status_code=503,
            detail="Threat intelligence statistics are temporarily unavailable.",
        ) from error


@app.get("/health")
def health() -> dict[str, str]:
    """Report that the API process is responsive."""
    return {"status": "ok"}
