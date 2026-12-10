from fastapi import APIRouter

from app.api.v1 import (
    ai,
    alerts,
    audit,
    auth,
    dashboard,
    events,
    health,
    incidents,
    jobs,
    system,
    uploads,
    users,
)

api_router = APIRouter(prefix="/api/v1")
ROUTERS = (health, auth, users, dashboard, incidents, uploads, events, alerts, ai, audit, jobs)
for module in (*ROUTERS, system):
    api_router.include_router(module.router)
