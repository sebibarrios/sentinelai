from fastapi import APIRouter

from app.api.v1 import (
    ai,
    alerts,
    assistant,
    audit,
    auth,
    dashboard,
    evaluations,
    events,
    health,
    incidents,
    investigations,
    jobs,
    knowledge,
    reports,
    system,
    uploads,
    users,
)

api_router = APIRouter(prefix="/api/v1")
ROUTERS = (
    health,
    auth,
    users,
    dashboard,
    incidents,
    investigations,
    reports,
    uploads,
    events,
    alerts,
    ai,
    assistant,
    knowledge,
    audit,
    jobs,
    evaluations,
)
for module in (*ROUTERS, system):
    api_router.include_router(module.router)
