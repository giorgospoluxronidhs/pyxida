from __future__ import annotations

from fastapi import APIRouter

from app.api.v1 import admin_audit, admin_metrics, admin_users, auth, chat, conversations, documents, health

api_router = APIRouter(prefix="/api/v1")
for module in (auth, chat, conversations, documents, admin_users, admin_metrics, admin_audit, health):
    api_router.include_router(module.router)
