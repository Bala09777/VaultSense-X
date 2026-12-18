"""
VaultSense X - Backend Application
Data and Endpoint Security Platform
"""

from fastapi import FastAPI
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError

from database.connection import engine, DB_PATH
from database.models import (
    Endpoint,
    ProtectedFile,
    FileEvent,
    SecurityAlert,
    AuditLog
)

APP_NAME = "VaultSense X"
VERSION = "0.1.0"
SCHEMA_VERSION = 1

app = FastAPI(
    title=APP_NAME,
    version=VERSION,
    description="Data and Endpoint Security Platform"
)

MODELS = (
    Endpoint,
    ProtectedFile,
    FileEvent,
    SecurityAlert,
    AuditLog
)


def unavailable(reason):
    return JSONResponse(
        status_code=503,
        content={
            "application": APP_NAME,
            "status": "NOT_READY",
            "reason": reason
        }
    )


@app.get("/")
def root():
    return {
        "application": APP_NAME,
        "version": VERSION,
        "health_endpoint": "/api/health"
    }


@app.get("/api/health")
def health_check():
    try:
        if not DB_PATH.is_file() or DB_PATH.is_symlink():
            return unavailable("DATABASE_FILE_UNAVAILABLE")

        with engine.connect() as conn:

            result = conn.exec_driver_sql(
                "SELECT 1"
            ).scalar_one()

            schema = conn.exec_driver_sql(
                "PRAGMA user_version"
            ).scalar_one()

            foreign_keys = conn.exec_driver_sql(
                "PRAGMA foreign_keys"
            ).scalar_one()

            if result != 1:
                return unavailable("DATABASE_CHECK_FAILED")

            if schema != SCHEMA_VERSION:
                return unavailable("SCHEMA_VERSION_MISMATCH")

            if foreign_keys != 1:
                return unavailable("FOREIGN_KEYS_DISABLED")

            for model in MODELS:
                query = model.__table__.select().limit(0)
                conn.execute(query).close()

            return {
                "application": APP_NAME,
                "version": VERSION,
                "status": "HEALTHY",
                "database": "ONLINE",
                "database_type": "SQLite",
                "schema_version": schema,
                "tables_verified": len(MODELS),
                "foreign_keys": bool(foreign_keys)
            }

    except (SQLAlchemyError, OSError):
        return unavailable("DATABASE_UNAVAILABLE")
