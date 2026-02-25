import os
import re
import secrets
import sqlite3
import uuid
from contextlib import closing
from datetime import datetime, timezone
from typing import Optional

import pyotp
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field


DB_PATH = os.getenv("DB_PATH", "f2a.db")
OTP_INTERVAL_SECONDS = int(os.getenv("OTP_INTERVAL_SECONDS", "60"))
OTP_DIGITS = int(os.getenv("OTP_DIGITS", "6"))
OTP_ALLOWED_DRIFT_STEPS = int(os.getenv("OTP_ALLOWED_DRIFT_STEPS", "1"))
CODE_PATTERN = re.compile(rf"^\d{{{OTP_DIGITS}}}$")

app = FastAPI(title="ESP32 F2A Backend", version="1.0.0")


class DeviceCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=120)


class DeviceCreateResponse(BaseModel):
    device_id: str
    name: str
    secret: str
    interval_seconds: int
    digits: int
    created_at: str


class OtpVerifyRequest(BaseModel):
    device_id: str = Field(min_length=1)
    code: str = Field(min_length=6, max_length=8)


class OtpVerifyResponse(BaseModel):
    valid: bool
    message: str
    server_time_utc: str
    expires_in_seconds: int


class DebugCodeResponse(BaseModel):
    device_id: str
    code: str
    server_time_utc: str
    expires_in_seconds: int


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def create_tables() -> None:
    with closing(get_conn()) as conn, conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS devices (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                secret TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS verification_attempts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id TEXT NOT NULL,
                code TEXT NOT NULL,
                success INTEGER NOT NULL,
                reason TEXT NOT NULL,
                checked_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS used_totp_steps (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id TEXT NOT NULL,
                time_step INTEGER NOT NULL,
                used_at TEXT NOT NULL,
                UNIQUE(device_id, time_step)
            )
            """
        )


def validate_settings() -> None:
    if OTP_INTERVAL_SECONDS <= 0:
        raise RuntimeError("OTP_INTERVAL_SECONDS debe ser mayor a 0")
    if OTP_DIGITS < 6 or OTP_DIGITS > 8:
        raise RuntimeError("OTP_DIGITS debe estar entre 6 y 8")
    if OTP_ALLOWED_DRIFT_STEPS < 0:
        raise RuntimeError("OTP_ALLOWED_DRIFT_STEPS no puede ser negativo")


@app.on_event("startup")
def on_startup() -> None:
    validate_settings()
    create_tables()


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "time_utc": utc_now().isoformat()}


@app.post("/devices", response_model=DeviceCreateResponse)
def create_device(payload: DeviceCreateRequest) -> DeviceCreateResponse:
    device_id = str(uuid.uuid4())
    secret = pyotp.random_base32()
    now_iso = utc_now().isoformat()

    with closing(get_conn()) as conn, conn:
        conn.execute(
            "INSERT INTO devices (id, name, secret, created_at) VALUES (?, ?, ?, ?)",
            (device_id, payload.name, secret, now_iso),
        )

    return DeviceCreateResponse(
        device_id=device_id,
        name=payload.name,
        secret=secret,
        interval_seconds=OTP_INTERVAL_SECONDS,
        digits=OTP_DIGITS,
        created_at=now_iso,
    )


def get_device_secret(device_id: str) -> str:
    with closing(get_conn()) as conn:
        row = conn.execute(
            "SELECT secret FROM devices WHERE id = ?",
            (device_id,),
        ).fetchone()

    if not row:
        raise HTTPException(status_code=404, detail="Dispositivo no encontrado")
    return row["secret"]


def compute_expires_in_seconds(now_ts: int) -> int:
    elapsed = now_ts % OTP_INTERVAL_SECONDS
    remaining = OTP_INTERVAL_SECONDS - elapsed
    return remaining if remaining > 0 else OTP_INTERVAL_SECONDS


def find_matching_step(
    totp: pyotp.TOTP, code: str, now_ts: int
) -> Optional[int]:
    current_step = now_ts // OTP_INTERVAL_SECONDS
    for drift in range(-OTP_ALLOWED_DRIFT_STEPS, OTP_ALLOWED_DRIFT_STEPS + 1):
        step = current_step + drift
        candidate = totp.at(step * OTP_INTERVAL_SECONDS)
        if secrets.compare_digest(candidate, code):
            return step
    return None


def log_attempt(device_id: str, code: str, success: bool, reason: str) -> None:
    with closing(get_conn()) as conn, conn:
        conn.execute(
            """
            INSERT INTO verification_attempts (device_id, code, success, reason, checked_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (device_id, code, int(success), reason, utc_now().isoformat()),
        )


@app.post("/otp/verify", response_model=OtpVerifyResponse)
def verify_otp(payload: OtpVerifyRequest) -> OtpVerifyResponse:
    code = payload.code.strip()
    if not CODE_PATTERN.match(code):
        raise HTTPException(status_code=400, detail="Formato de codigo invalido")

    secret = get_device_secret(payload.device_id)
    totp = pyotp.TOTP(secret, digits=OTP_DIGITS, interval=OTP_INTERVAL_SECONDS)
    now_ts = int(utc_now().timestamp())
    expires_in = compute_expires_in_seconds(now_ts)

    matched_step = find_matching_step(totp, code, now_ts)
    if matched_step is None:
        log_attempt(payload.device_id, code, False, "invalid_code")
        return OtpVerifyResponse(
            valid=False,
            message="Codigo invalido o expirado",
            server_time_utc=utc_now().isoformat(),
            expires_in_seconds=expires_in,
        )

    with closing(get_conn()) as conn, conn:
        used = conn.execute(
            "SELECT 1 FROM used_totp_steps WHERE device_id = ? AND time_step = ?",
            (payload.device_id, matched_step),
        ).fetchone()
        if used:
            log_attempt(payload.device_id, code, False, "reused_code")
            return OtpVerifyResponse(
                valid=False,
                message="Codigo ya utilizado",
                server_time_utc=utc_now().isoformat(),
                expires_in_seconds=expires_in,
            )

        conn.execute(
            "INSERT INTO used_totp_steps (device_id, time_step, used_at) VALUES (?, ?, ?)",
            (payload.device_id, matched_step, utc_now().isoformat()),
        )

    log_attempt(payload.device_id, code, True, "ok")
    return OtpVerifyResponse(
        valid=True,
        message="Codigo valido",
        server_time_utc=utc_now().isoformat(),
        expires_in_seconds=expires_in,
    )


@app.get("/devices/{device_id}/debug/current-code", response_model=DebugCodeResponse)
def debug_current_code(device_id: str) -> DebugCodeResponse:
    secret = get_device_secret(device_id)
    totp = pyotp.TOTP(secret, digits=OTP_DIGITS, interval=OTP_INTERVAL_SECONDS)

    now = utc_now()
    now_ts = int(now.timestamp())
    code = totp.now()

    return DebugCodeResponse(
        device_id=device_id,
        code=code,
        server_time_utc=now.isoformat(),
        expires_in_seconds=compute_expires_in_seconds(now_ts),
    )
