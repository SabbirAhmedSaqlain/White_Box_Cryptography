"""Pydantic request/response models for the WBC provisioning API."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class RegisterRequest(BaseModel):
    name: str = Field(..., description="Human-readable device label")
    device_id: str | None = Field(
        None, description="Optional client-supplied id; server assigns one if omitted"
    )


class ProvisionResponse(BaseModel):
    device_id: str
    name: str
    cipher: str
    key_version: int
    fingerprint: str = Field(..., description="Short hash identifying this exact blob")
    tables: dict[str, Any] = Field(..., description="White-box AES table set for this device")


class DeviceInfo(BaseModel):
    device_id: str
    name: str
    key_version: int
    fingerprint: str
    created_at: float
    provisioned_at: float
    last_seen: float | None


class ChallengeResponse(BaseModel):
    device_id: str
    nonce: str = Field(..., description="16-byte hex challenge to encrypt with the white-box")


class VerifyRequest(BaseModel):
    nonce: str = Field(..., description="The challenge that was issued")
    ciphertext: str = Field(..., description="hex(white_box_AES(nonce)) computed on device")


class VerifyResponse(BaseModel):
    device_id: str
    verified: bool
    detail: str


class RotateResponse(BaseModel):
    key_version: int
    detail: str
