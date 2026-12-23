from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import BigInteger, CheckConstraint, Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint, Index, text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, validates

from encrypted_json import EncryptedJSONB


class Base(DeclarativeBase):
    pass


class NormalizedEmail:
    @validates('email')
    def normalized_email(self, _key, value):
        return value.strip().lower()


class User(NormalizedEmail, Base):
    __tablename__ = "users"
    __table_args__ = (Index("uq_users_email_normalized", text("lower(trim(email))"), unique=True),)

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    email: Mapped[str] = mapped_column(String(320), unique=True, index=True)
    hashed_password: Mapped[str | None] = mapped_column(Text, nullable=True)
    full_name: Mapped[str | None] = mapped_column(String(200), nullable=True)

    provider: Mapped[str | None] = mapped_column(String(50), nullable=True)
    provider_account_id: Mapped[str | None] = mapped_column(String(200), nullable=True)

    identity_data: Mapped[dict] = mapped_column(EncryptedJSONB, default=dict)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=datetime.utcnow)


class Website(Base):
    __tablename__ = "websites"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    owner_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id"), index=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    slug: Mapped[str] = mapped_column(String(120), unique=True, index=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    login_hosts: Mapped[list[str]] = mapped_column(JSONB, default=list)
    allowed_redirect_origins: Mapped[list[str]] = mapped_column(JSONB, default=list)
    branding: Mapped[dict] = mapped_column(JSONB, default=dict)
    user_schema: Mapped[dict] = mapped_column(JSONB, default=dict)
    max_users: Mapped[int] = mapped_column(Integer, default=10)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=datetime.utcnow)


class WebsiteUser(NormalizedEmail, Base):
    __tablename__ = "website_users"
    __table_args__ = (
        UniqueConstraint("website_id", "email", name="uq_website_users_website_email"),
        Index("uq_website_users_email_normalized", "website_id", text("lower(trim(email))"), unique=True),
        UniqueConstraint(
            "website_id",
            "provider",
            "provider_account_id",
            name="uq_website_users_provider_account",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    website_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("websites.id"), index=True)
    email: Mapped[str] = mapped_column(String(320), index=True)
    hashed_password: Mapped[str | None] = mapped_column(Text, nullable=True)
    full_name: Mapped[str | None] = mapped_column(String(200), nullable=True)
    provider: Mapped[str | None] = mapped_column(String(50), nullable=True)
    provider_account_id: Mapped[str | None] = mapped_column(String(200), nullable=True)
    identity_data: Mapped[dict] = mapped_column(EncryptedJSONB, default=dict)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=datetime.utcnow)


class UserAPIToken(Base):
    __tablename__ = "user_api_tokens"
    __table_args__ = (
        UniqueConstraint("owner_id", "name", name="uq_user_api_tokens_owner_name"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    owner_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id"), index=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(128), nullable=False, unique=True, index=True)
    scope: Mapped[str] = mapped_column(String(50), default="service")
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=datetime.utcnow)


class SystemSetting(Base):
    __tablename__ = "system_settings"

    key: Mapped[str] = mapped_column(String(120), primary_key=True)
    value: Mapped[dict] = mapped_column(JSONB, default=dict)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=datetime.utcnow)


class PortalSsoRequest(Base):
    __tablename__ = "portal_sso_requests"
    auth_time: Mapped[int | None] = mapped_column(Integer, nullable=True)
    id: Mapped[str] = mapped_column(String(100), primary_key=True)
    browser_hash: Mapped[str] = mapped_column(String(64))
    origin: Mapped[str] = mapped_column(Text)
    next: Mapped[str] = mapped_column(Text)
    website_id: Mapped[str] = mapped_column(String(100))
    app: Mapped[str] = mapped_column(String(120))
    subject: Mapped[str | None] = mapped_column(Text, nullable=True)
    code_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    expires_at: Mapped[int] = mapped_column(Integer, index=True)


class PortalDesktopRequest(Base):
    __tablename__ = 'portal_desktop_requests'
    id: Mapped[str] = mapped_column(String(100), primary_key=True)
    redirect_uri: Mapped[str] = mapped_column(Text)
    challenge: Mapped[str] = mapped_column(String(43))
    state: Mapped[str] = mapped_column(String(128))
    expires_at: Mapped[int] = mapped_column(Integer, index=True)


class PortalSsoLimit(Base):
    __tablename__ = 'portal_sso_limits'
    ip_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    window_start: Mapped[int] = mapped_column(Integer)
    requests: Mapped[int] = mapped_column(Integer)


class AccountIdentityLink(Base):
    __tablename__ = 'account_identity_links'
    subject: Mapped[str] = mapped_column(Text, primary_key=True)
    canonical_user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey('users.id'), index=True)
    website_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey('websites.id'))
    website_user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey('website_users.id'), unique=True)
    linked_at: Mapped[str] = mapped_column(Text)


class AccountIdentityLinkPreview(Base):
    __tablename__ = 'account_identity_link_previews'
    id: Mapped[str] = mapped_column(Text, primary_key=True)
    canonical_user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey('users.id'))
    subject: Mapped[str] = mapped_column(Text)
    website_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey('websites.id'))
    website_user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey('website_users.id'))
    proof_hash: Mapped[str] = mapped_column(Text)
    expires_at: Mapped[int] = mapped_column(Integer)
    applied_at: Mapped[str | None] = mapped_column(Text, nullable=True)


class AccountIdentityLinkRequest(Base):
    __tablename__ = 'account_identity_link_requests'
    id: Mapped[str] = mapped_column(Text, primary_key=True)
    canonical_user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey('users.id'))
    website_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey('websites.id'))
    browser_hash: Mapped[str] = mapped_column(Text, unique=True)
    primary_proof_hash: Mapped[str] = mapped_column(Text)
    expires_at: Mapped[int] = mapped_column(Integer)
    subject: Mapped[str | None] = mapped_column(Text, nullable=True)
    used_at: Mapped[str | None] = mapped_column(Text, nullable=True)

class BrowserSession(Base):
    __tablename__ = 'browser_sessions'
    __table_args__ = (CheckConstraint('(owner_id IS NOT NULL AND website_user_id IS NULL AND website_id IS NULL) OR (owner_id IS NULL AND website_user_id IS NOT NULL AND website_id IS NOT NULL)'),)
    id_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    owner_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), nullable=True)
    website_user_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey('website_users.id', ondelete='CASCADE'), nullable=True)
    website_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey('websites.id', ondelete='CASCADE'), nullable=True)
    created_at: Mapped[int] = mapped_column(Integer)
    expires_at: Mapped[int] = mapped_column(Integer, index=True)
    absolute_expires_at: Mapped[int] = mapped_column(Integer)


class DenaFaceVerification(Base):
    __tablename__ = "dena_face_verifications"

    subject: Mapped[str] = mapped_column(Text, primary_key=True)
    canonical_user_id: Mapped[str] = mapped_column(Text, index=True)
    review_code_hash: Mapped[str | None] = mapped_column(Text, unique=True)
    review_expires_at: Mapped[int | None] = mapped_column(BigInteger)
    verified_at: Mapped[int | None] = mapped_column(BigInteger)
    reviewer_id: Mapped[str | None] = mapped_column(Text)
    revoked_at: Mapped[int | None] = mapped_column(BigInteger)
    revoked_by: Mapped[str | None] = mapped_column(Text)
