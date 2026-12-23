import os
import unittest
import uuid

os.environ.setdefault("SECRET_KEY", "dena-verification-test-only")
os.environ.setdefault("DATABASE_URL", "postgresql+asyncpg://test:test@localhost/test")

from fastapi import FastAPI, HTTPException
from httpx import ASGITransport, AsyncClient
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.ext.compiler import compiles

from browser_sessions import browser_session
from dena_verification import dena_verification_router
from models import AccountIdentityLink, BrowserSession, DenaFaceVerification, User, Website, WebsiteUser
from security import create_access_token, safe_decode_token


@compiles(JSONB, "sqlite")
def sqlite_json(type_, compiler, **kwargs):
    return "JSON"


class DenaVerificationTests(unittest.IsolatedAsyncioTestCase):
    async def test_approval_withdrawal_and_service_status(self):
        engine = create_async_engine("sqlite+aiosqlite://")
        try:
            async with engine.begin() as connection:
                for model in [User, Website, WebsiteUser, AccountIdentityLink, BrowserSession, DenaFaceVerification]:
                    await connection.run_sync(model.__table__.create)
            session_factory = async_sessionmaker(engine, expire_on_commit=False)
            async with session_factory() as db:
                applicant = User(id=uuid.uuid4(), email="applicant@example.test")
                operator = User(id=uuid.uuid4(), email="reviewer@example.test")
                db.add_all([applicant, operator])
                await db.commit()

                async def session_token(user):
                    access = create_access_token(str(user.id))
                    remembered, _ = await browser_session(db, access)
                    claim = safe_decode_token(remembered)
                    return create_access_token(str(user.id), extra_claims={"sid": claim["sid"], "auth_time": claim["auth_time"]})

                applicant_token = await session_token(applicant)
                operator_token = await session_token(operator)

                async def session():
                    yield db

                async def reviewer(token, _db):
                    if token != operator_token:
                        raise HTTPException(403, "Reviewer required.")
                    return operator.id

                async def service(token, _db):
                    if token != "fixture-service":
                        raise HTTPException(403, "Service required.")

                app = FastAPI()
                app.include_router(dena_verification_router(
                    session, lambda req: req.headers.get("Authorization", "").removeprefix("Bearer "), reviewer, service,
                ))
                async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
                    def headers(token):
                        return {"Authorization": "Bearer " + token}
                    prefix = "/auth/dena-verification/"
                    row = await client.post(prefix + "request", headers=headers(applicant_token))
                    self.assertEqual(row.status_code, 200)
                    approval = {"code": row.json()["code"], "confirmedLivePhotoId": True}
                    denied = await client.post(prefix + "approve", headers=headers(applicant_token), json=approval)
                    self.assertEqual(denied.status_code, 403)
                    approved = await client.post(prefix + "approve", headers=headers(operator_token), json=approval)
                    self.assertEqual(approved.status_code, 200)
                    payload = {"userIds": [str(applicant.id)]}
                    verified = await client.post(prefix + "eligible", headers=headers("fixture-service"), json=payload)
                    self.assertEqual(verified.json(), {"verifiedUserIds": [str(applicant.id)]})
                    await client.post(prefix + "withdraw", headers=headers(applicant_token))
                    excluded = await client.post(prefix + "eligible", headers=headers("fixture-service"), json=payload)
                    self.assertEqual(excluded.json(), {"verifiedUserIds": []})
        finally:
            await engine.dispose()
