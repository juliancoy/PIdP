import hashlib
import time
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import or_, select, update
from sqlalchemy.dialects.postgresql import insert

from account_identity import resolve_account_identity
from browser_sessions import validate_browser_session
from models import DenaFaceVerification
from security import safe_decode_token


class ReviewApproval(BaseModel):
    code: UUID
    confirmedLivePhotoId: bool = Field(strict=True)


class ReviewRevocation(BaseModel):
    canonicalUserId: str = Field(min_length=1, max_length=128)


class EligibilityLookup(BaseModel):
    userIds: list[str] = Field(max_length=100)



def dena_verification_router(get_session, bearer, get_reviewer, get_service_owner):
    router = APIRouter(prefix="/auth/dena-verification")
    records = DenaFaceVerification

    def response(value):
        return JSONResponse(value, headers={"Cache-Control": "no-store"})

    async def account(request, session):
        claims = await validate_browser_session(session, safe_decode_token(bearer(request)))
        if not claims or claims.get("token_use") == "browser_session" or not claims.get("sub"):
            raise HTTPException(401, "Sign in to verify your account.")
        subject = (f"website:{claims.get('website_id')}:{claims['sub']}"
                   if claims.get("actor_type") == "website_user" else f"owner:{claims['sub']}")
        return await resolve_account_identity(session, subject)

    async def reviewer_id(request, session):
        token = bearer(request)
        claims = await validate_browser_session(session, safe_decode_token(token))
        if (not claims or not claims.get("sid") or not claims.get("auth_time") or
                int(time.time()) - claims["auth_time"] > 900 or claims.get("token_use") == "browser_session"):
            raise HTTPException(401, "Sign in again before reviewing verification.")
        return str(await get_reviewer(token, session))

    async def verified_ids(session, ids):
        result = await session.execute(select(records).where(
            records.canonical_user_id.in_(ids), records.verified_at.is_not(None), records.revoked_at.is_(None)))
        verified = set()
        for row in result.scalars():
            if row.canonical_user_id in verified:
                continue
            try:
                identity = await resolve_account_identity(session, row.subject)
            except HTTPException as error:
                if error.status_code != 401:
                    raise
                continue
            if row.canonical_user_id == identity["canonical_user_id"]:
                verified.add(row.canonical_user_id)
        return sorted(verified)

    @router.get("/me")
    async def status(request: Request, session=Depends(get_session)):
        identity = await account(request, session)
        can_review = False
        if identity["account_subject"].startswith("owner:"):
            try:
                await get_reviewer(bearer(request), session)
                can_review = True
            except HTTPException as error:
                if error.status_code != 403:
                    raise
        return response({"verified": bool(await verified_ids(session, [identity["canonical_user_id"]])),
                         "canReview": can_review})

    @router.post("/request")
    async def create(request: Request, session=Depends(get_session)):
        identity = await account(request, session)
        code = str(uuid4())
        expires = int(time.time() * 1000) + 600_000
        request_values = dict(canonical_user_id=identity["canonical_user_id"],
                              review_code_hash=hashlib.sha256(code.encode()).hexdigest(), review_expires_at=expires)
        stmt = insert(records).values(subject=identity["account_subject"], **request_values)
        result = await session.execute(stmt.on_conflict_do_update(
            index_elements=[records.subject],
            set_={**request_values, "verified_at": None, "reviewer_id": None, "revoked_at": None, "revoked_by": None},
            where=or_(records.verified_at.is_(None), records.revoked_at.is_not(None),
                      records.canonical_user_id != identity["canonical_user_id"]),
        ).returning(records.subject))
        if result.scalar_one_or_none() is None:
            raise HTTPException(409, "This identity is already verified.")
        await session.commit()
        return response({"code": code, "expiresAt": expires})

    @router.post("/approve")
    async def approve(request: Request, body: ReviewApproval, session=Depends(get_session)):
        reviewer = await reviewer_id(request, session)
        if not body.confirmedLivePhotoId:
            raise HTTPException(400, "Confirm the in-person photo ID check.")
        hashed = hashlib.sha256(str(body.code).encode()).hexdigest()
        now = int(time.time() * 1000)
        result = await session.execute(select(records).where(
            records.review_code_hash == hashed, records.review_expires_at > now))
        row = result.scalar_one_or_none()
        if row is None:
            raise HTTPException(404, "Review code is invalid or expired.")
        identity = await resolve_account_identity(session, row.subject)
        if row.canonical_user_id != identity["canonical_user_id"]:
            raise HTTPException(409, "The account link changed. Ask for a new code.")
        if reviewer == row.canonical_user_id:
            raise HTTPException(403, "A reviewer cannot approve their own verification.")
        result = await session.execute(update(records).where(
            records.subject == row.subject, records.canonical_user_id == identity["canonical_user_id"],
            records.review_code_hash == hashed, records.review_expires_at > now,
        ).values(verified_at=now, reviewer_id=reviewer, revoked_at=None, revoked_by=None,
                 review_code_hash=None, review_expires_at=None).returning(records.subject))
        if result.scalar_one_or_none() is None:
            raise HTTPException(409, "Review code was replaced or consumed.")
        await session.commit()
        return response({"verified": True})

    async def withdraw_record(session, canonical_id, actor):
        await session.execute(update(records).where(
            records.canonical_user_id == canonical_id, records.revoked_at.is_(None),
        ).values(revoked_at=int(time.time() * 1000), revoked_by=actor,
                 review_code_hash=None, review_expires_at=None))
        await session.commit()
        return response({"revoked": True})

    @router.post("/withdraw")
    async def withdraw(request: Request, session=Depends(get_session)):
        identity = await account(request, session)
        canonical = identity["canonical_user_id"]
        return await withdraw_record(session, canonical, canonical)

    @router.post("/revoke")
    async def revoke(request: Request, body: ReviewRevocation, session=Depends(get_session)):
        reviewer = await reviewer_id(request, session)
        return await withdraw_record(session, body.canonicalUserId, reviewer)

    @router.post("/eligible")
    async def eligible(request: Request, body: EligibilityLookup, session=Depends(get_session)):
        await get_service_owner(bearer(request), session)
        ids = body.userIds
        if any(not item or len(item) > 128 for item in ids):
            raise HTTPException(400, "Supply up to 100 canonical account IDs.")
        return response({"verifiedUserIds": await verified_ids(session, ids)})

    return router
