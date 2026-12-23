import { Hono } from 'hono';
import { bodyLimit } from 'hono/body-limit';
import { resolveAccountIdentity, resolveTokenIdentity } from './accountIdentity';
import { sha256Hex, verifyJwt } from './crypto';
import { bearerToken, fail, HttpError, jsonError, readJson } from './http';
import type { Env } from './types';

async function verifiedDenaIds(db: D1Database, userIds: string[]) {
  const verified = await db.prepare(`SELECT DISTINCT v.canonical_user_id AS id
      FROM dena_face_verifications v
      LEFT JOIN users owner ON v.subject='owner:' || owner.id
      LEFT JOIN website_users member ON v.subject='website:' || member.website_id || ':' || member.id
      LEFT JOIN account_identity_links link ON link.subject=v.subject
      LEFT JOIN users linked ON linked.id=link.canonical_user_id
      WHERE v.verified_at IS NOT NULL AND v.revoked_at IS NULL
        AND v.canonical_user_id IN (SELECT value FROM json_each(?))
        AND ((owner.is_active=1 AND owner.id=v.canonical_user_id)
          OR (member.is_active=1 AND ((link.subject IS NULL AND member.id=v.canonical_user_id)
            OR (linked.is_active=1 AND linked.id=v.canonical_user_id))))`)
      .bind(JSON.stringify(userIds)).all<{ id: string }>();
  return (verified.results ?? []).map(row => row.id);
}

export function denaVerificationRoutes(
  reviewer: (env: Env, token: string) => Promise<string>,
  service: (env: Env, token: string) => Promise<void>,
) {
  const app = new Hono<{ Bindings: Env }>();
  app.onError((error, c) => { c.header('Cache-Control', 'no-store'); return jsonError(c, error); });
  app.use('*', async (c, next) => { c.header('Cache-Control', 'no-store'); await next(); }, bodyLimit({ maxSize: 16384 }));

  async function recentReviewer(env: Env, token: string) {
    const claims = await verifyJwt(env, token);
    if (!claims.sid || !claims.auth_time || Math.floor(Date.now() / 1000) - claims.auth_time > 900) {
      fail(401, 'Sign in again before reviewing verification.');
    }
    return reviewer(env, token);
  }

  app.get('/me', async c => {
    const token = bearerToken(c);
    const identity = await resolveTokenIdentity(c.env, token);
    let canReview = false;
    if (identity.account_subject.startsWith('owner:')) {
      try { await reviewer(c.env, token); canReview = true; }
      catch (error) { if (!(error instanceof HttpError) || error.status !== 403) throw error; }
    }
    const verified = (await verifiedDenaIds(c.env.DB, [identity.canonical_user_id])).length > 0;
    return c.json({ verified, canReview });
  });

  app.post('/request', async c => {
    const identity = await resolveTokenIdentity(c.env, bearerToken(c));
    const code = crypto.randomUUID();
    const expiresAt = Date.now() + 600_000;
    const result = await c.env.DB.prepare(`INSERT INTO dena_face_verifications(subject,canonical_user_id,review_code_hash,review_expires_at)
      VALUES(?,?,?,?) ON CONFLICT(subject) DO UPDATE SET canonical_user_id=excluded.canonical_user_id,
        review_code_hash=excluded.review_code_hash,review_expires_at=excluded.review_expires_at,
        verified_at=NULL,reviewer_id=NULL,revoked_at=NULL,revoked_by=NULL
      WHERE verified_at IS NULL OR revoked_at IS NOT NULL OR dena_face_verifications.canonical_user_id<>excluded.canonical_user_id`)
      .bind(identity.account_subject, identity.canonical_user_id, await sha256Hex(code), expiresAt).run();
    if (!result.meta.changes) fail(409, 'This identity is already verified.');
    return c.json({ code, expiresAt });
  });

  app.post('/approve', async c => {
    const reviewerId = await recentReviewer(c.env, bearerToken(c));
    const { code, confirmedLivePhotoId } = await readJson(c);
    if (confirmedLivePhotoId !== true || typeof code !== 'string' || !/^[a-f0-9-]{36}$/.test(code)) {
      fail(400, 'Confirm that the person was present and matched the photo on their identity document.');
    }
    const hash = await sha256Hex(code);
    const now = Date.now();
    const record = await c.env.DB.prepare(`SELECT subject,canonical_user_id FROM dena_face_verifications
      WHERE review_code_hash=? AND review_expires_at>?`).bind(hash, now)
      .first<{ subject: string; canonical_user_id: string }>();
    if (!record) fail(404, 'Review code is invalid or expired.');
    const identity = await resolveAccountIdentity(c.env, record.subject);
    if (identity.canonical_user_id !== record.canonical_user_id) fail(409, 'The account link changed. Ask for a new code.');
    if (identity.canonical_user_id === reviewerId) fail(403, 'A reviewer cannot approve their own verification.');
    const updated = await c.env.DB.prepare(`UPDATE dena_face_verifications SET verified_at=?, reviewer_id=?,
      revoked_at=NULL, revoked_by=NULL, review_code_hash=NULL, review_expires_at=NULL
      WHERE subject=? AND canonical_user_id=? AND review_code_hash=? AND review_expires_at>?`)
      .bind(now, reviewerId, record.subject, identity.canonical_user_id, hash, now).run();
    if (!updated.meta.changes) fail(409, 'Review code was replaced or consumed.');
    return c.json({ verified: true });
  });

  app.post('/revoke', async c => {
    const reviewerId = await recentReviewer(c.env, bearerToken(c));
    const { canonicalUserId } = await readJson(c);
    if (typeof canonicalUserId !== 'string' || !canonicalUserId || canonicalUserId.length > 128) fail(400, 'Canonical account ID required.');
    await c.env.DB.prepare(`UPDATE dena_face_verifications SET revoked_at=?, revoked_by=?, review_code_hash=NULL, review_expires_at=NULL
      WHERE canonical_user_id=? AND revoked_at IS NULL`).bind(Date.now(), reviewerId, canonicalUserId).run();
    return c.json({ revoked: true });
  });

  app.post('/withdraw', async c => {
    const identity = await resolveTokenIdentity(c.env, bearerToken(c));
    await c.env.DB.prepare(`UPDATE dena_face_verifications SET revoked_at=?, revoked_by=?,
      review_code_hash=NULL, review_expires_at=NULL WHERE canonical_user_id=? AND revoked_at IS NULL`)
      .bind(Date.now(), identity.canonical_user_id, identity.canonical_user_id).run();
    return c.json({ revoked: true });
  });

  app.post('/eligible', async c => {
    await service(c.env, bearerToken(c));
    const { userIds } = await readJson(c);
    if (!Array.isArray(userIds) || userIds.length > 100 || userIds.some(id => typeof id !== 'string' || !id || id.length > 128)) {
      fail(400, 'Supply up to 100 canonical account IDs.');
    }
    return c.json({ verifiedUserIds: await verifiedDenaIds(c.env.DB, userIds) });
  });
  return app;
}
