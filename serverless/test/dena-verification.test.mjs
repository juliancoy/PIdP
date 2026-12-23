import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { browserSession } from '../src/browserSessions.ts';
import { signJwt, verifyJwt } from '../src/crypto.ts';
import { denaVerificationRoutes } from '../src/denaVerification.ts';
import { fail } from '../src/http.ts';

test('Dena proof is reviewer-controlled, one-time, revocable and tied to an active canonical identity', async () => {
  const sql = new DatabaseSync(':memory:');
  try {
    for (const migration of ['0001_initial.sql','0009_portal_sso.sql','0010_account_identity_links.sql','0013_browser_sessions.sql','0017_dena_face_verification.sql']) {
      sql.exec(readFileSync(new URL('../migrations/'+migration, import.meta.url), 'utf8'));
    }
    sql.exec("INSERT INTO users(id,email) VALUES('alice','alice@example.test'),('reviewer','reviewer@example.test'),('other','other@example.test')");
    const env = { SECRET_KEY:'dena-fixture-only', DB: { prepare(query) {
      const stmt = sql.prepare(query);
      return { bind(...params) { return {
        async first() { return stmt.get(...params) ?? null; },
        async all() { return { results:stmt.all(...params) }; },
        async run() { return { meta:stmt.run(...params) }; },
      }; } };
    } } };
    const app = denaVerificationRoutes(async (_env, token) => {
      const claims = await verifyJwt(env, token);
      if (!['alice','reviewer'].includes(claims.sub)) fail(403,'Reviewer required');
      return claims.sub;
    }, async (_env, token) => { if (token !== 'fixture-service') fail(403,'Service required'); });
    async function session(sub) {
      const cookie = await browserSession(env, await signJwt(env,{sub}));
      const claims = await verifyJwt(env,cookie.token);
      return signJwt(env,{sub,sid:claims.sid,auth_time:claims.auth_time});
    }
    const [alice, reviewer, other] = await Promise.all(['alice','reviewer','other'].map(session));
    const request = (path, token, body, method = 'POST') => app.request('https://id.example'+path,{
      method, headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'}, body:body && JSON.stringify(body),
    },env);
    const lookup = async token => request('/eligible',token,{userIds:['alice','other']});
    assert.equal((await lookup(other)).status,403);
    assert.deepEqual(await (await lookup('fixture-service')).json(),{verifiedUserIds:[]});
    const {code} = await (await request('/request',alice)).json();
    const approval = {code,confirmedLivePhotoId:true};
    assert.equal((await request('/approve',other,approval)).status,403);
    assert.equal((await request('/approve',alice,approval)).status,403);
    assert.equal((await request('/approve',reviewer,{...approval,confirmedLivePhotoId:false})).status,400);
    assert.equal((await request('/approve',reviewer,approval)).status,200);
    assert.equal((await request('/approve',reviewer,approval)).status,404);
    assert.deepEqual(await (await lookup('fixture-service')).json(),{verifiedUserIds:['alice']});
    sql.exec("UPDATE users SET is_active=0 WHERE id='alice'");
    assert.deepEqual(await (await lookup('fixture-service')).json(),{verifiedUserIds:[]});
    sql.exec("UPDATE users SET is_active=1 WHERE id='alice'");
    assert.equal((await request('/withdraw',alice)).status,200);
    assert.deepEqual(await (await lookup('fixture-service')).json(),{verifiedUserIds:[]});
  } finally { sql.close(); }
});
