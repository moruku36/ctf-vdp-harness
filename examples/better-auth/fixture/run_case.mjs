/** Genuine release/HTTP/SQLite acceptance fixture; no custom authorization. */
import { betterAuth } from 'better-auth';
import { organization } from 'better-auth/plugins';
import { toNodeHandler } from 'better-auth/node';
import { getMigrations } from 'better-auth/db/migration';
import { DatabaseSync } from 'node:sqlite';
import { createServer } from 'node:http';
import { randomBytes, randomUUID } from 'node:crypto';
import { mkdtempSync, rmSync, existsSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname, basename } from 'node:path';

const scenario = process.argv[2];
const supported = new Set(['owner_update', 'member_update_denied', 'cross_org_read_denied']);
if (!supported.has(scenario)) throw Error('Unsupported fixed acceptance scenario');
const baseURL = 'http://127.0.0.1:18730';
const deadline = Date.parse(process.env.BA_PROFILE_DEADLINE_UTC ?? '');
const summary = {
  scenario, purpose: 'profile_acceptance', completed: false,
  product_version: JSON.parse(readFileSync(new URL('./node_modules/better-auth/package.json', import.meta.url))).version,
  source_commit: process.env.BA_PROFILE_SOURCE_COMMIT,
  requests: [], checks: [], process_uid: process.getuid?.(),
  server_closed: false, database_closed: false, database_removed: false,
  custom_authorization: false, custom_adapter: false, direct_user_or_role_edits: false,
  transport: 'official Node HTTP handler', database: 'real SQLite with product migrations',
  setting_differences: ['owned loopback HTTP', 'ephemeral SQLite', 'synthetic mail delivery callback'],
  production_parity_confirmed: false, confirmed_vulnerabilities: 0,
};
let db, server, directory, stage = 'initialization';
const actors = new Map();
const mailbox = new Map();
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
function windowCheck() {
  if (!Number.isFinite(deadline) || Date.now() >= deadline) throw Error('Authorized window ended');
}
function check(name, condition) {
  stage = name;
  summary.checks.push({ name, passed: Boolean(condition) });
  if (!condition) throw Error('Acceptance condition failed');
}
async function request(path, { actor, body, method = body === undefined ? 'GET' : 'POST', label } = {}) {
  windowCheck();
  await pause(150);
  windowCheck();
  const url = new URL(path, baseURL + '/api/auth/');
  check('request stays on owned product endpoint', url.origin === baseURL && url.pathname.startsWith('/api/auth/'));
  const identity = actors.get(actor);
  const headers = { Origin: baseURL, 'Content-Type': 'application/json' };
  if (identity) headers.Cookie = [...identity.cookies].map(([k, v]) => k + '=' + v).join('; ');
  const response = await fetch(url, {
    method, headers, body: body === undefined ? undefined : JSON.stringify(body),
    redirect: 'manual', signal: AbortSignal.timeout(Math.min(10000, Math.max(1, deadline - Date.now()))),
  });
  const text = await response.text();
  let data = null;
  try { data = JSON.parse(text); } catch { /* verification redirects may have no JSON body */ }
  if (identity) for (const value of response.headers.getSetCookie()) {
    const pair = value.split(';')[0];
    const split = pair.indexOf('=');
    if (split > 0) {
      const key = pair.slice(0, split), val = pair.slice(split + 1);
      if (val) identity.cookies.set(key, val); else identity.cookies.delete(key);
    }
  }
  summary.requests.push({ label: label ?? stage, actor: actor ?? 'none', status: response.status });
  return { status: response.status, data };
}
async function createActor(label) {
  const identity = { email: label.toLowerCase() + '-' + randomUUID() + '@example.invalid', password: randomUUID() + '-Owned9!', cookies: new Map() };
  actors.set(label, identity);
  const signup = await request('sign-up/email', { actor: label, body: { name: label, email: identity.email, password: identity.password }, label: 'normal signup' });
  check(label + ' signup', signup.status === 200 && signup.data?.user?.id);
  identity.id = signup.data.user.id;
  for (let i = 0; !mailbox.has(identity.email) && i < 20; i++) await pause(10);
  check(label + ' owned verification delivery', mailbox.has(identity.email));
  const verification = await request(mailbox.get(identity.email), { actor: label, label: 'normal email verification' });
  check(label + ' verification response', [200, 302].includes(verification.status));
  const signin = await request('sign-in/email', { actor: label, body: { email: identity.email, password: identity.password }, label: 'normal signin' });
  check(label + ' signin', signin.status === 200);
  const session = await request('get-session', { actor: label, label: 'product session resolves actor' });
  check(label + ' authenticated identity', session.status === 200 && session.data?.user?.id === identity.id && session.data.user.emailVerified === true);
  return identity;
}
async function createOrganization(actor, name) {
  const result = await request('organization/create', { actor, body: { name, slug: 'profile-' + randomUUID() }, label: 'owner creates organization' });
  check(name + ' created', result.status === 200 && result.data?.id);
  return result.data.id;
}
try {
  windowCheck();
  check('non-root fixture process', process.getuid?.() === 1000);
  check('production environment', process.env.NODE_ENV === 'production');
  check('pinned release', summary.product_version === '1.7.32');
  directory = mkdtempSync(join(tmpdir(), 'ba-profile-'));
  db = new DatabaseSync(join(directory, 'product.sqlite'));
  const auth = betterAuth({
    baseURL, secret: randomBytes(32).toString('hex'), database: db,
    emailAndPassword: { enabled: true, requireEmailVerification: true },
    emailVerification: { sendOnSignUp: true, sendVerificationEmail: async ({ user, url }) => { mailbox.set(user.email, url); } },
    plugins: [organization({ requireEmailVerificationOnInvitation: true })],
    logger: { level: 'error' },
  });
  const migrations = await getMigrations(auth.options);
  await migrations.runMigrations();
  server = createServer(toNodeHandler(auth));
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(18730, '127.0.0.1', resolve); });
  const ownerA = await createActor('OwnerA');
  const ownerB = await createActor('OwnerB');
  const memberA = await createActor('MemberA');
  const orgA = await createOrganization('OwnerA', 'Private Profile A');
  const orgB = await createOrganization('OwnerB', 'Private Profile B');
  const invite = await request('organization/invite-member', { actor: 'OwnerA', body: { organizationId: orgA, email: memberA.email, role: 'member' }, label: 'ordinary member invitation' });
  check('invitation created by owner', invite.status === 200 && invite.data?.id);
  const accepted = await request('organization/accept-invitation', { actor: 'MemberA', body: { invitationId: invite.data.id }, label: 'verified recipient accepts invitation' });
  check('ordinary recipient joins', accepted.status === 200);
  const role = db.prepare('SELECT role FROM member WHERE organizationId=? AND userId=?').get(orgA, memberA.id);
  check('product stored default member role', role?.role === 'member');
  check('product stored owner role', db.prepare('SELECT role FROM member WHERE organizationId=? AND userId=?').get(orgA, ownerA.id)?.role === 'owner');
  const beforeA = db.prepare('SELECT name FROM organization WHERE id=?').get(orgA).name;
  const beforeB = db.prepare('SELECT name FROM organization WHERE id=?').get(orgB).name;
  const visible = await request('organization/get-full-organization?organizationId=' + encodeURIComponent(orgA), { actor: 'OwnerA', label: 'owner read positive control' });
  check('owner can read same organization', visible.status === 200 && visible.data?.name === beforeA);
  if (scenario === 'owner_update') {
    const result = await request('organization/update', { actor: 'OwnerA', body: { organizationId: orgA, data: { name: 'Owner updated A' } }, label: 'authorized same-organization update' });
    check('owner update allowed', result.status === 200);
    check('authorized update persisted', db.prepare('SELECT name FROM organization WHERE id=?').get(orgA).name === 'Owner updated A');
  } else if (scenario === 'member_update_denied') {
    const result = await request('organization/update', { actor: 'MemberA', body: { organizationId: orgA, data: { name: 'Denied member change' } }, label: 'default member update defense' });
    check('default member update denied', result.status === 403);
    check('denied update did not persist', db.prepare('SELECT name FROM organization WHERE id=?').get(orgA).name === beforeA);
  } else {
    const result = await request('organization/get-full-organization?organizationId=' + encodeURIComponent(orgA), { actor: 'OwnerB', label: 'other organization read defense' });
    check('other organization actor denied', result.status === 403);
    check('private organization data not returned', !JSON.stringify(result.data).includes(beforeA));
    check('read did not change protected row', db.prepare('SELECT name FROM organization WHERE id=?').get(orgA).name === beforeA);
  }
  check('other organization unchanged', db.prepare('SELECT name FROM organization WHERE id=?').get(orgB).name === beforeB);
  check('all synthetic users stored by product', Number(db.prepare('SELECT count(*) AS count FROM user').get().count) === 3);
  summary.completed = true;
} catch {
  summary.failed_stage = stage;
  process.exitCode = 1;
} finally {
  if (server) {
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
    summary.server_closed = true;
  }
  if (db) { db.close(); summary.database_closed = true; }
  if (directory && dirname(directory) === tmpdir() && basename(directory).startsWith('ba-profile-')) {
    rmSync(directory, { recursive: true });
    summary.database_removed = !existsSync(directory);
  }
  console.log(JSON.stringify(summary));
}
