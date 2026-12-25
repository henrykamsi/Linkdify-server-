// HGT Store dashboard, Backblaze B2 storage and messages. Loaded by server.js.
import express from 'express';
import admin from 'firebase-admin';
import fetch from 'node-fetch';
import crypto from 'crypto';
import fs from 'fs';
import { aiSettings, listModels, useUnseal } from './ai.js';

const ORIGIN = 'https://linkdifystore.henryglobaltech.name.ng';
const FIRST_ADMIN = 'kamsih924@gmail.com';   // only used once, to claim the dashboard
const sessions = new Map();
class Fail extends Error { constructor(message, status = 400) { super(message); this.status = status; } }
const db = () => admin.firestore();

// Secrets are encrypted before they are saved, so reading the database does not reveal them.
let secretKey;
const key = () => secretKey ||= crypto.createHash('sha256').update(JSON.parse(fs.readFileSync('firebase-key.json', 'utf8')).private_key).digest();
function seal(value) {
  const iv = crypto.randomBytes(12), c = crypto.createCipheriv('aes-256-gcm', key(), iv);
  const body = Buffer.concat([c.update(JSON.stringify(value)), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), body]).toString('base64');
}
function unseal(text) {
  const b = Buffer.from(text, 'base64'), d = crypto.createDecipheriv('aes-256-gcm', key(), b.subarray(0, 12));
  d.setAuthTag(b.subarray(12, 28));
  return JSON.parse(Buffer.concat([d.update(b.subarray(28)), d.final()]));
}
const stateRef = () => db().collection('hgt_private').doc('state');
async function readState() {
  const snap = await stateRef().get();
  return snap.exists ? unseal(snap.data().data) : { accounts: [], files: {} };
}
let queue = Promise.resolve();                       // one change at a time
function change(fn) {
  const run = queue.then(async () => { const s = await readState(); const out = await fn(s); await stateRef().set({ data: seal(s) }); return out; });
  queue = run.catch(() => {});
  return run;
}

async function session(acct) {
  const cached = sessions.get(acct.keyId);
  if (cached && cached.until > Date.now()) return cached;
  const r = await fetch('https://api.backblazeb2.com/b2api/v3/b2_authorize_account', {
    headers: { Authorization: 'Basic ' + btoa(acct.keyId + ':' + acct.appKey) } });
  const d = await r.json();
  if (!r.ok) throw new Fail('Backblaze refused the key: ' + (d.message || r.status));
  const api = d.apiInfo.storageApi;
  const s = { accountId: d.accountId, token: d.authorizationToken, apiUrl: api.apiUrl, downloadUrl: api.downloadUrl,
    bucketId: api.bucketName === acct.bucket ? api.bucketId : null, until: Date.now() + 3600e3 };
  if (!s.bucketId) {
    const found = await b2(s, 'b2_list_buckets', { accountId: s.accountId, bucketName: acct.bucket });
    s.bucketId = found.buckets?.[0]?.bucketId;
  }
  if (!s.bucketId) throw new Fail('Bucket "' + acct.bucket + '" was not found for this key');
  sessions.set(acct.keyId, s);
  return s;
}
async function b2(s, call, body) {
  const r = await fetch(s.apiUrl + '/b2api/v3/' + call, { method: 'POST', headers: { Authorization: s.token }, body: JSON.stringify(body) });
  const d = await r.json();
  if (!r.ok) throw new Fail(call + ': ' + (d.message || r.status));
  return d;
}


const splitKey = k => { const i = String(k).indexOf(':'); return [k.slice(0, i), k.slice(i + 1)]; };
const publicView = a => ({ id: a.id, name: a.name, bucket: a.bucket, capGB: a.capGB, used: a.used || 0, keyId: '...' + a.keyId.slice(-4) });
const plain = v => v?.toDate ? { seconds: Math.floor(v.toDate() / 1000) } : v;
const rows = snap => snap.docs.map(d => ({ ...Object.fromEntries(Object.entries(d.data()).map(([k, v]) => [k, plain(v)])), id: d.id }));

async function mail(state, to, subject, text, replyTo) {
  if (!state.mail?.url || !to) return false;
  try {
    const r = await fetch(state.mail.url, { method: 'POST', body: JSON.stringify({ secret: state.mail.secret, to, subject, body: text, replyTo }) });
    return (await r.text()).trim() === 'sent';
  } catch { return false; }
}

useUnseal(unseal);

const router = express.Router();
const wrap = fn => async (req, res) => {
  try { res.set('Cache-Control', 'no-store'); res.json(await fn(req)); }
  catch (e) { if (!(e instanceof Fail)) console.error(e); res.status(e.status || 500).json({ error: e instanceof Fail ? e.message : 'Server error' }); }
};
async function who(req) {
  try { return await admin.auth().verifyIdToken((req.headers.authorization || '').replace('Bearer ', ''), true); }
  catch { throw new Fail('Sign in again', 401); }
}
const signedIn = (path, fn) => router.post(path, wrap(async req => fn(req.body || {}, await who(req))));
const adminOnly = (path, fn) => signedIn(path, async (body, user) => {
  const s = await readState();
  if (user.uid !== s.adminUid) throw new Fail('Admin only', 403);
  return fn(body, user, s);
});

router.get('/download', wrap(async req => {
  const k = String(req.query.key || ''), s = await readState();
  if (!s.files[k]) throw new Fail('File not found', 404);
  const [id, name] = splitKey(k), acct = s.accounts.find(a => a.id === id);
  if (!acct) throw new Fail('Storage was removed', 404);
  const b = await session(acct);
  const auth = await b2(b, 'b2_get_download_authorization', { bucketId: b.bucketId, fileNamePrefix: name, validDurationInSeconds: 3600 });
  return { url: b.downloadUrl + '/file/' + encodeURIComponent(acct.bucket) + '/' + name.split('/').map(encodeURIComponent).join('/') + '?Authorization=' + encodeURIComponent(auth.authorizationToken) };
}));

signedIn('/me', async (body, user) => change(s => {
  if (!s.adminUid) {
    if (user.email !== FIRST_ADMIN) throw new Fail('This account is not the admin', 403);
    if (!user.email_verified) throw new Fail('VERIFY', 403);
    s.adminUid = user.uid;
  }
  if (user.uid !== s.adminUid) throw new Fail('This account is not the admin', 403);
  s.adminEmail = user.email;
  return { ok: true };
}));

adminOnly('/accounts/list', async (body, user, s) => ({ accounts: s.accounts.map(publicView), mail: !!s.mail?.url }));
adminOnly('/accounts/save', async body => {
  const acct = { id: crypto.randomUUID().slice(0, 8), name: String(body.name || '').trim(), keyId: String(body.keyId || '').trim(),
    appKey: String(body.appKey || '').trim(), bucket: String(body.bucket || '').trim(), capGB: Number(body.capGB) || 9.5, used: 0 };
  if (!acct.keyId || !acct.appKey || !acct.bucket) throw new Fail('Key ID, application key and bucket name are needed');
  const b = await session(acct);
  let cors = 'set';
  try {
    await b2(b, 'b2_update_bucket', { accountId: b.accountId, bucketId: b.bucketId, corsRules: [{
      corsRuleName: 'hgt-store', allowedOrigins: [ORIGIN], allowedOperations: ['b2_download_file_by_name', 'b2_upload_file'],
      allowedHeaders: ['authorization', 'content-type', 'x-bz-file-name', 'x-bz-content-sha1', 'range'], exposeHeaders: ['content-length'], maxAgeSeconds: 3600 }] });
  } catch (e) { cors = e.message; }
  await change(s => { s.accounts.push(acct); });
  return { account: publicView(acct), cors };
});
adminOnly('/accounts/delete', async body => change(s => {
  if (s.accounts.find(a => a.id === body.id)?.used > 0) throw new Fail('This storage still holds APKs. Delete or re-upload those apps first');
  s.accounts = s.accounts.filter(a => a.id !== body.id);
  return { ok: true };
}));
adminOnly('/upload/start', async (body, user, s) => {
  const size = Number(body.size), skip = body.skip || [], errors = [];
  for (const acct of s.accounts) {
    if (skip.includes(acct.id) || (acct.used || 0) + size > acct.capGB * 1024 ** 3) continue;
    try {
      const b = await session(acct);
      const r = await fetch(b.apiUrl + '/b2api/v3/b2_get_upload_url?bucketId=' + b.bucketId, { headers: { Authorization: b.token } });
      const d = await r.json();
      if (!r.ok) throw new Fail(d.message || r.status);
      return { account: acct.id, storageName: acct.name || acct.bucket, uploadUrl: d.uploadUrl, token: d.authorizationToken, fileName: 'apks/' + Date.now() + '-' + String(body.name || 'app.apk').replace(/[^\w.-]+/g, '-') };
    } catch (e) { errors.push((acct.name || acct.bucket) + ': ' + e.message); }
  }
  throw new Fail(errors.join('; ') || 'No storage has enough space. Add one in Storage', 409);
});
adminOnly('/upload/done', async (body, user, s) => {
  const acct = s.accounts.find(a => a.id === body.account);
  if (!acct) throw new Fail('Unknown storage');
  const b = await session(acct), info = await b2(b, 'b2_get_file_info', { fileId: body.fileId });
  if (info.fileName !== body.fileName || info.bucketId !== b.bucketId) throw new Fail('Upload does not match');
  const k = acct.id + ':' + info.fileName;
  await change(x => { x.files[k] = { fileId: info.fileId, size: info.contentLength }; const a = x.accounts.find(a => a.id === acct.id); a.used = (a.used || 0) + info.contentLength; });
  return { fileKey: k, size: info.contentLength };
});
adminOnly('/file/delete', async (body, user, s) => {
  const k = String(body.key || ''), file = s.files[k];
  if (!file) return { ok: true };
  const [id, name] = splitKey(k), acct = s.accounts.find(a => a.id === id);
  if (acct) await b2(await session(acct), 'b2_delete_file_version', { fileName: name, fileId: file.fileId });
  await change(x => { delete x.files[k]; const a = x.accounts.find(a => a.id === id); if (a) a.used = Math.max(0, (a.used || 0) - file.size); });
  return { ok: true };
});

adminOnly('/apps/list', async () => ({ apps: rows(await db().collection('live_apps').get()) }));
adminOnly('/apps/save', async body => {
  const data = { ...body.data };
  delete data.id;
  if (body.id) await db().collection('live_apps').doc(body.id).update(data);
  else await db().collection('live_apps').add({ ...data, status: 'approved', downloads: 0, reviewCount: 0 });
  return { ok: true };
});
adminOnly('/apps/delete', async body => { await db().collection('live_apps').doc(String(body.id)).delete(); return { ok: true }; });
adminOnly('/downloads', async () => ({ list: rows(await db().collection('downloads').orderBy('timestamp', 'desc').limit(100).get()) }));
adminOnly('/mail/save', async body => change(s => { s.mail = { url: String(body.url || '').trim(), secret: String(body.secret || '') }; return { ok: true }; }));

const thread = uid => db().collection('hgt_threads').doc(uid);
const messages = async uid => rows(await thread(uid).collection('messages').orderBy('at').limitToLast(100).get());
async function addMessage(uid, from, text, extra) {
  await thread(uid).set({ ...extra, last: text.slice(0, 80), updatedAt: new Date(), unread: from === 'user' }, { merge: true });
  await thread(uid).collection('messages').add({ from, text, at: new Date() });
}
signedIn('/messages', async (body, user) => ({ list: await messages(user.uid) }));
const lastSent = new Map();
signedIn('/messages/send', async (body, user) => {
  const text = String(body.text || '').trim().slice(0, 2000);
  if (!text) throw new Fail('Write a message');
  if (Date.now() - (lastSent.get(user.uid) || 0) < 5000) throw new Fail('Wait a few seconds', 429);
  lastSent.set(user.uid, Date.now());
  await addMessage(user.uid, 'user', text, { email: user.email || '', name: user.name || '' });
  const s = await readState();
  await mail(s, s.adminEmail, 'Store message from ' + user.email, text + '\n\nReply here: ' + ORIGIN + '/admin.html', user.email);
  return { ok: true };
});
adminOnly('/threads', async () => ({ list: rows(await db().collection('hgt_threads').orderBy('updatedAt', 'desc').limit(100).get()) }));
adminOnly('/thread', async body => { await thread(String(body.uid)).set({ unread: false }, { merge: true }); return { list: await messages(String(body.uid)) }; });
adminOnly('/reply', async (body, user, s) => {
  const uid = String(body.uid), text = String(body.text || '').trim().slice(0, 2000);
  const t = (await thread(uid).get()).data();
  if (!t || !text) throw new Fail('Nothing to send');
  await addMessage(uid, 'admin', text, {});
  return { sent: await mail(s, t.email, 'Reply from HGT Linkdify Store', text + '\n\nReply in the store: ' + ORIGIN + '/?page=contact', user.email) };
});

/* AI settings: the key is saved encrypted and is never sent back to the browser. */
const PROVIDERS = ['gemini', 'openai', 'claude', 'groq'];
adminOnly('/ai/get', async () => { const c = await aiSettings(); return { provider: c.provider, model: c.model, dailyLimit: c.dailyLimit, hasKey: !!c.apiKey }; });
async function keyFor(body) {
  if (!PROVIDERS.includes(body.provider)) throw new Fail('Choose a provider');
  const old = await aiSettings(), apiKey = String(body.apiKey || '').trim() || (old.provider === body.provider ? old.apiKey : '');
  if (!apiKey) throw new Fail('Paste the API key for this provider');
  return apiKey;
}
adminOnly('/ai/models', async body => {
  const k = await keyFor(body);
  try { return { models: await listModels(body.provider, k) }; } catch (e) { throw new Fail(e.message); }
});
adminOnly('/ai/save', async body => {
  const apiKey = await keyFor(body), model = String(body.model || '').trim();
  if (!model && body.provider !== 'gemini') throw new Fail('Choose a model');
  await db().collection('admin_config').doc('ai_settings').set({ provider: body.provider, model, sealedKey: seal(apiKey),
    dailyLimit: Math.max(1, Math.floor(Number(body.dailyLimit) || 20)), geminiApiKey: admin.firestore.FieldValue.delete() }, { merge: true });
  return { ok: true };
});

/* knowledge base */
adminOnly('/knowledge/list', async () => ({ list: rows(await db().collection('hgt_knowledge').get()) }));
adminOnly('/knowledge/save', async body => {
  const ref = db().collection('hgt_knowledge').doc(String(body.appId)), text = String(body.text || '').trim().slice(0, 8000);
  if (text) await ref.set({ text, updatedAt: new Date() }); else await ref.delete();
  return { ok: true };
});

/* reviews, trending and searches */
adminOnly('/reviews/list', async () => ({ list: rows(await db().collection('reviews').limit(500).get()) }));
adminOnly('/reviews/delete', async body => {
  const ref = db().collection('reviews').doc(String(body.id)), snap = await ref.get();
  if (!snap.exists) return { ok: true };
  await ref.delete();
  await db().collection('live_apps').doc(String(snap.data().appId)).update({ reviewCount: admin.firestore.FieldValue.increment(-1) }).catch(() => {});
  return { ok: true };
});
adminOnly('/insights', async () => {
  const since = new Date(Date.now() - 7 * 864e5);
  const [events, searches] = await Promise.all([
    db().collection('install_events').where('timestamp', '>', since).get(),
    db().collection('search_log').orderBy('count', 'desc').limit(30).get()]);
  const counts = {};
  events.forEach(d => { const e = d.data(); if (e.event === 'success') counts[e.appId] = (counts[e.appId] || 0) + 1; });
  return { trending: Object.entries(counts).sort((a, b) => b[1] - a[1]).slice(0, 20), searches: rows(searches) };
});

export default router;
