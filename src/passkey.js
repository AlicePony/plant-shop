/* 패스키(지문·얼굴 인식) 로그인 — WebAuthn
 * KV "passkeys": [{id, pk, alg, name, created, count}]
 *   id  = 자격 증명 ID (base64url)
 *   pk  = 공개 키 (SPKI, base64url) — 비밀 정보 아님. 개인 키는 기기 밖으로 나오지 않음
 * 챌린지는 KV에 저장하지 않고 서버 비밀값으로 서명해서 돌려받음(5분 유효).
 * 한 번 쓴 로그인 챌린지는 "pku:<챌린지>" 로 표시해 다시 못 씀. */

export class PasskeyError extends Error { constructor(status, msg) { super(msg); this.status = status; } }
const bad = (msg, status = 400) => new PasskeyError(status, msg);

const enc = new TextEncoder(), dec = new TextDecoder();
const MAX_KEYS = 10, CHALLENGE_TTL = 300;
const ALGS = {
  [-7]:   {imp: {name: "ECDSA", namedCurve: "P-256"}, ver: {name: "ECDSA", hash: "SHA-256"}},
  [-257]: {imp: {name: "RSASSA-PKCS1-v1_5", hash: "SHA-256"}, ver: {name: "RSASSA-PKCS1-v1_5"}},
};

export const b64u = buf => { let s = ""; for (const b of new Uint8Array(buf)) s += String.fromCharCode(b); return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); };
export function unb64u(str, max = 4096) {
  if (typeof str !== "string" || !/^[A-Za-z0-9_-]*$/.test(str) || str.length > max) throw bad("잘못된 요청입니다.");
  const s = atob(str.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((str.length + 3) % 4));
  return Uint8Array.from(s, c => c.charCodeAt(0));
}
const sha256 = async data => new Uint8Array(await crypto.subtle.digest("SHA-256", typeof data === "string" ? enc.encode(data) : data));
const eq = (a, b) => { if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i]; return d === 0; };
const cat = (...parts) => { const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0)); let o = 0; for (const p of parts) { out.set(p, o); o += p.length; } return out; };

export const listKeys = async env => (await env.STORE.get("passkeys", "json")) || [];
const saveKeys = (env, keys) => env.STORE.put("passkeys", JSON.stringify(keys));

/* ---------- 챌린지: kind(1) | 시각(4) | 난수(16) | 서명(16) ---------- */
async function macKey(admin) {
  return crypto.subtle.importKey("raw", await sha256("passkey-challenge:" + admin.hash + ":" + admin.salt), {name: "HMAC", hash: "SHA-256"}, false, ["sign"]);
}
async function makeChallenge(admin, kind) {
  const head = new Uint8Array(21); head[0] = kind;
  new DataView(head.buffer).setUint32(1, Math.floor(Date.now() / 1000));
  head.set(crypto.getRandomValues(new Uint8Array(16)), 5);
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", await macKey(admin), head)).slice(0, 16);
  return b64u(cat(head, mac));
}
async function checkChallenge(admin, kind, str) {
  const c = unb64u(str, 100);
  if (c.length !== 37 || c[0] !== kind) return false;
  const age = Math.floor(Date.now() / 1000) - new DataView(c.buffer).getUint32(1);
  if (age < -30 || age > CHALLENGE_TTL) return false;
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", await macKey(admin), c.slice(0, 21))).slice(0, 16);
  return eq(mac, c.slice(21));
}

/* ---------- 공통 확인: clientDataJSON + authenticatorData ---------- */
async function checkClient(req, admin, b, type, kind) {
  const raw = unb64u(b.clientDataJSON, 2048);
  let cd; try { cd = JSON.parse(dec.decode(raw)); } catch { throw bad("잘못된 요청입니다."); }
  const url = new URL(req.url);
  if (cd.type !== type || cd.origin !== url.origin) throw bad("이 주소에서 만든 요청이 아닙니다.");
  if (typeof cd.challenge !== "string" || !await checkChallenge(admin, kind, cd.challenge)) throw bad("시간이 지났습니다. 다시 시도해 주세요.");
  const ad = unb64u(b.authenticatorData, 4096);
  if (ad.length < 37 || !eq(ad.slice(0, 32), await sha256(url.hostname))) throw bad("이 사이트용 패스키가 아닙니다.");
  const flags = ad[32];
  if (!(flags & 1) || !(flags & 4)) throw bad("지문·얼굴·화면 잠금 확인이 필요합니다.");
  return {raw, ad, challenge: cd.challenge, count: new DataView(ad.buffer, ad.byteOffset).getUint32(33)};
}

/* ---------- DER(ECDSA) 서명 → r||s ---------- */
function derToRaw(der) {
  const fail = () => { throw bad("서명이 올바르지 않습니다.", 401); };
  let i = 0;
  if (der[i++] !== 0x30) fail();
  if (der[i] & 0x80) i += 1 + (der[i] & 0x7f); else i++;
  const int = () => { if (der[i++] !== 0x02) fail(); const len = der[i++]; let v = der.slice(i, i + len); i += len; while (v.length > 32 && v[0] === 0) v = v.slice(1); if (v.length > 32) fail(); const out = new Uint8Array(32); out.set(v, 32 - v.length); return out; };
  return cat(int(), int());
}

/* ---------- 등록 ---------- */
export async function registerOptions(req, env, admin) {
  const keys = await listKeys(env);
  if (keys.length >= MAX_KEYS) throw bad(`기기는 ${MAX_KEYS}대까지 등록할 수 있습니다. 안 쓰는 기기를 먼저 지워 주세요.`);
  return {
    challenge: await makeChallenge(admin, 1),
    rpId: new URL(req.url).hostname,
    userId: b64u((await sha256("plant-shop-admin:" + admin.user.toLowerCase())).slice(0, 16)),
    userName: admin.user,
    exclude: keys.map(k => k.id),
  };
}
export async function register(req, env, admin, b) {
  const {count} = await checkClient(req, admin, b, "webauthn.create", 1);
  const alg = Number(b.alg);
  if (!ALGS[alg]) throw bad("이 기기의 패스키 방식은 아직 지원하지 않습니다.");
  const id = b64u(unb64u(b.id, 1400));
  const pkBytes = unb64u(b.publicKey, 1400);
  try { await crypto.subtle.importKey("spki", pkBytes, ALGS[alg].imp, false, ["verify"]); } catch { throw bad("공개 키를 읽지 못했습니다."); }
  const name = String(b.name || "").replace(/[\u0000-\u001f<>]/g, "").trim().slice(0, 40) || "내 기기";
  const keys = await listKeys(env);
  if (keys.length >= MAX_KEYS) throw bad(`기기는 ${MAX_KEYS}대까지 등록할 수 있습니다.`);
  if (keys.some(k => k.id === id)) throw bad("이미 등록된 기기입니다.", 409);
  keys.push({id, pk: b64u(pkBytes), alg, name, created: new Date().toISOString(), count});
  await saveKeys(env, keys);
  return {id, name};
}
export async function remove(env, id) {
  const keys = await listKeys(env), next = keys.filter(k => k.id !== String(id));
  if (next.length === keys.length) throw bad("이미 지워진 기기입니다.", 404);
  await saveKeys(env, next);
}

/* ---------- 로그인 ---------- */
export async function loginOptions(req, env, admin) {
  if (!(await listKeys(env)).length) throw bad("등록된 기기가 없습니다. 아이디와 비밀번호로 로그인해 주세요.", 404);
  return {challenge: await makeChallenge(admin, 2), rpId: new URL(req.url).hostname};
}
/* 성공하면 true, 실패하면 PasskeyError */
export async function login(req, env, admin, b) {
  const keys = await listKeys(env);
  const id = typeof b.id === "string" ? b64u(unb64u(b.id, 1400)) : "";
  const key = keys.find(k => k.id === id);
  if (!key) throw bad("등록되지 않은 기기입니다. 아이디와 비밀번호로 로그인한 뒤 이 기기를 등록해 주세요.", 401);
  const {raw, ad, challenge, count} = await checkClient(req, admin, b, "webauthn.get", 2);
  const a = ALGS[key.alg];
  const pub = await crypto.subtle.importKey("spki", unb64u(key.pk), a.imp, false, ["verify"]);
  let sig = unb64u(b.signature, 1400);
  if (key.alg === -7) sig = derToRaw(sig);
  const ok = await crypto.subtle.verify(a.ver, pub, sig, cat(ad, await sha256(raw)));
  if (!ok) throw bad("확인에 실패했습니다. 다시 시도해 주세요.", 401);
  if ((count || key.count) && count <= key.count) throw bad("이 기기의 패스키가 복제된 것 같습니다. 관리 화면에서 이 기기를 지우고 다시 등록해 주세요.", 401);
  const used = "pku:" + challenge;
  if (await env.STORE.get(used)) throw bad("이미 쓴 요청입니다. 다시 시도해 주세요.", 401);
  await env.STORE.put(used, "1", {expirationTtl: CHALLENGE_TTL + 60});
  if (count !== key.count || !key.last || Date.now() - Date.parse(key.last) > 864e5) {
    key.count = count; key.last = new Date().toISOString();
    await saveKeys(env, keys);
  }
  return true;
}
