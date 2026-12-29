// 화분가게 API (Cloudflare Worker)
// 저장 공간: KV 바인딩 STORE
//   store          {version, updatedAt, data}   가게 정보·상품
//   admin          {user, salt, hash, iter, gen} 관리자 계정 (비밀번호는 PBKDF2 해시만 저장)
//   sess:<sha256>  {gen}                         로그인 세션
//   rl:<kind>:<ip> 실패 횟수                      로그인 시도 제한
//   img:<id>       사진 (metadata.type)
//   setup_code     처음 관리자 계정을 만들 때만 쓰는 코드 (계정을 만들면 지워짐)
//                  비밀 값 SETUP_CODE 로 넣어도 됩니다
//   link           {token, created} 비밀 자동 로그인 링크 (/admin#k=토큰) — 처음 보는 기기도 링크만 열면 로그인
//   dev:<sha256>   {gen} 자동 로그인을 켠 기기
//   passkeys       등록한 기기(지문·얼굴 로그인)의 공개 키 목록 — passkey.js
//   pku:<챌린지>   한 번 쓴 패스키 로그인 요청 (잠깐 보관)

import * as passkey from "./passkey.js";
const ITER = 100000;                       // Workers의 PBKDF2 최대 반복 횟수
const LONG_TTL = 60 * 60 * 24 * 365;       // 이 기기에서 계속 로그인: 1년 (쓸 때마다 다시 1년으로 늘어남)
const SHORT_TTL = 60 * 60 * 12;            // 기본: 12시간
const MAX_FAILS = 8, FAIL_WINDOW = 60 * 15; // 15분 동안 8번 틀리면 잠시 막음
const MAX_JSON = 300 * 1024, MAX_IMG = 3 * 1024 * 1024;
const MIN_PW = 10;

const enc = new TextEncoder();
const setupCode = async env => env.SETUP_CODE || await env.STORE.get("setup_code") || "";
const json = (body, status = 200, headers = {}) => {
  const h = new Headers({"content-type": "application/json; charset=utf-8", "cache-control": "no-store"});
  for (const [k, v] of Object.entries(headers)) for (const x of [].concat(v)) h.append(k, x);
  return new Response(JSON.stringify(body), {status, headers: h});
};
const fail = (status, error) => json({error}, status);
class HttpError extends Error { constructor(status, msg) { super(msg); this.status = status; } }

const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
const rand = n => hex(crypto.getRandomValues(new Uint8Array(n)));
const sha = async s => hex(await crypto.subtle.digest("SHA-256", enc.encode(s)));
async function pbkdf2(pw, saltHex, iter) {
  const key = await crypto.subtle.importKey("raw", enc.encode(String(pw).normalize("NFC")), "PBKDF2", false, ["deriveBits"]);
  const salt = Uint8Array.from(saltHex.match(/../g), h => parseInt(h, 16));
  return hex(await crypto.subtle.deriveBits({name: "PBKDF2", hash: "SHA-256", salt, iterations: iter}, key, 256));
}
function same(a, b) { a = String(a); b = String(b); let d = a.length ^ b.length; for (let i = 0; i < Math.max(a.length, b.length); i++) d |= (a.charCodeAt(i) | 0) ^ (b.charCodeAt(i) | 0); return d === 0; }
const cookie = (req, name) => { const m = (req.headers.get("Cookie") || "").match(new RegExp("(?:^|;\\s*)" + name + "=([^;]+)")); return m ? m[1] : ""; };
const ipOf = req => req.headers.get("CF-Connecting-IP") || "local";

async function body(req) {
  const t = await req.text();
  if (t.length > MAX_JSON) throw new HttpError(413, "보낸 내용이 너무 큽니다.");
  try { return JSON.parse(t || "{}"); } catch { throw new HttpError(400, "잘못된 요청입니다."); }
}

/* ---------- 시도 제한 ---------- */
async function checkLimit(env, kind, ip) {
  const n = +(await env.STORE.get(`rl:${kind}:${ip}`)) || 0;
  if (n >= MAX_FAILS) throw new HttpError(429, "여러 번 틀려서 잠시 막혔습니다. 15분 뒤에 다시 시도해 주세요.");
}
async function addFail(env, kind, ip) {
  const k = `rl:${kind}:${ip}`, n = (+(await env.STORE.get(k)) || 0) + 1;
  await env.STORE.put(k, String(n), {expirationTtl: FAIL_WINDOW});
  return MAX_FAILS - n;
}

/* ---------- 세션 ---------- */
async function newSession(env, admin, remember) {
  const tok = rand(32), ttl = remember ? LONG_TTL : SHORT_TTL;
  await env.STORE.put("sess:" + await sha(tok), JSON.stringify({gen: admin.gen, r: !!remember, t: Date.now()}), {expirationTtl: ttl});
  return `sid=${tok}; Path=/; HttpOnly; Secure; SameSite=Strict${remember ? `; Max-Age=${ttl}` : ""}`;
}
/* ---------- 자동 로그인 (기억한 기기) ----------
 * 로그인할 때 ‘이 기기 기억하기’가 켜져 있으면 기기 열쇠(did 쿠키, 1년)를 줌.
 * 로그아웃해도 남아 있어서 로그인 화면의 ‘자동 로그인’ 버튼 한 번으로 다시 들어옴.
 * 비밀번호를 바꾸면(gen 증가) 다른 기기의 열쇠는 모두 못 쓰게 됨. */
const DEV_TTL = 60 * 60 * 24 * 365;
async function newDevice(env, admin) {
  const tok = rand(32);
  await env.STORE.put("dev:" + await sha(tok), JSON.stringify({gen: admin.gen, t: Date.now()}), {expirationTtl: DEV_TTL});
  return `did=${tok}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${DEV_TTL}`;
}
async function deviceOk(req, env, admin) {
  const tok = cookie(req, "did");
  if (!admin || !/^[a-f0-9]{64}$/.test(tok)) return false;
  const d = await env.STORE.get("dev:" + await sha(tok), "json");
  return !!d && d.gen === admin.gen;
}
async function loginCookies(req, env, admin, remember) {
  const out = [await newSession(env, admin, remember)];
  if (remember) { await forgetDevice(req, env); out.push(await newDevice(env, admin)); }
  return out;
}
async function forgetDevice(req, env) {
  const tok = cookie(req, "did");
  if (/^[a-f0-9]{64}$/.test(tok)) await env.STORE.delete("dev:" + await sha(tok));
}
const DEV_CLEAR = "did=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0";

/* ‘계속 로그인’ 세션은 하루에 한 번 기간을 다시 1년으로 늘림 → 쓰는 기기는 로그인이 끝나지 않음 */
async function refreshSession(req, env) {
  const tok = cookie(req, "sid");
  if (!/^[a-f0-9]{64}$/.test(tok)) return null;
  const key = "sess:" + await sha(tok), s = await env.STORE.get(key, "json");
  if (!s || !s.r || Date.now() - (s.t || 0) < 864e5) return null;
  await env.STORE.put(key, JSON.stringify({...s, t: Date.now()}), {expirationTtl: LONG_TTL});
  return `sid=${tok}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${LONG_TTL}`;
}
async function currentAdmin(req, env) {
  const tok = cookie(req, "sid");
  if (!/^[a-f0-9]{64}$/.test(tok)) return null;
  const [s, admin] = await Promise.all([env.STORE.get("sess:" + await sha(tok), "json"), env.STORE.get("admin", "json")]);
  return s && admin && s.gen === admin.gen ? admin : null;
}
async function requireAdmin(req, env) {
  const a = await currentAdmin(req, env);
  if (!a) throw new HttpError(401, "로그인이 끝났습니다. 다시 로그인해 주세요.");
  return a;
}
const checkPw = (pw) => { if (typeof pw !== "string" || pw.length < MIN_PW || pw.length > 200) throw new HttpError(400, `비밀번호는 ${MIN_PW}자 이상으로 정해 주세요.`); };
async function makeAdmin(user, pw, gen) { const salt = rand(16); return {user, salt, iter: ITER, hash: await pbkdf2(pw, salt, ITER), gen}; }

/* ---------- 가게 데이터 ---------- */
async function readStore(env, req) {
  const s = await env.STORE.get("store", "json");
  if (s) return s;
  const r = await env.ASSETS.fetch(new URL("/default-store.json", req.url));
  return {version: 0, data: r.ok ? await r.json() : {shop: {}, products: []}};
}
function cleanObj(o, max = 40) {
  const out = {};
  for (const [k, v] of Object.entries(o).slice(0, max)) {
    if (!/^[A-Za-z][\w]{0,40}$/.test(k)) continue;
    if (typeof v === "string") out[k] = v.slice(0, 5000);
    else if (typeof v === "number" && Number.isFinite(v)) out[k] = v;
    else if (typeof v === "boolean") out[k] = v;
  }
  return out;
}
function cleanStore(d) {
  const isObj = v => v && typeof v === "object" && !Array.isArray(v);
  if (!isObj(d) || !isObj(d.shop) || !Array.isArray(d.products)) throw new HttpError(400, "가게 정보 형식이 올바르지 않습니다.");
  if (d.products.length > 500) throw new HttpError(400, "상품은 500개까지 넣을 수 있습니다.");
  const ids = new Set();
  const products = d.products.map((p, i) => {
    if (!isObj(p)) throw new HttpError(400, `${i + 1}번째 상품 형식이 올바르지 않습니다.`);
    const c = cleanObj(p);
    const label = c.name ? `‘${c.name}’` : `${i + 1}번째 상품`;
    if (!/^[\w-]{1,40}$/.test(c.id || "") || ids.has(c.id)) throw new HttpError(400, `${label}의 id가 올바르지 않습니다.`);
    ids.add(c.id);
    if (!String(c.name || "").trim()) throw new HttpError(400, `${label}: 이름을 적어 주세요.`);
    if (!(Number.isInteger(c.price) && c.price >= 0 && c.price <= 100000000)) throw new HttpError(400, `${label}: 가격을 숫자로 적어 주세요.`);
    if (c.photo && !/^(img|images)\/[\w.-]{1,80}$/.test(c.photo)) c.photo = "";
    return c;
  });
  return {shop: cleanObj(d.shop), products};
}

/* ---------- 사진 ---------- */
function imageType(u8) {
  if (u8[0] === 0xFF && u8[1] === 0xD8 && u8[2] === 0xFF) return "image/jpeg";
  if (u8[0] === 0x89 && u8[1] === 0x50 && u8[2] === 0x4E && u8[3] === 0x47) return "image/png";
  if (String.fromCharCode(...u8.slice(0, 4)) === "RIFF" && String.fromCharCode(...u8.slice(8, 12)) === "WEBP") return "image/webp";
  return "";
}

/* ---------- 라우팅 ---------- */
export async function handleApi(req, env, path) {
  const method = req.method;
  if (!env.STORE) return fail(500, "저장 공간(KV)이 연결되지 않았습니다.");
  if (method !== "GET" && method !== "HEAD") {
    const origin = req.headers.get("Origin");
    if ((origin && origin !== new URL(req.url).origin) || req.headers.get("X-Requested-With") !== "plant-admin") return fail(403, "잘못된 요청입니다.");
  }
  try {
    switch (`${method} ${path}`) {
      case "GET /store": {
        const s = await readStore(env, req);
        return json(s.data, 200, {"x-version": String(s.version), "cache-control": "no-cache"});
      }
      case "GET /me": {
        const [admin, me, code] = await Promise.all([env.STORE.get("admin", "json"), currentAdmin(req, env), setupCode(env)]);
        const keys = admin ? await passkey.listKeys(env) : [];
        const renew = me ? await refreshSession(req, env) : null;
        const device = !me && await deviceOk(req, env, admin);
        return json({ready: !!admin, user: me ? me.user : null, setupCode: !!code, passkey: keys.length > 0, device}, 200, renew ? {"Set-Cookie": renew} : {});
      }
      case "POST /setup": {
        const ip = ipOf(req);
        if (await env.STORE.get("admin")) throw new HttpError(409, "이미 관리자 계정이 있습니다. 로그인해 주세요.");
        const code = await setupCode(env);
        if (!code) throw new HttpError(503, "설정 코드가 준비되지 않았습니다.");
        await checkLimit(env, "setup", ip);
        const b = await body(req);
        if (!same(await sha(String(b.code || "").trim().toUpperCase()), await sha(String(code).toUpperCase()))) {
          await addFail(env, "setup", ip);
          throw new HttpError(401, "설정 코드가 맞지 않습니다.");
        }
        const user = String(b.user || "").trim();
        if (!/^[A-Za-z0-9_.-]{3,32}$/.test(user)) throw new HttpError(400, "아이디는 영문·숫자로 3~32자로 정해 주세요.");
        checkPw(b.password);
        const admin = await makeAdmin(user, b.password, 1);
        await env.STORE.put("admin", JSON.stringify(admin));
        await env.STORE.delete("setup_code");
        await env.STORE.delete("passkeys");   // 계정을 새로 만들면 예전 기기 등록도 지움
        await env.STORE.delete("link");
        return json({user}, 200, {"Set-Cookie": await loginCookies(req, env, admin, b.remember !== false)});
      }
      case "POST /login": {
        const ip = ipOf(req);
        await checkLimit(env, "login", ip);
        const b = await body(req);
        const admin = await env.STORE.get("admin", "json");
        if (!admin) throw new HttpError(409, "아직 관리자 계정이 없습니다.");
        const ok = same(String(b.user || "").trim().toLowerCase(), admin.user.toLowerCase())
          & same(await pbkdf2(String(b.password || ""), admin.salt, admin.iter), admin.hash);
        if (!ok) {
          const left = await addFail(env, "login", ip);
          throw new HttpError(401, "아이디 또는 비밀번호가 틀렸습니다." + (left <= 3 && left > 0 ? ` (${left}번 더 틀리면 15분 동안 막힙니다)` : ""));
        }
        await env.STORE.delete(`rl:login:${ip}`);
        return json({user: admin.user}, 200, {"Set-Cookie": await loginCookies(req, env, admin, b.remember !== false)});
      }
      case "GET /link": {
        await requireAdmin(req, env);
        return json((await env.STORE.get("link", "json")) || {token: null});
      }
      case "POST /link": {
        await requireAdmin(req, env);
        const link = {token: rand(24), created: new Date().toISOString()};
        await env.STORE.put("link", JSON.stringify(link));
        return json(link);
      }
      case "POST /link/delete": {
        await requireAdmin(req, env);
        await env.STORE.delete("link");
        return json({ok: true});
      }
      case "POST /link-login": {
        const ip = ipOf(req);
        await checkLimit(env, "link", ip);
        const [b, link, admin] = await Promise.all([body(req), env.STORE.get("link", "json"), env.STORE.get("admin", "json")]);
        const tok = String(b.token || "");
        if (!admin || !link || !/^[a-f0-9]{48}$/.test(tok) || !same(await sha(tok), await sha(link.token))) {
          await addFail(env, "link", ip);
          throw new HttpError(401, "이 링크는 더 이상 쓸 수 없습니다. 새 링크를 받거나 아이디와 비밀번호로 로그인해 주세요.");
        }
        await env.STORE.delete(`rl:link:${ip}`);
        return json({user: admin.user}, 200, {"Set-Cookie": await loginCookies(req, env, admin, true)});
      }
      case "POST /device-login": {
        const admin = await env.STORE.get("admin", "json");
        if (!await deviceOk(req, env, admin)) throw new HttpError(401, "이 기기는 자동 로그인이 꺼져 있습니다. 아이디와 비밀번호로 한 번 로그인해 주세요.");
        return json({user: admin.user}, 200, {"Set-Cookie": await newSession(env, admin, true)});
      }
      case "POST /device-forget": {
        await forgetDevice(req, env);
        return json({ok: true}, 200, {"Set-Cookie": DEV_CLEAR});
      }
      case "POST /logout": {
        const tok = cookie(req, "sid");
        if (/^[a-f0-9]{64}$/.test(tok)) await env.STORE.delete("sess:" + await sha(tok));
        return json({ok: true}, 200, {"Set-Cookie": "sid=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0"});
      }
      case "POST /password": {
        const admin = await requireAdmin(req, env), ip = ipOf(req);
        await checkLimit(env, "login", ip);
        const b = await body(req);
        if (!same(await pbkdf2(String(b.current || ""), admin.salt, admin.iter), admin.hash)) {
          await addFail(env, "login", ip);
          throw new HttpError(401, "현재 비밀번호가 틀렸습니다.");
        }
        checkPw(b.next);
        const next = await makeAdmin(admin.user, b.next, admin.gen + 1);   // gen이 바뀌면 다른 기기의 로그인은 모두 끝남
        await env.STORE.put("admin", JSON.stringify(next));
        await env.STORE.delete("link");   // 비밀번호를 바꾸면 비밀 링크도 못 쓰게 함 (잃어버린 기기·새어 나간 링크 대비)
        return json({ok: true}, 200, {"Set-Cookie": await loginCookies(req, env, next, true)});
      }
      case "POST /passkey/login/options": {
        const admin = await env.STORE.get("admin", "json");
        if (!admin) throw new HttpError(409, "아직 관리자 계정이 없습니다.");
        await checkLimit(env, "login", ipOf(req));
        return json(await passkey.loginOptions(req, env, admin));
      }
      case "POST /passkey/login": {
        const ip = ipOf(req);
        await checkLimit(env, "login", ip);
        const admin = await env.STORE.get("admin", "json");
        if (!admin) throw new HttpError(409, "아직 관리자 계정이 없습니다.");
        try { await passkey.login(req, env, admin, await body(req)); }
        catch (e) { if (e instanceof passkey.PasskeyError && e.status === 401) await addFail(env, "login", ip); throw e; }
        await env.STORE.delete(`rl:login:${ip}`);
        return json({user: admin.user}, 200, {"Set-Cookie": await loginCookies(req, env, admin, true)});
      }
      case "GET /passkeys": {
        await requireAdmin(req, env);
        return json((await passkey.listKeys(env)).map(k => ({id: k.id, name: k.name, created: k.created, last: k.last || null})));
      }
      case "POST /passkey/register/options": {
        return json(await passkey.registerOptions(req, env, await requireAdmin(req, env)));
      }
      case "POST /passkey/register": {
        const admin = await requireAdmin(req, env);
        return json(await passkey.register(req, env, admin, await body(req)));
      }
      case "POST /passkey/delete": {
        await requireAdmin(req, env);
        await passkey.remove(env, (await body(req)).id);
        return json({ok: true});
      }
      case "PUT /store": {
        await requireAdmin(req, env);
        const b = await body(req);
        const cur = await readStore(env, req);
        if (b.baseVersion !== cur.version) throw new HttpError(409, "다른 기기에서 먼저 저장한 내용이 있습니다.\n‘되돌리기’로 최신 내용을 불러온 뒤 다시 고쳐 주세요.");
        const version = cur.version + 1;
        await env.STORE.put("store", JSON.stringify({version, updatedAt: new Date().toISOString(), data: cleanStore(b.data)}));
        return json({version});
      }
      case "POST /images": {
        await requireAdmin(req, env);
        if (+req.headers.get("Content-Length") > MAX_IMG) throw new HttpError(413, "사진이 너무 큽니다.");
        const buf = new Uint8Array(await req.arrayBuffer());
        if (buf.length > MAX_IMG || buf.length < 12) throw new HttpError(413, "사진이 너무 크거나 비어 있습니다.");
        const type = imageType(buf);
        if (!type) throw new HttpError(400, "JPG·PNG·WEBP 사진만 올릴 수 있습니다.");
        const id = rand(12);
        await env.STORE.put("img:" + id, buf, {metadata: {type}});
        return json({path: "img/" + id});
      }
    }
    return fail(404, "없는 주소입니다.");
  } catch (e) {
    if (e instanceof HttpError || e instanceof passkey.PasskeyError) return fail(e.status, e.message);
    return fail(500, "서버에서 문제가 생겼습니다. 잠시 뒤 다시 시도해 주세요.");
  }
}
