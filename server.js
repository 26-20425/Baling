import http from "node:http";
import crypto from "node:crypto";
import zlib from "node:zlib";
import { promisify } from "node:util";
import { Readable } from "node:stream";

const gzip = promisify(zlib.gzip);
const brotli = promisify(zlib.brotliCompress);

const TARGET = "kickru.com";
const HOST_RE = /^(?:www\.)?kickru\.com$/;
const RE = /(?:www\.)?kickru\.com/g;
const PREFIX = "/~/";
const PORT = process.env.PORT || 3000;
const SECRET = process.env.KEY;

// 정적 파일 캐시 설정
const MAX_TOTAL = (Number(process.env.CACHE_MB) || 100) * 1024 * 1024; // 전체 캐시 용량
const MAX_ITEM = 5 * 1024 * 1024; // 파일 하나당 최대 크기
const DEFAULT_TTL = 600; // 원본에 max-age가 없을 때 (초)
const MAX_TTL = 3600; // 서버 캐시 최대 보관 시간 (초)
const STATIC_RE = /^(text\/css|(application|text)\/(x-)?javascript|image\/|font\/|application\/font|application\/vnd\.ms-fontobject)/i;
const COMPRESSIBLE_RE = /text\/|javascript|json|xml|svg/i;

if (!SECRET) {
  console.error("환경변수 KEY 가 설정되지 않았습니다.");
  process.exit(1);
}

const sha = (s) => crypto.createHash("sha256").update(s).digest();
const AES_KEY = sha(SECRET + ":enc");
const IV_KEY = sha(SECRET + ":iv");

// 같은 경로는 항상 같은 암호문이 나오게 해서 브라우저 캐시가 동작하도록 함
const encCache = new Map();
function encrypt(text) {
  const hit = encCache.get(text);
  if (hit) return hit;
  const iv = crypto.createHmac("sha256", IV_KEY).update(text).digest().subarray(0, 12);
  const c = crypto.createCipheriv("aes-256-gcm", AES_KEY, iv);
  const ct = Buffer.concat([c.update(text, "utf8"), c.final()]);
  const out = Buffer.concat([iv, ct, c.getAuthTag()]).toString("base64url");
  if (encCache.size > 20000) encCache.clear();
  encCache.set(text, out);
  return out;
}

function decrypt(token) {
  const raw = Buffer.from(token, "base64url");
  const iv = raw.subarray(0, 12);
  const tag = raw.subarray(raw.length - 16);
  const ct = raw.subarray(12, raw.length - 16);
  const d = crypto.createDecipheriv("aes-256-gcm", AES_KEY, iv);
  d.setAuthTag(tag);
  return Buffer.concat([d.update(ct), d.final()]).toString("utf8");
}

// 원본 사이트 URL -> 암호화된 프록시 경로
function toProxy(value, base) {
  if (!value) return value;
  const v = value.trim();
  if (/^(#|data:|javascript:|mailto:|tel:|blob:)/i.test(v)) return value;
  let u;
  try { u = new URL(v, base); } catch { return value; }
  if (!HOST_RE.test(u.hostname)) return value;
  return PREFIX + encrypt(u.pathname + u.search) + u.hash;
}

function rewriteHtml(html, base, proxyHost) {
  return html
    .replace(/(\s(?:href|src|action)\s*=\s*)(["'])(.*?)\2/gis, (m, pre, q, val) => pre + q + toProxy(val, base) + q)
    .replace(/\sintegrity\s*=\s*(["']).*?\1/gis, "")
    .replace(RE, proxyHost); // 인라인 스크립트 등에 남은 도메인
}

// ---------- 정적 파일 캐시 (메모리, LRU) ----------
const cache = new Map();
let cacheBytes = 0;

function evict() {
  while (cacheBytes > MAX_TOTAL && cache.size) {
    const [k, e] = cache.entries().next().value;
    cache.delete(k);
    cacheBytes -= e.size;
  }
}

function cacheGet(key) {
  const e = cache.get(key);
  if (!e) return null;
  cache.delete(key);
  if (e.exp < Date.now()) {
    cacheBytes -= e.size;
    return null;
  }
  cache.set(key, e); // 최근 사용으로 갱신
  return e;
}

function cacheSet(key, e) {
  const old = cache.get(key);
  if (old) { cache.delete(key); cacheBytes -= old.size; }
  cache.set(key, e);
  cacheBytes += e.size;
  evict();
}

function ttlOf(cc) {
  const m = /s-maxage=(\d+)/i.exec(cc) || /max-age=(\d+)/i.exec(cc);
  return Math.min(m ? Number(m[1]) : DEFAULT_TTL, MAX_TTL);
}

// ---------- 응답 전송 (압축 포함) ----------
// 텍스트 응답은 압축해서 전송. 캐시 항목이면 압축 결과도 함께 저장해서 재사용
async function sendBuffer(req, res, status, out, buf, entry) {
  const ae = req.headers["accept-encoding"] || "";
  const compressible = COMPRESSIBLE_RE.test(out["content-type"] || "");
  let data = buf;
  if (compressible && buf.length > 1024) {
    const enc = /\bbr\b/.test(ae) ? "br" : /\bgzip\b/.test(ae) ? "gzip" : null;
    if (enc) {
      if (entry && entry.variants[enc]) {
        data = entry.variants[enc];
      } else {
        data = enc === "br"
          ? await brotli(buf, { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 4 } })
          : await gzip(buf, { level: 6 });
        if (entry) {
          entry.variants[enc] = data;
          entry.size += data.length;
          cacheBytes += data.length;
          evict();
        }
      }
      out["content-encoding"] = enc;
    }
  }
  out["vary"] = out["vary"] ? out["vary"] + ", Accept-Encoding" : "Accept-Encoding";
  out["content-length"] = data.length;
  res.writeHead(status, out);
  res.end(req.method === "HEAD" ? undefined : data);
}

const DROP_REQ = new Set([
  "host", "connection", "keep-alive", "transfer-encoding", "upgrade", "content-length",
  "x-forwarded-for", "x-forwarded-proto", "x-forwarded-host", "x-forwarded-port",
  "x-real-ip", "cf-connecting-ip", "true-client-ip", "rndr-id", "render-proxy-ttl",
]);
const DROP_RES = new Set([
  "content-security-policy", "content-security-policy-report-only", "x-frame-options",
  "strict-transport-security", "content-encoding", "content-length", "transfer-encoding",
  "connection", "keep-alive", "set-cookie", "location",
]);

const server = http.createServer(async (req, res) => {
  try {
    if (req.url === "/healthz") {
      res.writeHead(200, { "content-type": "text/plain" });
      return res.end("ok");
    }

    const proxyHost = req.headers.host;
    const u = new URL(req.url, `https://${proxyHost}`);

    // 암호화된 경로는 복호화, 아니면 일반 경로로 처리(JS가 동적으로 만든 요청 대비)
    let realPath = u.pathname + u.search;
    if (u.pathname.startsWith(PREFIX)) {
      try {
        realPath = decrypt(u.pathname.slice(PREFIX.length));
      } catch {
        res.writeHead(400);
        return res.end("Bad request");
      }
    }
    const target = new URL("https://" + TARGET + realPath);

    // 캐시 조회 (GET, Range 요청 아님)
    const cacheKey = proxyHost + realPath;
    const canUseCache = req.method === "GET" && !req.headers.range;
    if (canUseCache) {
      const hit = cacheGet(cacheKey);
      if (hit) {
        return sendBuffer(req, res, 200, { ...hit.headers, "x-proxy-cache": "HIT" }, hit.body, hit);
      }
    }

    const headers = {};
    for (const [k, v] of Object.entries(req.headers)) {
      if (!DROP_REQ.has(k)) headers[k] = v;
    }
    headers["host"] = TARGET;
    headers["origin"] = `https://${TARGET}`;
    headers["referer"] = `https://${TARGET}/`;
    headers["accept-encoding"] = "gzip, deflate";

    const init = { method: req.method, headers, redirect: "manual" };
    if (!["GET", "HEAD"].includes(req.method)) {
      init.body = Readable.toWeb(req);
      init.duplex = "half";
    }

    const upstream = await fetch(target, init);

    const out = {};
    upstream.headers.forEach((v, k) => {
      if (!DROP_RES.has(k)) out[k] = v;
    });

    // 쿠키 도메인 제거
    const cookies = upstream.headers.getSetCookie?.() || [];
    if (cookies.length) out["set-cookie"] = cookies.map((c) => c.replace(/;\s*Domain=[^;]+/i, ""));

    // 리다이렉트도 암호화된 주소로
    const loc = upstream.headers.get("location");
    if (loc) {
      out["location"] = toProxy(loc, target.href);
      res.writeHead(upstream.status, out);
      return res.end();
    }

    const type = upstream.headers.get("content-type") || "";
    const cc = upstream.headers.get("cache-control") || "";
    const ttl = ttlOf(cc);

    // 정적 파일(css, js, 이미지, 폰트)만 캐시 대상. 쿠키를 설정하는 응답과 no-store, private은 제외
    const cacheable =
      canUseCache &&
      upstream.status === 200 &&
      !cookies.length &&
      STATIC_RE.test(type) &&
      !/no-store|private/i.test(cc) &&
      ttl > 0;

    const makeEntry = (buf) => {
      if (!cacheable || buf.length > MAX_ITEM) return null;
      if (!out["cache-control"]) out["cache-control"] = `public, max-age=${ttl}`;
      const entry = { headers: { ...out }, body: buf, variants: {}, exp: Date.now() + ttl * 1000, size: buf.length };
      cacheSet(cacheKey, entry);
      return entry;
    };

    if (/text\/html/i.test(type)) {
      const body = rewriteHtml(await upstream.text(), target.href, proxyHost);
      return sendBuffer(req, res, upstream.status, out, Buffer.from(body, "utf8"), null);
    }

    if (/javascript|json|css|xml|text\//i.test(type)) {
      const buf = Buffer.from((await upstream.text()).replace(RE, proxyHost), "utf8");
      return sendBuffer(req, res, upstream.status, out, buf, makeEntry(buf));
    }

    // 캐시 대상 이미지/폰트는 통째로 받아서 저장 (크기를 알 수 있고 5MB 이하일 때만)
    const cl = Number(upstream.headers.get("content-length") || 0);
    if (cacheable && cl > 0 && cl <= MAX_ITEM && req.method === "GET") {
      const buf = Buffer.from(await upstream.arrayBuffer());
      return sendBuffer(req, res, upstream.status, out, buf, makeEntry(buf));
    }

    // 영상 등 나머지는 그대로 스트리밍
    if (cl && !upstream.headers.get("content-encoding")) out["content-length"] = cl;
    res.writeHead(upstream.status, out);
    if (!upstream.body || req.method === "HEAD") return res.end();
    const stream = Readable.fromWeb(upstream.body);
    stream.on("error", () => res.destroy());
    stream.pipe(res);
  } catch (err) {
    console.error(err);
    if (!res.headersSent) res.writeHead(502);
    res.end("Bad gateway");
  }
});

server.listen(PORT, () => console.log(`listening on ${PORT}`));
