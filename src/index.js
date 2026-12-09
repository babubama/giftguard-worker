/*
 * GIFTGUARD Cloudflare Worker — production-minded starter backend
 * Requires: D1 binding DB; secrets BOT_TOKEN, WEBHOOK_SECRET; vars WEBAPP_URL, ADMIN_IDS.
 * This code NEVER treats Telegram gift metadata as proof of ownership/custody.
 * Internal 24h release credits the seller's GIFTGUARD ledger only; it does not send crypto.
 */

const WORKER_VERSION = "1.0.0-rc6-share-link-first-join";
const BOT_USERNAME_DEFAULT = "GiftGuardapp";
const ADMIN_IDS_DEFAULT = ["5588574631", "8476691239"];
const CUSTODY_USERNAME_DEFAULT = "GiftGuardAdmin";
const INIT_DATA_MAX_AGE = 24 * 60 * 60;
const CURRENCIES = {
  XTR: { decimals: 0 }, TON: { decimals: 9 }, USDT: { decimals: 6 },
  BTC: { decimals: 8 }, ETH: { decimals: 8 }, BNB: { decimals: 8 },
  SOL: { decimals: 9 }, USDC: { decimals: 6 }, XRP: { decimals: 6 }
};
const ACTIVE_DEAL_STATUSES = [
  "invited", "accepted", "awaiting_gift_transfer", "transfer_declared",
  "confirmed_wait_24h", "disputed", "paused", "paying_out"
];

class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

function j(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...extraHeaders }
  });
}
function ok(data = {}) { return j({ ok: true, ...data }); }
function fail(status, message) { return j({ ok: false, error: message }, status); }
function nowIso() { return new Date().toISOString(); }
function uuid() { return crypto.randomUUID(); }
function db(env) {
  if (!env.DB) throw new HttpError(503, "Не подключена база Cloudflare D1 (binding DB).");
  return env.DB;
}
function botUsername(env) { return String(env.BOT_USERNAME || BOT_USERNAME_DEFAULT).replace(/^@/, ""); }
function custodyUsername(env) { return String(env.CUSTODY_USERNAME || CUSTODY_USERNAME_DEFAULT).replace(/^@/, ""); }
function adminIds(env) {
  const configured = String(env.ADMIN_IDS || "").split(/[\s,;]+/).filter(Boolean);
  return new Set([...ADMIN_IDS_DEFAULT, ...configured].map(String));
}
function isAdmin(env, id) { return adminIds(env).has(String(id)); }
function webAppUrl(env) {
  const value = String(env.WEBAPP_URL || "").trim();
  if (!value) return "";
  try { const u = new URL(value); return u.protocol === "https:" ? u.toString() : ""; } catch { return ""; }
}
function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, c => ({ "&":"&amp;", "<":"&lt;", ">":"&gt;", '"':"&quot;", "'":"&#39;" }[c]));
}
function normalizeUsername(value) {
  return String(value || "").trim().replace(/^@/, "").toLowerCase();
}
function parseGiftSlug(value) {
  const raw = String(value || "").trim();
  if (/^[A-Za-z0-9_-]{3,100}$/.test(raw)) return raw;
  try {
    const u = new URL(raw);
    if (!["t.me", "telegram.me"].includes(u.hostname.toLowerCase())) return null;
    const parts = u.pathname.split("/").filter(Boolean);
    if (parts.length !== 2 || parts[0] !== "nft") return null;
    const slug = decodeURIComponent(parts[1]);
    return /^[A-Za-z0-9_-]{3,100}$/.test(slug) ? slug : null;
  } catch { return null; }
}
function moneyToMinor(value, currency) {
  const meta = CURRENCIES[currency];
  if (!meta) throw new HttpError(400, "Неизвестная валюта.");
  const s = String(value ?? "").trim();
  if (!/^(?:0|[1-9]\d*)(?:\.\d+)?$/.test(s)) throw new HttpError(400, "Сумма должна быть положительным десятичным числом.");
  const [whole, fraction = ""] = s.split(".");
  if (fraction.length > meta.decimals) throw new HttpError(400, `Для ${currency} допустимо не более ${meta.decimals} знаков после запятой.`);
  if (currency === "XTR" && fraction.length) throw new HttpError(400, "Telegram Stars указываются целым числом.");
  const valueBig = BigInt(whole) * (10n ** BigInt(meta.decimals)) + BigInt((fraction + "0".repeat(meta.decimals)).slice(0, meta.decimals) || "0");
  if (valueBig <= 0n || valueBig > BigInt(Number.MAX_SAFE_INTEGER)) throw new HttpError(400, "Сумма вне допустимого диапазона.");
  return Number(valueBig);
}
function minorToMoney(value, currency) {
  const decimals = CURRENCIES[currency]?.decimals ?? 0;
  const n = BigInt(Math.max(0, Math.trunc(Number(value) || 0)));
  if (!decimals) return n.toString();
  const scale = 10n ** BigInt(decimals);
  const whole = n / scale;
  const fraction = (n % scale).toString().padStart(decimals, "0").replace(/0+$/, "");
  return fraction ? `${whole}.${fraction}` : whole.toString();
}
function rgb24(value) {
  if (value == null || !Number.isFinite(Number(value))) return null;
  return `#${(Number(value) >>> 0).toString(16).padStart(6, "0").slice(-6)}`;
}
function originOf(request) { return new URL(request.url).origin; }
function corsHeaders(request, env) {
  const origin = request.headers.get("Origin");
  const allowed = String(env.APP_ORIGIN || "").replace(/\/$/, "");
  const workerOrigin = originOf(request);
  const headers = { "Vary": "Origin", "Access-Control-Allow-Methods": "GET,POST,OPTIONS", "Access-Control-Allow-Headers": "Content-Type, X-Telegram-Init-Data, Idempotency-Key, X-Setup-Secret", "Access-Control-Max-Age": "86400" };
  if (origin && (origin === workerOrigin || (allowed && origin === allowed))) headers["Access-Control-Allow-Origin"] = origin;
  return headers;
}
function responseWithCors(response, request, env) {
  const headers = new Headers(response.headers);
  for (const [k, v] of Object.entries(corsHeaders(request, env))) headers.set(k, v);
  return new Response(response.body, { status: response.status, headers });
}
async function readJson(request) {
  const text = await request.text();
  if (!text) return {};
  if (text.length > 64_000) throw new HttpError(413, "Слишком большой запрос.");
  try { return JSON.parse(text); } catch { throw new HttpError(400, "Некорректный JSON."); }
}
async function hmacSha256(keyBytes, message) {
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(message)));
}
function bytesToHex(bytes) { return [...bytes].map(b => b.toString(16).padStart(2, "0")).join(""); }
function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
async function validateInitData(raw, env) {
  if (!raw || typeof raw !== "string") throw new HttpError(401, "Откройте приложение через Telegram: initData отсутствует.");
  if (!env.BOT_TOKEN) throw new HttpError(503, "Не настроен BOT_TOKEN.");
  const params = new URLSearchParams(raw);
  const suppliedHash = params.get("hash");
  if (!suppliedHash || !/^[a-f0-9]{64}$/i.test(suppliedHash)) throw new HttpError(401, "Подпись Telegram initData отсутствует.");
  const pairs = [];
  for (const [key, value] of params.entries()) {
    if (key === "hash") continue;
    pairs.push(`${key}=${value}`);
  }
  pairs.sort();
  const checkString = pairs.join("\n");
  const secretKey = await hmacSha256(new TextEncoder().encode("WebAppData"), env.BOT_TOKEN);
  const calculated = bytesToHex(await hmacSha256(secretKey, checkString));
  if (!constantTimeEqual(calculated.toLowerCase(), suppliedHash.toLowerCase())) throw new HttpError(401, "Подпись Telegram initData не прошла проверку.");
  const authDate = Number(params.get("auth_date"));
  const maxAge = Math.min(7 * 24 * 3600, Math.max(60, Number(env.INIT_DATA_MAX_AGE_SECONDS || INIT_DATA_MAX_AGE)));
  const current = Math.floor(Date.now() / 1000);
  if (!Number.isFinite(authDate) || authDate > current + 60 || current - authDate > maxAge) throw new HttpError(401, "Сессия Telegram устарела. Закройте и снова откройте приложение.");
  let user;
  try { user = JSON.parse(params.get("user") || "null"); } catch { user = null; }
  if (!user || !/^\d{5,20}$/.test(String(user.id || ""))) throw new HttpError(401, "В initData отсутствует корректный Telegram user ID.");
  return { id: String(user.id), username: user.username || null, firstName: user.first_name || "", lastName: user.last_name || "", languageCode: user.language_code || null, photoUrl: user.photo_url || null, allowsWriteToPm: Boolean(user.allows_write_to_pm), rawUser: user };
}
async function upsertUser(env, user) {
  const d = db(env);
  await d.prepare(`INSERT INTO users (id, username, first_name, last_name, language_code, photo_url, allows_write_to_pm, created_at, updated_at, last_seen_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(id) DO UPDATE SET
      username=COALESCE(NULLIF(excluded.username,''), users.username),
      first_name=COALESCE(NULLIF(excluded.first_name,''), users.first_name),
      last_name=COALESCE(NULLIF(excluded.last_name,''), users.last_name),
      language_code=COALESCE(excluded.language_code, users.language_code),
      photo_url=COALESCE(excluded.photo_url, users.photo_url),
      allows_write_to_pm=MAX(users.allows_write_to_pm, excluded.allows_write_to_pm),
      updated_at=excluded.updated_at, last_seen_at=excluded.last_seen_at`)
    .bind(user.id, user.username, user.firstName, user.lastName, user.languageCode, user.photoUrl, user.allowsWriteToPm ? 1 : 0, nowIso(), nowIso(), nowIso()).run();
}
async function auth(request, env) {
  const raw = request.headers.get("X-Telegram-Init-Data") || "";
  const user = await validateInitData(raw, env);
  await upsertUser(env, user);
  return { user, admin: isAdmin(env, user.id) };
}
function requireAdmin(context) { if (!context.admin) throw new HttpError(403, "Недостаточно прав администратора."); }
function idempotencyKey(request) {
  const key = String(request.headers.get("Idempotency-Key") || "").trim();
  if (!/^[A-Za-z0-9:_-]{8,128}$/.test(key)) throw new HttpError(400, "Передайте корректный Idempotency-Key.");
  return key;
}
async function telegram(env, method, payload = {}) {
  if (!env.BOT_TOKEN) throw new HttpError(503, "Не настроен BOT_TOKEN.");
  const response = await fetch(`https://api.telegram.org/bot${env.BOT_TOKEN}/${method}`, {
    method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(payload)
  });
  let data;
  try { data = await response.json(); } catch { throw new HttpError(502, "Telegram вернул некорректный ответ."); }
  if (!response.ok || !data.ok) {
    const message = String(data?.description || `Telegram API ${method}: HTTP ${response.status}`).slice(0, 300);
    const err = new Error(message); err.telegram = true; err.errorCode = data?.error_code || response.status; throw err;
  }
  return data.result;
}
async function getUniqueGift(env, slug, forceFresh = false) {
  const safe = parseGiftSlug(slug);
  if (!safe) throw new HttpError(400, "Некорректная ссылка на уникальный Telegram-подарок.");
  if (!forceFresh) {
    const cached = await db(env).prepare("SELECT metadata_json,cached_at FROM gift_cache WHERE slug=?").bind(safe).first();
    if (cached && Date.now() - new Date(cached.cached_at).getTime() < 60 * 60 * 1000) {
      try { return JSON.parse(cached.metadata_json); } catch { /* refresh corrupt cache */ }
    }
  }
  try {
    const gift = await telegram(env, "getUniqueGift", { name: safe });
    await db(env).prepare(`INSERT INTO gift_cache (slug,metadata_json,cached_at) VALUES (?,?,?)
      ON CONFLICT(slug) DO UPDATE SET metadata_json=excluded.metadata_json,cached_at=excluded.cached_at`)
      .bind(safe, JSON.stringify(gift), nowIso()).run();
    return gift;
  } catch (e) {
    if (e instanceof HttpError && e.status >= 500) throw e;
    throw new HttpError(e.errorCode === 404 ? 404 : 422, "Telegram не смог найти уникальный подарок по этой ссылке.");
  }
}
function proxyStickerUrl(request, slug, type) {
  const u = new URL(request.url);
  u.pathname = "/api/gifts/sticker";
  u.search = new URLSearchParams({ slug, type }).toString();
  return u.toString();
}
function normalizedGift(gift, request, slug) {
  const colors = gift?.backdrop?.colors || {};
  return {
    slug: gift.name || slug,
    name: gift.name || slug,
    baseName: gift.base_name || "Telegram Gift",
    number: gift.number ?? null,
    model: gift.model?.name || "Не указано",
    modelDocumentId: gift.model?.sticker?.file_unique_id || null,
    symbol: gift.symbol?.name || "Не указано",
    symbolDocumentId: gift.symbol?.sticker?.file_unique_id || null,
    backdrop: {
      name: gift.backdrop?.name || "Не указано",
      centerColor: rgb24(colors.center_color), edgeColor: rgb24(colors.edge_color),
      symbolColor: rgb24(colors.symbol_color), textColor: rgb24(colors.text_color),
      rarity: gift.backdrop?.rarity_per_mille ?? null
    },
    modelRarity: gift.model?.rarity_per_mille ?? null,
    symbolRarity: gift.symbol?.rarity_per_mille ?? null,
    backdropRarity: gift.backdrop?.rarity_per_mille ?? null,
    modelImage: gift.model?.sticker?.file_id ? proxyStickerUrl(request, slug, "model") : null,
    symbolImage: gift.symbol?.sticker?.file_id ? proxyStickerUrl(request, slug, "symbol") : null,
    isFromBlockchain: Boolean(gift.is_from_blockchain),
    isBurned: Boolean(gift.is_burned),
    isPremium: Boolean(gift.is_premium),
    metadataSource: "Telegram Bot API getUniqueGift",
    ownershipVerified: false
  };
}
async function ensureWalletAccount(env, userId, currency) {
  await db(env).prepare(`INSERT OR IGNORE INTO wallet_accounts (user_id,currency,available_minor,held_minor,version,last_operation_id,updated_at) VALUES (?,?,0,0,0,NULL,?)`).bind(String(userId), currency, nowIso()).run();
  return db(env).prepare("SELECT * FROM wallet_accounts WHERE user_id=? AND currency=?").bind(String(userId), currency).first();
}
async function findLedger(env, key) {
  return db(env).prepare("SELECT * FROM wallet_ledger WHERE idempotency_key=?").bind(key).first();
}
function assertSameCredit(existing, { userId, currency, amountMinor, type, actorId, reason }) {
  if (String(existing.user_id) !== String(userId) || existing.currency !== currency || Number(existing.delta_available_minor) !== Number(amountMinor) || existing.entry_type !== type || String(existing.actor_user_id || "") !== String(actorId || "") || String(existing.reason || "") !== String(reason || "")) {
    throw new HttpError(409, "Idempotency-Key уже использован для другой операции. Создайте новый ключ.");
  }
}
async function creditWallet(env, { userId, currency, amountMinor, type, actorId = null, reason = "", idempotencyKey: idem, reference = null }) {
  if (!CURRENCIES[currency] || !Number.isSafeInteger(amountMinor) || amountMinor <= 0) throw new HttpError(400, "Некорректная сумма начисления.");
  const existing = await findLedger(env, idem);
  if (existing) {
    assertSameCredit(existing, { userId, currency, amountMinor, type, actorId, reason });
    return { ledgerEntryId: existing.id, balance: { currency, available: minorToMoney(existing.available_after_minor, currency), held: minorToMoney(existing.held_after_minor, currency) }, duplicate: true };
  }
  for (let attempt = 0; attempt < 4; attempt++) {
    const account = await ensureWalletAccount(env, userId, currency);
    const before = Number(account.available_minor);
    const after = before + amountMinor;
    if (!Number.isSafeInteger(after)) throw new HttpError(400, "Баланс превысит допустимый диапазон.");
    const opId = uuid();
    const ledgerId = uuid();
    const results = await db(env).batch([
      db(env).prepare(`UPDATE wallet_accounts SET available_minor=available_minor+?, version=version+1, last_operation_id=?, updated_at=? WHERE user_id=? AND currency=? AND version=?`)
        .bind(amountMinor, opId, nowIso(), String(userId), currency, Number(account.version)),
      db(env).prepare(`INSERT INTO wallet_ledger (id,user_id,currency,delta_available_minor,delta_held_minor,available_after_minor,held_after_minor,entry_type,actor_user_id,reason,reference,idempotency_key,created_at)
        SELECT ?,user_id,currency,?,0,available_minor,held_minor,?,?,?,?,?,? FROM wallet_accounts WHERE user_id=? AND currency=? AND last_operation_id=?`)
        .bind(ledgerId, amountMinor, type, actorId, reason, reference, idem, nowIso(), String(userId), currency, opId)
    ]);
    if ((results?.[0]?.meta?.changes || 0) === 1) {
      const final = await db(env).prepare("SELECT * FROM wallet_accounts WHERE user_id=? AND currency=?").bind(String(userId), currency).first();
      return { ledgerEntryId: ledgerId, balance: { currency, available: minorToMoney(final.available_minor, currency), held: minorToMoney(final.held_minor, currency) }, duplicate: false };
    }
    const dup = await findLedger(env, idem);
    if (dup) return { ledgerEntryId: dup.id, balance: { currency, available: minorToMoney(dup.available_after_minor, currency), held: minorToMoney(dup.held_after_minor, currency) }, duplicate: true };
  }
  throw new HttpError(409, "Баланс одновременно изменяется. Повторите операцию.");
}
async function reserveWallet(env, { deal, userId }) {
  const currency = deal.currency, amount = Number(deal.price_minor);
  const idem = `deal:${deal.id}:reserve`;
  const existing = await findLedger(env, idem);
  if (existing) {
    await db(env).prepare("UPDATE deals SET status='awaiting_gift_transfer',payment_reserved=1,updated_at=? WHERE id=? AND status='accepted'").bind(nowIso(), deal.id).run();
    return { alreadyReserved: true };
  }
  for (let attempt = 0; attempt < 4; attempt++) {
    const account = await ensureWalletAccount(env, userId, currency);
    if (Number(account.available_minor) < amount) throw new HttpError(402, `Недостаточно средств. Доступно: ${minorToMoney(account.available_minor, currency)} ${currency}.`);
    const opId = uuid(), ledgerId = uuid();
    const results = await db(env).batch([
      db(env).prepare(`UPDATE wallet_accounts SET available_minor=available_minor-?, held_minor=held_minor+?, version=version+1,last_operation_id=?,updated_at=? WHERE user_id=? AND currency=? AND version=? AND available_minor>=?`)
        .bind(amount, amount, opId, nowIso(), String(userId), currency, Number(account.version), amount),
      db(env).prepare(`INSERT INTO wallet_ledger (id,user_id,currency,delta_available_minor,delta_held_minor,available_after_minor,held_after_minor,entry_type,actor_user_id,reason,reference,idempotency_key,created_at)
        SELECT ?,user_id,currency,?,?,available_minor,held_minor,'deal_reserve',?,? ,?,?,? FROM wallet_accounts WHERE user_id=? AND currency=? AND last_operation_id=?`)
        .bind(ledgerId, -amount, amount, String(userId), `Резерв средств по сделке ${deal.deal_number}`, deal.id, idem, nowIso(), String(userId), currency, opId),
      db(env).prepare(`UPDATE deals SET status='awaiting_gift_transfer',payment_reserved=1,updated_at=? WHERE id=? AND status='accepted' AND EXISTS (SELECT 1 FROM wallet_accounts WHERE user_id=? AND currency=? AND last_operation_id=?)`)
        .bind(nowIso(), deal.id, String(userId), currency, opId)
    ]);
    if ((results?.[0]?.meta?.changes || 0) === 1) return { alreadyReserved: false };
    const dup = await findLedger(env, idem); if (dup) return { alreadyReserved: true };
  }
  throw new HttpError(409, "Не удалось зарезервировать оплату. Повторите попытку.");
}
async function moveHeldToBuyerAvailable(env, deal, adminId, reason) {
  const userId = String(deal.buyer_id), currency = deal.currency, amount = Number(deal.price_minor);
  const idem = `deal:${deal.id}:refund`;
  const existing = await findLedger(env, idem); if (existing) return existing.id;
  for (let attempt = 0; attempt < 4; attempt++) {
    const account = await ensureWalletAccount(env, userId, currency);
    if (Number(account.held_minor) < amount) throw new HttpError(409, "В удержании нет полной суммы для возврата. Нужна ручная проверка.");
    const op = uuid(), ledgerId = uuid();
    const results = await db(env).batch([
      db(env).prepare(`UPDATE wallet_accounts SET available_minor=available_minor+?,held_minor=held_minor-?,version=version+1,last_operation_id=?,updated_at=? WHERE user_id=? AND currency=? AND version=? AND held_minor>=?`)
        .bind(amount, amount, op, nowIso(), userId, currency, Number(account.version), amount),
      db(env).prepare(`INSERT INTO wallet_ledger (id,user_id,currency,delta_available_minor,delta_held_minor,available_after_minor,held_after_minor,entry_type,actor_user_id,reason,reference,idempotency_key,created_at)
        SELECT ?,user_id,currency,?,?,available_minor,held_minor,'deal_refund',?,?,?, ?,? FROM wallet_accounts WHERE user_id=? AND currency=? AND last_operation_id=?`)
        .bind(ledgerId, amount, -amount, String(adminId), reason, deal.id, idem, nowIso(), userId, currency, op)
    ]);
    if ((results?.[0]?.meta?.changes || 0) === 1) return ledgerId;
    const dup = await findLedger(env, idem); if (dup) return dup.id;
  }
  throw new HttpError(409, "Не удалось вернуть резерв. Повторите позже.");
}
async function enqueueNotification(env, chatId, text, key, replyMarkup = null) {
  if (!chatId || !text) return;
  await db(env).prepare(`INSERT OR IGNORE INTO notification_queue (id,chat_id,text,reply_markup_json,status,attempts,next_attempt_at,locked_until,last_error,idempotency_key,created_at,updated_at)
    VALUES (?,?,?,?, 'pending',0,?,NULL,NULL,?,?,?)`)
    .bind(uuid(), String(chatId), String(text).slice(0, 3900), replyMarkup ? JSON.stringify(replyMarkup) : null, nowIso(), key, nowIso(), nowIso()).run();
}
async function enqueueForUsers(env, ids, text, keyPrefix) {
  for (const id of [...new Set(ids.map(String))]) await enqueueNotification(env, id, text, `${keyPrefix}:${id}`);
}
async function queueDealParticipants(env, deal, text, key) {
  await enqueueForUsers(env, [deal.buyer_id, deal.seller_id], text, key);
}
async function processNotifications(env, limit = 20) {
  const d = db(env), now = nowIso();
  const rows = await d.prepare(`SELECT * FROM notification_queue WHERE status IN ('pending','retry','sending') AND next_attempt_at<=? AND (locked_until IS NULL OR locked_until<?) ORDER BY created_at LIMIT ?`).bind(now, now, limit).all();
  for (const row of rows.results || []) {
    const lockUntil = new Date(Date.now() + 60_000).toISOString();
    const lock = await d.prepare(`UPDATE notification_queue SET status='sending',locked_until=?,updated_at=? WHERE id=? AND status IN ('pending','retry','sending') AND (locked_until IS NULL OR locked_until<?)`)
      .bind(lockUntil, nowIso(), row.id, nowIso()).run();
    if ((lock.meta?.changes || 0) !== 1) continue;
    try {
      let markup = null;
      if (row.reply_markup_json) {
        try { markup = JSON.parse(row.reply_markup_json); } catch { markup = null; }
      }
      const copy = markup && markup.__giftguard_copy_message;
      if (copy && copy.from_chat_id != null && Number.isSafeInteger(Number(copy.message_id))) {
        await telegram(env, "copyMessage", {
          chat_id: row.chat_id,
          from_chat_id: String(copy.from_chat_id),
          message_id: Number(copy.message_id),
          disable_notification: false
        });
      } else {
        const payload = { chat_id: row.chat_id, text: row.text, disable_web_page_preview: true };
        if (markup) payload.reply_markup = markup;
        await telegram(env, "sendMessage", payload);
      }
      await d.prepare("UPDATE notification_queue SET status='sent',locked_until=NULL,last_error=NULL,updated_at=? WHERE id=?").bind(nowIso(), row.id).run();
    } catch (e) {
      const attempts = Number(row.attempts) + 1;
      const permanent = Number(e.errorCode || 0) === 403 || Number(e.errorCode || 0) === 400;
      if (Number(e.errorCode || 0) === 403) await d.prepare("UPDATE users SET blocked=1,updated_at=? WHERE id=?").bind(nowIso(), String(row.chat_id)).run();
      const delay = Math.min(3600, 15 * (2 ** Math.min(attempts, 8)));
      await d.prepare(`UPDATE notification_queue SET status=?,attempts=?,next_attempt_at=?,locked_until=NULL,last_error=?,updated_at=? WHERE id=?`)
        .bind(permanent || attempts >= 10 ? "failed" : "retry", attempts, new Date(Date.now() + delay * 1000).toISOString(), String(e.message || "Telegram send failed").slice(0, 300), nowIso(), row.id).run();
    }
  }
}
async function processPayouts(env, limit = 10) {
  const d = db(env);
  const rows = await d.prepare(`SELECT * FROM deals WHERE status IN ('confirmed_wait_24h','paying_out') AND release_at IS NOT NULL AND release_at<=? ORDER BY release_at LIMIT ?`).bind(nowIso(), limit).all();
  for (const deal of rows.results || []) {
    if (!deal.payout_operation_id) {
      const op = uuid();
      await d.prepare(`UPDATE deals SET status='paying_out',payout_operation_id=?,updated_at=? WHERE id=? AND status='confirmed_wait_24h' AND release_at<=? AND payout_operation_id IS NULL`)
        .bind(op, nowIso(), deal.id, nowIso()).run();
    }
    const current = await d.prepare("SELECT * FROM deals WHERE id=?").bind(deal.id).first();
    if (!current || current.status !== "paying_out") continue;
    const buyerKey = `deal:${current.id}:payout:buyer`, sellerKey = `deal:${current.id}:payout:seller`;
    let buyerLedger = await findLedger(env, buyerKey);
    if (!buyerLedger) {
      const account = await ensureWalletAccount(env, current.buyer_id, current.currency);
      const amount = Number(current.price_minor);
      if (Number(account.held_minor) < amount) {
        await audit(env, null, "payout_blocked", current.id, "Недостаточно средств в удержании для внутреннего завершения.");
        continue;
      }
      const op = current.payout_operation_id, ledgerId = uuid();
      const results = await d.batch([
        d.prepare(`UPDATE wallet_accounts SET held_minor=held_minor-?,version=version+1,last_operation_id=?,updated_at=? WHERE user_id=? AND currency=? AND version=? AND held_minor>=?`)
          .bind(amount, op, nowIso(), String(current.buyer_id), current.currency, Number(account.version), amount),
        d.prepare(`INSERT INTO wallet_ledger (id,user_id,currency,delta_available_minor,delta_held_minor,available_after_minor,held_after_minor,entry_type,actor_user_id,reason,reference,idempotency_key,created_at)
          SELECT ?,user_id,currency,0,?,available_minor,held_minor,'deal_release_debit',NULL,?,?,?,? FROM wallet_accounts WHERE user_id=? AND currency=? AND last_operation_id=?`)
          .bind(ledgerId, -amount, `Удержание передано продавцу по сделке ${current.deal_number}`, current.id, buyerKey, nowIso(), String(current.buyer_id), current.currency, op)
      ]);
      if ((results?.[0]?.meta?.changes || 0) !== 1) continue;
      buyerLedger = await findLedger(env, buyerKey);
    }
    let sellerLedger = await findLedger(env, sellerKey);
    if (!sellerLedger) {
      try {
        await creditWallet(env, { userId: current.seller_id, currency: current.currency, amountMinor: Number(current.price_minor), type: "deal_release_credit", actorId: null, reason: `Получение средств по завершённой сделке ${current.deal_number}`, reference: current.id, idempotencyKey: sellerKey });
      } catch (e) { await audit(env, null, "payout_retry", current.id, e.message); continue; }
      sellerLedger = await findLedger(env, sellerKey);
    }
    if (buyerLedger && sellerLedger) {
      await d.prepare(`UPDATE deals SET status='completed',completed_at=?,updated_at=? WHERE id=? AND status='paying_out'`).bind(nowIso(), nowIso(), current.id).run();
      await queueDealParticipants(env, current, `Сделка #${current.deal_number} завершена. Средства зачислены продавцу на внутренний баланс GIFTGUARD: ${minorToMoney(current.price_minor, current.currency)} ${current.currency}. Внешний вывод не выполнялся.`, `deal:${current.id}:completed`);
    }
  }
}
async function audit(env, actorId, action, targetId, details) {
  try { await db(env).prepare(`INSERT INTO admin_audit (id,actor_user_id,action,target_id,details,created_at) VALUES (?,?,?,?,?,?)`)
    .bind(uuid(), actorId == null ? null : String(actorId), String(action), targetId == null ? null : String(targetId), String(details || "").slice(0, 1000), nowIso()).run(); } catch { /* audit errors are logged by Cloudflare; never leak SQL */ }
}
function userReplyKeyboard(env, admin = false) {
  // Reply Keyboard buttons send ordinary text. The bot then replies with an
  // inline Web App button, which is the supported authenticated launch flow.
  const keyboard = [
    [{ text: "Открыть GIFTGUARD" }],
    [{ text: "Пополнение" }, { text: "Поддержка" }],
    [{ text: "Главный администратор" }]
  ];
  if (admin) keyboard.push([{ text: "Панель администратора" }, { text: "Рассылка" }]);
  return { keyboard, resize_keyboard: true, is_persistent: true, input_field_placeholder: "Выберите действие" };
}
async function sendContactCard(env, chatId, heading) {
  const username = custodyUsername(env);
  await telegram(env, "sendMessage", {
    chat_id: String(chatId),
    text: `${heading}\n\nСвязаться: @${username}`,
    reply_markup: { inline_keyboard: [[{ text: "Написать @" + username, url: `https://t.me/${username}` }]] },
    disable_web_page_preview: true
  });
}
function broadcastModeKey(userId) { return `broadcast_mode:${String(userId)}`; }
async function setBroadcastMode(env, userId) {
  await db(env).prepare(`INSERT INTO app_settings (key,value,updated_at) VALUES (?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at`)
    .bind(broadcastModeKey(userId), JSON.stringify({ startedAt: Date.now() }), nowIso()).run();
}
async function getBroadcastMode(env, userId) {
  const row = await db(env).prepare("SELECT value FROM app_settings WHERE key=?").bind(broadcastModeKey(userId)).first();
  if (!row?.value) return false;
  try {
    const value = JSON.parse(row.value);
    if (!value?.startedAt || Date.now() - Number(value.startedAt) > 30 * 60 * 1000) {
      await clearBroadcastMode(env, userId);
      return false;
    }
  } catch {
    await clearBroadcastMode(env, userId);
    return false;
  }
  return true;
}
async function clearBroadcastMode(env, userId) {
  await db(env).prepare("DELETE FROM app_settings WHERE key=?").bind(broadcastModeKey(userId)).run();
}
async function queueBroadcastCopy(env, adminId, message) {
  const rows = await db(env).prepare("SELECT id FROM users WHERE blocked=0 AND bot_started=1 AND id<>? ORDER BY created_at")
    .bind(String(adminId)).all();
  const recipients = rows.results || [];
  const broadcastId = `tg-${String(message.chat.id)}-${String(message.message_id)}`;
  const summary = String(message.text || message.caption || "[Медиа-сообщение]").slice(0, 3900);
  const now = nowIso();
  await db(env).prepare("INSERT OR IGNORE INTO broadcasts (id,created_by,text,scheduled_at,status,recipient_count,created_at) VALUES (?,?,?,?,'queued',?,?)")
    .bind(broadcastId, String(adminId), summary, now, recipients.length, now).run();
  const metadata = JSON.stringify({ __giftguard_copy_message: { from_chat_id: String(message.chat.id), message_id: Number(message.message_id) } });
  const statements = recipients.map(user => db(env).prepare(`INSERT OR IGNORE INTO notification_queue (id,chat_id,text,reply_markup_json,status,attempts,next_attempt_at,locked_until,last_error,idempotency_key,created_at,updated_at)
    VALUES (?,?,?,?,'pending',0,?,NULL,NULL,?,?,?)`)
    .bind(uuid(), String(user.id), "__GIFTGUARD_BROADCAST_COPY__", metadata, now, `broadcast:${broadcastId}:${user.id}`, now, now));
  for (let i = 0; i < statements.length; i += 50) await db(env).batch(statements.slice(i, i + 50));
  await audit(env, adminId, "broadcast_queued", broadcastId, `recipients=${recipients.length}; source_message=${message.message_id}; copyMessage; notifications_enabled`);
  return { broadcastId, recipientCount: recipients.length };
}
async function sendBroadcastPrompt(env, chatId) {
  await telegram(env, "sendMessage", {
    chat_id: String(chatId),
    text: "Рассылка GIFTGUARD\n\nОтправьте следующим сообщением текст, фото, видео, документ или другое сообщение. Бот скопирует его всем пользователям, которые запускали @GiftGuardapp. Уведомления будут отправлены не в тихом режиме.\n\nДля отмены нажмите кнопку ниже или отправьте /cancel. Сценарий автоматически закроется через 30 минут.",
    reply_markup: { inline_keyboard: [[{ text: "Отменить рассылку", callback_data: "admin:broadcast:cancel" }]] }
  });
}
async function botStart(env, message) {
  const from = message.from;
  if (!from?.id || String(message.chat?.type) !== "private") return;
  const u = { id: String(from.id), username: from.username || null, firstName: from.first_name || "", lastName: from.last_name || "", languageCode: from.language_code || null, photoUrl: null, allowsWriteToPm: true };
  await upsertUser(env, u);
  await db(env).prepare("UPDATE users SET bot_started=1,blocked=0,updated_at=?,last_seen_at=? WHERE id=?").bind(nowIso(), nowIso(), u.id).run();
  let app = webAppUrl(env);
  const payload = String(message.text || "").split(/\s+/, 2)[1] || "";
  if (app && payload.startsWith("deal_")) {
    try { const appUrl = new URL(app); appUrl.searchParams.set("deal", payload.slice(5)); app = appUrl.toString(); } catch {}
  }
  const admin = isAdmin(env, from.id);
  const markup = userReplyKeyboard(env, admin);
  const links = { inline_keyboard: [[{ text: "Поддержка", url: `https://t.me/${custodyUsername(env)}` }, { text: "Главный администратор", url: `https://t.me/${custodyUsername(env)}` }]] };
  let text = "🛡 GIFTGUARD\nКоллекционные Telegram-подарки и сделки с ручной проверкой передачи.\n\nИспользуйте постоянную клавиатуру ниже: открыть приложение, пополнить баланс или связаться с поддержкой.\n\nВажно: распознавание подарка не подтверждает владение. Не отправляйте NFT до появления сделки и официального подтверждения.";
  if (payload.startsWith("deal_")) text += `\n\nВам отправлена ссылка на сделку. Откройте приложение и проверьте её условия: ${payload.slice(5, 65)}.`;
  await telegram(env, "sendMessage", { chat_id: String(message.chat.id), text, reply_markup: markup, disable_web_page_preview: true });
  await telegram(env, "sendMessage", { chat_id: String(message.chat.id), text: "Контакты GIFTGUARD", reply_markup: links, disable_web_page_preview: true });
  if (payload.startsWith("deal_") && app) {
    await telegram(env, "sendMessage", { chat_id: String(message.chat.id), text: "Вам отправлено приглашение. Откройте карточку сделки, проверьте NFT и условия, затем решите, присоединяться ли к ней.", reply_markup: { inline_keyboard: [[{ text: "Открыть приглашение GIFTGUARD", web_app: { url: app } }]] }, disable_web_page_preview: true });
  }
}

async function handleWebhookUpdateCore(env, update) {
  const d = db(env);
  const msg = update.message || update.edited_message;
  if (msg) {
    if (msg.from?.id && msg.chat?.type === "private") {
      const u = { id: String(msg.from.id), username: msg.from.username || null, firstName: msg.from.first_name || "", lastName: msg.from.last_name || "", languageCode: msg.from.language_code || null, photoUrl: null, allowsWriteToPm: true };
      await upsertUser(env, u);
      await d.prepare("UPDATE users SET bot_started=1,blocked=0,updated_at=?,last_seen_at=? WHERE id=?").bind(nowIso(), nowIso(), u.id).run();
    }
    const text = String(msg.text || msg.caption || "").trim();
    const isPrivate = msg.chat?.type === "private";
    const isSenderAdmin = isPrivate && msg.from?.id && isAdmin(env, msg.from.id);
    const hasPendingBroadcast = isSenderAdmin ? await getBroadcastMode(env, msg.from.id) : false;
    if (hasPendingBroadcast) {
      if (text === "/cancel" || text === "Отмена рассылки") {
        await clearBroadcastMode(env, msg.from.id);
        await telegram(env, "sendMessage", { chat_id: msg.chat.id, text: "Режим рассылки отменён.", reply_markup: userReplyKeyboard(env, true) });
        return;
      }
      const menuAction = ["Рассылка", "Панель администратора", "Пополнение", "Поддержка", "Главный администратор", "Открыть GIFTGUARD"].includes(text);
      const controlCommand = /^\/(?:start|help|id|setlogo)(?:@\w+)?(?:\s|$)/i.test(text);
      if (menuAction || controlCommand) {
        await clearBroadcastMode(env, msg.from.id);
      } else {
        await clearBroadcastMode(env, msg.from.id);
        const queued = await queueBroadcastCopy(env, msg.from.id, msg);
        const responseText = queued.recipientCount
          ? `Рассылка поставлена в очередь.\nПолучателей: ${queued.recipientCount}.\n\nБот отправляет копию сообщения обычными уведомлениями Telegram. Скорость зависит от очереди; пользователи, которые не запускали бота или заблокировали его, не входят в список.`
          : "Рассылка не отправлена: пока нет пользователей, которые запускали @GiftGuardapp и доступны для сообщений.";
        await telegram(env, "sendMessage", { chat_id: msg.chat.id, text: responseText, reply_markup: userReplyKeyboard(env, true), disable_web_page_preview: true });
        return;
      }
    }
    if (isPrivate && text === "Рассылка") {
      if (!isSenderAdmin) {
        await telegram(env, "sendMessage", { chat_id: msg.chat.id, text: "Доступ запрещён." });
        return;
      }
      await setBroadcastMode(env, msg.from.id);
      await sendBroadcastPrompt(env, msg.chat.id);
      return;
    }
    if (isPrivate && text === "Поддержка") { await sendContactCard(env, msg.chat.id, "Поддержка GIFTGUARD"); return; }
    if (isPrivate && text === "Главный администратор") { await sendContactCard(env, msg.chat.id, "Главный администратор GIFTGUARD"); return; }
    if (isPrivate && text === "Пополнение") {
      const app = webAppUrl(env);
      await telegram(env, "sendMessage", { chat_id: msg.chat.id, text: "Пополнение GIFTGUARD\n\nДля Telegram Stars откройте кошелёк в приложении. Для TON и USDT сначала запросите у администратора актуальные реквизиты и подтверждение сети.", reply_markup: { inline_keyboard: [ ...(app ? [[{ text: "Открыть кошелёк GIFTGUARD", web_app: { url: app } }]] : []), [{ text: "Связаться по пополнению", url: `https://t.me/${custodyUsername(env)}` }] ] } });
      return;
    }
    if (isPrivate && text === "Открыть GIFTGUARD") {
      const app = webAppUrl(env);
      if (!app) {
        await telegram(env, "sendMessage", { chat_id: msg.chat.id, text: "Приложение временно недоступно. Попробуйте позже или обратитесь в поддержку @GiftGuardAdmin." });
        return;
      }
      await telegram(env, "sendMessage", {
        chat_id: msg.chat.id,
        text: "GIFTGUARD\n\nНажмите кнопку ниже, чтобы безопасно открыть приложение внутри Telegram.",
        reply_markup: { inline_keyboard: [[{ text: "Открыть GIFTGUARD", web_app: { url: app } }]] },
        disable_web_page_preview: true
      });
      return;
    }
    if (isPrivate && text === "Панель администратора") {
      if (!isSenderAdmin) { await telegram(env, "sendMessage", { chat_id: msg.chat.id, text: "Доступ запрещён." }); return; }
      const app = webAppUrl(env);
      await telegram(env, "sendMessage", { chat_id: msg.chat.id, text: "GIFTGUARD — панель администратора\n\nДоступ подтверждён по Telegram ID. Операционные действия и управление балансами доступны в защищённой административной панели.", reply_markup: { inline_keyboard: [ ...(app ? [[{ text: "Открыть админ-панель", web_app: { url: app } }]] : []), [{ text: "Проверить мой Telegram ID", callback_data: "admin:whoami" }] ] } });
      return;
    }
    if (text.startsWith("/setlogo") && msg.from?.id && isAdmin(env, msg.from.id)) {
      const photos = msg.photo || [];
      const largest = photos[photos.length - 1];
      if (!largest?.file_id) {
        await telegram(env, "sendMessage", { chat_id: msg.chat.id, text: "Чтобы назначить логотип для приглашений, отправьте изображение одним сообщением с подписью /setlogo." });
      } else {
        await d.prepare(`INSERT INTO app_settings (key,value,updated_at) VALUES ('invite_photo_file_id',?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at`).bind(largest.file_id, nowIso()).run();
        await telegram(env, "sendMessage", { chat_id: msg.chat.id, text: "Логотип сохранён. Теперь приглашение сможет отправляться с изображением." });
      }
      return;
    }
    if (/^\/start(?:\s|$)/.test(text)) { await botStart(env, msg); return; }
    if (/^\/help(?:@\w+)?$/.test(text)) {
      await telegram(env, "sendMessage", { chat_id: msg.chat.id, text: "GIFTGUARD\n/start — открыть приложение\n/id — показать ваш Telegram ID\n\nДля создания сделки оба участника должны открыть бота хотя бы один раз. Никогда не сообщайте коды входа и пароли." }); return;
    }
    if (/^\/id(?:@\w+)?$/.test(text)) {
      await telegram(env, "sendMessage", { chat_id: msg.chat.id, text: `Ваш Telegram ID: ${msg.from.id}` }); return;
    }
    if (/^\/setlogo(?:@\w+)?$/.test(text)) {
      if (!isAdmin(env, msg.from?.id)) await telegram(env, "sendMessage", { chat_id: msg.chat.id, text: "Команда доступна только администраторам." });
      else await telegram(env, "sendMessage", { chat_id: msg.chat.id, text: "Отправьте логотип одним фото с подписью /setlogo." });
      return;
    }
    if (msg.chat?.type === "private" && text && !text.startsWith("/")) {
      await telegram(env, "sendMessage", { chat_id: msg.chat.id, text: "Сообщение получено. Для сделок и баланса откройте GIFTGUARD через кнопку ниже. Поддержка: @GiftGuardAdmin.", reply_markup: { inline_keyboard: [[{ text: "Открыть приложение", web_app: { url: webAppUrl(env) || `https://t.me/${botUsername(env)}` } }]] } });
      return;
    }
  }
  const callback = update.callback_query;
  if (callback) {
    const actorId = callback.from?.id;
    if (callback.data === "admin:whoami" && isAdmin(env, actorId)) {
      await telegram(env, "answerCallbackQuery", { callback_query_id: callback.id, text: `Администратор подтверждён: ${actorId}`, show_alert: true });
    } else if (callback.data === "admin:broadcast:cancel" && isAdmin(env, actorId)) {
      await clearBroadcastMode(env, actorId);
      await telegram(env, "answerCallbackQuery", { callback_query_id: callback.id, text: "Рассылка отменена." });
      if (callback.message?.chat?.id) await telegram(env, "sendMessage", { chat_id: callback.message.chat.id, text: "Режим рассылки отменён.", reply_markup: userReplyKeyboard(env, true) });
    } else {
      await telegram(env, "answerCallbackQuery", { callback_query_id: callback.id, text: "Действие недоступно." });
    }
    return;
  }

  const pre = update.pre_checkout_query;
  if (pre) {
    let valid = false;
    try {
      const intent = await d.prepare("SELECT * FROM payment_intents WHERE payload=? AND user_id=?").bind(String(pre.invoice_payload), String(pre.from.id)).first();
      valid = Boolean(intent && intent.status === "pending" && pre.currency === "XTR" && Number(pre.total_amount) === Number(intent.amount_minor));
    } catch { valid = false; }
    await telegram(env, "answerPreCheckoutQuery", { pre_checkout_query_id: pre.id, ok: valid, ...(valid ? {} : { error_message: "Счёт устарел или не совпадает. Создайте новый запрос на пополнение." }) });
    return;
  }
  if (msg?.successful_payment) {
    const p = msg.successful_payment;
    if (p.currency !== "XTR") return;
    const intent = await d.prepare("SELECT * FROM payment_intents WHERE payload=? AND user_id=?").bind(String(p.invoice_payload), String(msg.from.id)).first();
    if (!intent || Number(intent.amount_minor) !== Number(p.total_amount)) {
      await enqueueNotification(env, msg.chat.id, "Платёж получен, но автоматическая сверка не прошла. Обратитесь к @GiftGuardAdmin и сохраните Telegram charge ID.", `payment-mismatch:${p.telegram_payment_charge_id}`); return;
    }
    const charge = String(p.telegram_payment_charge_id);
    const existing = await d.prepare("SELECT id FROM wallet_ledger WHERE reference=? AND entry_type='stars_payment_credit'").bind(charge).first();
    if (!existing) {
      await creditWallet(env, { userId: String(msg.from.id), currency: "XTR", amountMinor: Number(p.total_amount), type: "stars_payment_credit", actorId: null, reason: "Пополнение через Telegram Stars", reference: charge, idempotencyKey: `telegram-charge:${charge}` });
    }
    await d.prepare("UPDATE payment_intents SET status='paid',telegram_charge_id=?,paid_at=? WHERE payload=? AND status IN ('pending','paid')").bind(charge, nowIso(), String(p.invoice_payload)).run();
    await telegram(env, "sendMessage", { chat_id: msg.chat.id, text: `Пополнение подтверждено Telegram: ${p.total_amount} ★. Средства зачислены на внутренний баланс GIFTGUARD.` });
    return;
  }
}
async function handleWebhookUpdate(env, update) {
  if (update.update_id == null) return handleWebhookUpdateCore(env, update);
  const d = db(env), id = String(update.update_id);
  const previous = await d.prepare("SELECT status FROM webhook_updates WHERE update_id=?").bind(id).first();
  if (previous?.status === "done") return;
  await d.prepare("INSERT OR IGNORE INTO webhook_updates (update_id,status,received_at) VALUES (?,'pending',?)").bind(id, nowIso()).run();
  try {
    await handleWebhookUpdateCore(env, update);
    await d.prepare("UPDATE webhook_updates SET status='done' WHERE update_id=?").bind(id).run();
  } catch (error) {
    await d.prepare("DELETE FROM webhook_updates WHERE update_id=? AND status='pending'").bind(id).run();
    throw error;
  }
}

async function apiMe(context, env) {
  const [rows, profile] = await Promise.all([
    db(env).prepare("SELECT currency,available_minor,held_minor FROM wallet_accounts WHERE user_id=? ORDER BY currency").bind(context.user.id).all(),
    db(env).prepare("SELECT username,first_name,last_name FROM users WHERE id=?").bind(context.user.id).first()
  ]);
  const balances = {};
  for (const row of rows.results || []) balances[row.currency] = { available: minorToMoney(row.available_minor, row.currency), held: minorToMoney(row.held_minor, row.currency) };
  return ok({ user: {
    id: context.user.id,
    username: profile?.username || context.user.username || null,
    firstName: profile?.first_name || context.user.firstName || "",
    lastName: profile?.last_name || context.user.lastName || ""
  }, admin: { isAdmin: context.admin, permissions: context.admin ? ["listings:write", "balances:credit", "deals:review", "broadcast:write"] : [] }, wallet: { balances } });
}
async function enforceRateLimit(request, env, bucket, limit, windowSeconds) {
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  const key = `${bucket}:${ip}`;
  const windowStart = Math.floor(Date.now() / (windowSeconds * 1000)) * windowSeconds;
  await db(env).prepare(`INSERT INTO api_rate_limits (key,window_start,count) VALUES (?,?,1)
    ON CONFLICT(key) DO UPDATE SET count=CASE WHEN api_rate_limits.window_start=excluded.window_start THEN api_rate_limits.count+1 ELSE 1 END,window_start=excluded.window_start`)
    .bind(key, windowStart).run();
  const row = await db(env).prepare("SELECT count FROM api_rate_limits WHERE key=?").bind(key).first();
  if (Number(row?.count || 0) > limit) throw new HttpError(429, "Слишком много запросов. Повторите немного позже.");
}
async function resolveGiftRoute(request, env) {
  await enforceRateLimit(request, env, "gift-resolve", 50, 300);
  const body = await readJson(request);
  const slug = parseGiftSlug(body.slug || body.link);
  if (!slug) throw new HttpError(400, "Передайте корректный slug или ссылку https://t.me/nft/…");
  const gift = await getUniqueGift(env, slug);
  return ok({ gift: normalizedGift(gift, request, slug) });
}
async function stickerRoute(request, url, env) {
  await enforceRateLimit(request, env, "gift-sticker", 100, 300);
  const slug = parseGiftSlug(url.searchParams.get("slug"));
  const type = url.searchParams.get("type");
  if (!slug || !["model", "symbol"].includes(type)) throw new HttpError(400, "Некорректный запрос изображения подарка.");
  const gift = await getUniqueGift(env, slug);
  const sticker = type === "model" ? gift.model?.sticker : gift.symbol?.sticker;
  if (!sticker?.file_id) throw new HttpError(404, "У подарка нет доступного изображения этого атрибута.");

  // Prefer the full sticker. If it is animated/video or cannot be fetched,
  // fall back to Telegram's static thumbnail for the Mini App <img>.
  let file = null;
  try { file = await telegram(env, "getFile", { file_id: sticker.file_id }); } catch (error) {
    if (!sticker.thumbnail?.file_id) throw error;
  }
  let path = String(file?.file_path || "");
  if (!/\.(webp|png|jpe?g)$/i.test(path) && sticker.thumbnail?.file_id) {
    file = await telegram(env, "getFile", { file_id: sticker.thumbnail.file_id });
    path = String(file.file_path || "");
  }
  if (!path || !/\.(webp|png|jpe?g)$/i.test(path)) {
    throw new HttpError(415, "Telegram не предоставил статичное изображение для этого атрибута.");
  }
  const remote = await fetch(`https://api.telegram.org/file/bot${env.BOT_TOKEN}/${path}`);
  if (!remote.ok) throw new HttpError(502, "Не удалось получить изображение из Telegram.");
  const ext = path.split(".").pop().toLowerCase();
  const typeMap = { webp: "image/webp", png: "image/png", jpg: "image/jpeg", jpeg: "image/jpeg" };
  return new Response(remote.body, { headers: { "content-type": typeMap[ext] || "application/octet-stream", "cache-control": "public, max-age=86400, stale-while-revalidate=604800", "x-content-type-options": "nosniff" } });
}
async function publicListings(env) {
  const rows = await db(env).prepare(`SELECT * FROM listings WHERE status='active' AND is_verified=1 AND ownership_verified=1 AND exact_image_url IS NOT NULL ORDER BY created_at DESC LIMIT 100`).all();
  const listings = (rows.results || []).map(row => {
    let m = {}; try { m = JSON.parse(row.metadata_json || "{}"); } catch {}
    return {
      id: row.id, slug: row.slug, collection: m.baseName || "Telegram Gift", number: m.number,
      imageUrl: row.exact_image_url,
      model: { name: m.model || "Не указано", apiName: m.model || "Не указано", documentId: m.modelDocumentId || null, imageUrl: m.modelImage || null },
      symbol: { name: m.symbol || "Не указано", apiName: m.symbol || "Не указано", documentId: m.symbolDocumentId || null, imageUrl: m.symbolImage || null },
      backdrop: m.backdrop || {}, price: minorToMoney(row.price_minor, row.currency), currency: row.currency,
      createdAt: row.created_at, seller: { username: row.seller_username ? `@${row.seller_username}` : null, avatarUrl: row.seller_avatar_url || null },
      status: "active", isVerified: true, ownershipVerified: true
    };
  });
  return ok({ listings });
}
async function prepareShare(request, env, context) {
  const photo = await db(env).prepare("SELECT value FROM app_settings WHERE key='invite_photo_file_id'").first();
  if (!photo?.value) throw new HttpError(503, "Логотип ещё не загружен. Администратор должен отправить боту фото с подписью /setlogo.");
  const botUrl = `https://t.me/${botUsername(env)}`;
  const caption = "GIFTGUARD — коллекционные Telegram-подарки и сделки под контролем.\nОткройте маркет и создавайте сделки с проверкой передачи NFT.";
  const result = {
    type: "photo", id: `giftguard-invite-${context.user.id}-${Date.now()}`,
    photo_file_id: photo.value, title: "GIFTGUARD", description: "Маркет коллекционных Telegram-подарков",
    caption: `${caption}\n${botUrl}`, parse_mode: "HTML"
  };
  const prepared = await telegram(env, "savePreparedInlineMessage", { user_id: Number(context.user.id), result, allow_user_chats: true, allow_bot_chats: false, allow_group_chats: true, allow_channel_chats: true });
  return ok({ prepared_message_id: prepared.id, expiration_date: prepared.expiration_date });
}
async function adminLookup(url, env) {
  const query = String(url.searchParams.get("q") || "").trim();
  if (!query) throw new HttpError(400, "Введите username или Telegram ID.");
  let user;
  if (/^\d{5,20}$/.test(query)) user = await db(env).prepare("SELECT id,username,first_name FROM users WHERE id=? AND bot_started=1 AND blocked=0").bind(query).first();
  else {
    const username = normalizeUsername(query);
    if (!/^[a-z][a-z0-9_]{4,31}$/.test(username)) throw new HttpError(400, "Некорректный Telegram username.");
    user = await db(env).prepare("SELECT id,username,first_name FROM users WHERE lower(username)=? AND bot_started=1 AND blocked=0 LIMIT 1").bind(username).first();
  }
  if (!user) throw new HttpError(404, "Пользователь не найден. Он должен хотя бы один раз открыть @GiftGuardapp и нажать /start.");
  return ok({ user: { id: String(user.id), username: user.username, firstName: user.first_name || "" } });
}
async function adminCredit(request, env, context) {
  requireAdmin(context);
  const idem = idempotencyKey(request), body = await readJson(request);
  const targetId = String(body.targetUserId || "");
  if (!/^\d{5,20}$/.test(targetId)) throw new HttpError(400, "Некорректный Telegram ID получателя.");
  const target = await db(env).prepare("SELECT id FROM users WHERE id=? AND bot_started=1 AND blocked=0").bind(targetId).first();
  if (!target) throw new HttpError(404, "Получатель не зарегистрирован в GIFTGUARD.");
  const currency = String(body.currency || "").toUpperCase();
  const amountMinor = moneyToMinor(body.amount, currency);
  const reason = String(body.reason || "").trim();
  if (reason.length < 5 || reason.length > 240) throw new HttpError(400, "Укажите причину начисления (5–240 символов). Для криптовалютного пополнения добавьте сеть и ссылку/хэш транзакции после ручной проверки.");
  const result = await creditWallet(env, { userId: targetId, currency, amountMinor, type: "admin_manual_credit", actorId: context.user.id, reason, reference: null, idempotencyKey: `admin-credit:${idem}` });
  await audit(env, context.user.id, "balance_credit", targetId, `${minorToMoney(amountMinor, currency)} ${currency}; ${reason}; ledger=${result.ledgerEntryId}`);
  await enqueueNotification(env, targetId, `Администратор GIFTGUARD зачислил на ваш внутренний баланс ${minorToMoney(amountMinor, currency)} ${currency}. Причина: ${reason}.`, `admin-credit-notice:${result.ledgerEntryId}`);
  return ok({ message: "Начисление записано в журнал.", ledgerEntryId: result.ledgerEntryId, balance: result.balance, duplicate: result.duplicate });
}
async function adminCreateListing(request, env, context) {
  requireAdmin(context);
  const idem = idempotencyKey(request), body = await readJson(request);
  const slug = parseGiftSlug(body.slug);
  if (!slug) throw new HttpError(400, "Передайте ссылку t.me/nft/…");
  const currency = String(body.currency || "").toUpperCase();
  const priceMinor = moneyToMinor(body.price, currency);
  const byKey = await db(env).prepare("SELECT id,slug,status,price_minor,currency FROM listings WHERE idempotency_key=?").bind(`admin-listing:${idem}`).first();
  if (byKey) {
    if (byKey.slug !== slug || Number(byKey.price_minor) !== priceMinor || byKey.currency !== currency) throw new HttpError(409, "Idempotency-Key уже использован для другого лота.");
    return ok({ message: "Запрос уже зарегистрирован ранее.", listingId: byKey.id, status: byKey.status, duplicate: true });
  }
  const existing = await db(env).prepare("SELECT id,status FROM listings WHERE slug=?").bind(slug).first();
  if (existing) throw new HttpError(409, `Этот NFT уже зарегистрирован в GIFTGUARD (лот ${existing.id}, статус ${existing.status}).`);
  const gift = await getUniqueGift(env, slug, true);
  if (gift.is_burned) throw new HttpError(400, "Этот подарок помечен Telegram как использованный при создании другого подарка.");
  if (gift.is_from_blockchain) throw new HttpError(400, "Этот подарок отмечен Telegram как пришедший из TON blockchain; его доступность для передачи в Telegram не подтверждена.");
  const id = uuid(), metadata = normalizedGift(gift, request, slug);
  await db(env).prepare(`INSERT INTO listings (id,slug,seller_user_id,seller_username,seller_avatar_url,price_minor,currency,metadata_json,exact_image_url,status,is_verified,ownership_verified,admin_proof,idempotency_key,created_at,updated_at)
    VALUES (?,?,?,?,?,?,?, ?,NULL,'pending',0,0,NULL,?,?,?)`)
    .bind(id, slug, context.user.id, context.user.username, context.user.photoUrl, priceMinor, currency, JSON.stringify(metadata), `admin-listing:${idem}`, nowIso(), nowIso()).run();
  await audit(env, context.user.id, "listing_created_pending", id, `slug=${slug}; ${minorToMoney(priceMinor, currency)} ${currency}`);
  return ok({ message: "NFT распознан и добавлен в очередь проверки. Он не появится в публичном маркете до подтверждения владения, получения в custody и точного изображения.", listingId: id, status: "pending", metadata });
}
async function adminVerifyListing(request, env, context, listingId) {
  requireAdmin(context);
  const body = await readJson(request);
  const proof = String(body.custodyProof || "").trim();
  const exactImageUrl = String(body.exactImageUrl || "").trim();
  if (proof.length < 12 || proof.length > 800) throw new HttpError(400, "Нужна запись о фактической проверке получения NFT (12–800 символов).");
  let img; try { img = new URL(exactImageUrl); } catch { throw new HttpError(400, "Нужно точное HTTPS-изображение данного NFT."); }
  if (img.protocol !== "https:") throw new HttpError(400, "Изображение должно иметь HTTPS URL.");
  const row = await db(env).prepare("SELECT * FROM listings WHERE id=?").bind(listingId).first();
  if (!row) throw new HttpError(404, "Лот не найден.");
  const meta = await db(env).prepare("SELECT id FROM listings WHERE slug=? AND id<>? AND status='active'").bind(row.slug, row.id).first();
  if (meta) throw new HttpError(409, "Этот NFT уже выставлен в другом активном лоте.");
  await db(env).prepare(`UPDATE listings SET exact_image_url=?,status='active',is_verified=1,ownership_verified=1,admin_proof=?,verified_by=?,verified_at=?,updated_at=? WHERE id=? AND status='pending'`)
    .bind(exactImageUrl, proof, context.user.id, nowIso(), nowIso(), listingId).run();
  await audit(env, context.user.id, "listing_verified_active", listingId, proof);
  return ok({ message: "Лот опубликован после ручной проверки. Контроль владения и exact image зафиксированы администратором.", listingId });
}
async function adminListings(env) {
  const rows = await db(env).prepare("SELECT id,slug,price_minor,currency,status,is_verified,ownership_verified,created_at,admin_proof FROM listings ORDER BY created_at DESC LIMIT 100").all();
  return ok({ listings: (rows.results || []).map(r => ({ ...r, price: minorToMoney(r.price_minor, r.currency) })) });
}
async function adminDeals(env, context) {
  requireAdmin(context);
  const rows = await db(env).prepare("SELECT * FROM deals ORDER BY created_at DESC LIMIT 100").all();
  return ok({ deals: (rows.results || []).map(row => safeDeal(row, context.user.id, true)) });
}
async function createDeal(request, env, context) {
  const body = await readJson(request);
  const role = String(body.role || body.creatorRole || "");
  if (!["buyer", "seller"].includes(role)) throw new HttpError(400, "Выберите роль: buyer или seller.");
  const slug = parseGiftSlug(body.slug || body.giftLink);
  if (!slug) throw new HttpError(400, "Передайте корректную ссылку https://t.me/nft/…");
  const activeListing = await db(env).prepare("SELECT id FROM listings WHERE slug=? AND status='active'").bind(slug).first();
  if (activeListing) throw new HttpError(409, "Этот NFT уже выставлен в активном лоте. Сначала снимите лот с продажи или используйте будущий сценарий покупки из объявления.");
  const currency = String(body.currency || "XTR").toUpperCase();
  const amountMinor = moneyToMinor(body.price, currency);
  const gift = await getUniqueGift(env, slug, true);
  if (gift.is_burned) throw new HttpError(400, "NFT уже использован для создания другого подарка.");
  if (gift.is_from_blockchain) throw new HttpError(400, "Подарок отмечен как blockchain gift и не может быть передан через стандартный Telegram escrow flow.");
  const giftMeta = normalizedGift(gift, request, slug);

  // Пока приглашение не принято, обе стороны временно указывают на создателя.
  // Это сохраняет совместимость с существующей схемой D1 без обязательной миграции.
  // Первый участник атомарно заменит только противоположную сторону.
  const id = uuid(), dealNumber = `GG-${Date.now().toString(36).toUpperCase()}`;
  const buyerId = context.user.id, sellerId = context.user.id;
  const deepLink = `https://t.me/${botUsername(env)}?start=deal_${id}`;
  const createdAt = nowIso();
  const creatorText = `Сделка #${dealNumber} создана. Ваша роль: ${role === "buyer" ? "покупатель" : "продавец"}. Поделитесь ссылкой с другим участником. Первый человек, который откроет её и нажмёт «Присоединиться», станет второй стороной сделки.\n\nПодарок: ${giftMeta.baseName} #${giftMeta.number}\nЦена: ${minorToMoney(amountMinor, currency)} ${currency}`;
  const statements = [
    db(env).prepare(`INSERT INTO deals (id,deal_number,created_by,buyer_id,seller_id,invitee_id,creator_role,gift_slug,gift_name,gift_number,gift_metadata_json,price_minor,currency,status,payment_reserved,created_at,updated_at)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,'invited',0,?,?)`)
      .bind(id, dealNumber, context.user.id, buyerId, sellerId, context.user.id, role, slug, giftMeta.baseName, giftMeta.number, JSON.stringify(giftMeta), amountMinor, currency, createdAt, createdAt),
    db(env).prepare(`INSERT OR IGNORE INTO notification_queue (id,chat_id,text,reply_markup_json,status,attempts,next_attempt_at,locked_until,last_error,idempotency_key,created_at,updated_at)
      VALUES (?,?,?,NULL,'pending',0,?,NULL,NULL,?,?,?)`)
      .bind(uuid(), context.user.id, creatorText.slice(0, 3900), createdAt, `deal:${id}:created`, createdAt, createdAt)
  ];
  try {
    await db(env).batch(statements);
  } catch (e) {
    if (/UNIQUE constraint failed/i.test(String(e.message || ""))) throw new HttpError(409, "Этот уникальный NFT уже участвует в другой незавершённой сделке.");
    throw e;
  }
  return ok({ message: "Сделка создана. Поделитесь ссылкой; первый пользователь, нажавший «Присоединиться», станет вторым участником.", deal: { id, dealNumber, status: "invited", role, buyerId, sellerId, gift: giftMeta, price: minorToMoney(amountMinor, currency), currency, inviteLink: deepLink, waitingForParticipant: true } });
}

function safeDeal(deal, userId, isAdminFlag = false) {
  return {
    id: deal.id, dealNumber: deal.deal_number, createdBy: deal.created_by, buyerId: deal.buyer_id, sellerId: deal.seller_id,
    inviteeId: deal.invitee_id, creatorRole: deal.creator_role, giftSlug: deal.gift_slug, giftName: deal.gift_name, giftNumber: deal.gift_number,
    gift: (() => { try { return JSON.parse(deal.gift_metadata_json || "{}"); } catch { return {}; } })(),
    price: minorToMoney(deal.price_minor, deal.currency), currency: deal.currency, status: deal.status,
    paymentReserved: Boolean(deal.payment_reserved), transferDeclaredAt: deal.transfer_declared_at,
    custodyConfirmedAt: deal.custody_confirmed_at, releaseAt: deal.release_at, createdAt: deal.created_at,
    isBuyer: (deal.status === "invited" && String(deal.invitee_id) === String(deal.created_by))
      ? (String(deal.created_by) === String(userId) && deal.creator_role === "buyer")
      : String(deal.buyer_id) === String(userId),
    isSeller: (deal.status === "invited" && String(deal.invitee_id) === String(deal.created_by))
      ? (String(deal.created_by) === String(userId) && deal.creator_role === "seller")
      : String(deal.seller_id) === String(userId),
    waitingForParticipant: deal.status === "invited" && String(deal.invitee_id) === String(deal.created_by),
    isCreator: String(deal.created_by) === String(userId), isAdmin: isAdminFlag,
    custodyProof: isAdminFlag ? (deal.custody_proof || null) : undefined,
    pauseReason: isAdminFlag ? (deal.pause_reason || null) : undefined,
    disputeReason: isAdminFlag ? (deal.dispute_reason || null) : undefined
  };
}
async function dealInvitePreview(env, id, context) {
  const deal = await db(env).prepare("SELECT * FROM deals WHERE id=?").bind(id).first();
  if (!deal) throw new HttpError(404, "Приглашение не найдено или ссылка недействительна.");
  if (String(deal.created_by) === context.user.id) throw new HttpError(400, "Это ваша собственная ссылка. Отправьте её другому участнику.");
  const waiting = deal.status === "invited" && String(deal.invitee_id) === String(deal.created_by);
  const alreadyJoined = String(deal.invitee_id) === context.user.id && !waiting;
  if (!waiting && !alreadyJoined) throw new HttpError(409, "К этой сделке уже присоединился другой участник или приглашение закрыто.");
  return ok({ deal: safeDeal(deal, context.user.id, context.admin), canJoin: waiting, alreadyJoined });
}
async function joinDeal(env, id, context) {
  const d = db(env), userId = context.user.id, now = nowIso();
  const deal = await d.prepare("SELECT * FROM deals WHERE id=?").bind(id).first();
  if (!deal) throw new HttpError(404, "Сделка по этой ссылке не найдена.");
  if (String(deal.created_by) === userId) throw new HttpError(400, "Создатель не может присоединиться к собственной сделке.");
  if (deal.status !== "invited" || String(deal.invitee_id) !== String(deal.created_by)) throw new HttpError(409, "К сделке уже присоединился другой участник или приглашение закрыто.");
  if (! ["buyer", "seller"].includes(deal.creator_role)) throw new HttpError(409, "У сделки некорректно указана роль создателя. Обратитесь к администратору.");

  const roleText = deal.creator_role === "buyer" ? "Вы — продавец, создатель — покупатель" : "Вы — покупатель, создатель — продавец";
  const creatorText = `К вашей сделке #${deal.deal_number} присоединился участник ${context.user.username ? "@" + context.user.username : "ID " + userId}. ${roleText}. Проверьте карточку сделки и подтвердите или отклоните участие.`;
  const joinerText = `Вы присоединились к сделке GIFTGUARD #${deal.deal_number}. ${roleText}. Проверьте NFT, цену и условия. Для продолжения нажмите «Принять» в карточке сделки.`;
  const update = d.prepare(`UPDATE deals SET
      buyer_id=CASE WHEN creator_role='seller' THEN ? ELSE buyer_id END,
      seller_id=CASE WHEN creator_role='buyer' THEN ? ELSE seller_id END,
      invitee_id=?,updated_at=?
    WHERE id=? AND status='invited' AND invitee_id=created_by AND created_by<>?
      AND buyer_id=created_by AND seller_id=created_by AND creator_role IN ('buyer','seller')`)
    .bind(userId, userId, userId, now, id, userId);
  const notifyCreator = d.prepare(`INSERT OR IGNORE INTO notification_queue
      (id,chat_id,text,reply_markup_json,status,attempts,next_attempt_at,locked_until,last_error,idempotency_key,created_at,updated_at)
    SELECT ?,?,?,NULL,'pending',0,?,NULL,NULL,?,?,? FROM deals
    WHERE id=? AND invitee_id=? AND status='invited'`)
    .bind(uuid(), String(deal.created_by), creatorText.slice(0,3900), now, `deal:${id}:joined:creator`, now, now, id, userId);
  const notifyJoiner = d.prepare(`INSERT OR IGNORE INTO notification_queue
      (id,chat_id,text,reply_markup_json,status,attempts,next_attempt_at,locked_until,last_error,idempotency_key,created_at,updated_at)
    SELECT ?,?,?,NULL,'pending',0,?,NULL,NULL,?,?,? FROM deals
    WHERE id=? AND invitee_id=? AND status='invited'`)
    .bind(uuid(), userId, joinerText.slice(0,3900), now, `deal:${id}:joined:participant`, now, now, id, userId);
  const results = await d.batch([update, notifyCreator, notifyJoiner]);
  if ((results?.[0]?.meta?.changes || 0) !== 1) {
    const latest = await d.prepare("SELECT invitee_id,created_by,status FROM deals WHERE id=?").bind(id).first();
    if (latest && String(latest.invitee_id) === userId) return ok({ message: "Вы уже присоединились к этой сделке.", alreadyJoined: true });
    throw new HttpError(409, "Другой пользователь уже успел присоединиться. Эта ссылка больше не принимает участников.");
  }
  const updated = await d.prepare("SELECT * FROM deals WHERE id=?").bind(id).first();
  await audit(env, userId, "deal_participant_joined", id, `creator=${deal.created_by}; role=${deal.creator_role}`);
  return ok({ message: "Вы присоединились к сделке. Проверьте условия и нажмите «Принять» для продолжения.", deal: safeDeal(updated, userId, context.admin) });
}

async function getDealForUser(env, id, context) {
  const deal = await db(env).prepare("SELECT * FROM deals WHERE id=? OR deal_number=?").bind(id, id).first();
  if (!deal) throw new HttpError(404, "Сделка не найдена.");
  if (!context.admin && ![String(deal.buyer_id), String(deal.seller_id)].includes(context.user.id)) throw new HttpError(403, "У вас нет доступа к этой сделке.");
  return deal;
}
async function dealAction(request, env, context, id, action) {
  const d = db(env), deal = await getDealForUser(env, id, context), now = nowIso();
  if (action === "accept" || action === "reject") {
    if (String(deal.invitee_id) === String(deal.created_by) || context.user.id === String(deal.created_by) || context.user.id !== String(deal.invitee_id)) throw new HttpError(403, "Ответить на приглашение может только присоединившийся второй участник.");
    if (deal.status !== "invited") throw new HttpError(409, "Приглашение уже обработано.");
    const next = action === "accept" ? "accepted" : "rejected";
    const r = await d.prepare("UPDATE deals SET status=?,accepted_at=?,updated_at=? WHERE id=? AND status='invited' AND invitee_id=?").bind(next, action === "accept" ? now : null, now, deal.id, context.user.id).run();
    if ((r.meta?.changes || 0) !== 1) throw new HttpError(409, "Статус сделки уже изменился.");
    await queueDealParticipants(env, deal, action === "accept" ? `Второй участник принял сделку #${deal.deal_number}. Следующий этап — резерв оплаты покупателем.` : `Второй участник отклонил сделку #${deal.deal_number}.`, `deal:${deal.id}:${next}`);
    return ok({ deal: { ...safeDeal({ ...deal, status: next }, context.user.id, context.admin), status: next } });
  }
  if (action === "reserve-payment") {
    if (context.user.id !== String(deal.buyer_id)) throw new HttpError(403, "Резервировать оплату может только покупатель.");
    if (deal.status !== "accepted" && !(deal.status === "awaiting_gift_transfer" && deal.payment_reserved)) throw new HttpError(409, "Сначала второй участник должен принять приглашение.");
    if (!deal.payment_reserved) await reserveWallet(env, { deal, userId: context.user.id });
    const updated = await d.prepare("SELECT * FROM deals WHERE id=?").bind(deal.id).first();
    if (updated.status !== "awaiting_gift_transfer") throw new HttpError(409, "Не удалось перевести сделку на этап передачи.");
    const sellerText = `Сделка #${deal.deal_number}: покупатель зарезервировал оплату.\n\nПора передать подарок: ${deal.gift_name} #${deal.gift_number}. Отправьте именно этот NFT на официальный аккаунт GIFTGUARD — @${custodyUsername(env)}. После отправки вернитесь в сделку и нажмите «Я передал подарок». Это только уведомление о вашем действии, не подтверждение получения. Дождитесь отдельного подтверждения администратора. Средства останутся заблокированными до проверки.`;
    await enqueueNotification(env, String(deal.seller_id), sellerText, `deal:${deal.id}:seller-transfer-instructions`);
    await enqueueNotification(env, String(deal.buyer_id), `Оплата по сделке #${deal.deal_number} зарезервирована. Ожидается передача NFT продавцом на @${custodyUsername(env)} и подтверждение получения администратором.`, `deal:${deal.id}:buyer-payment-reserved`);
    return ok({ message: "Оплата зарезервирована. Инструкция продавцу поставлена в очередь уведомлений; ожидается передача NFT и подтверждение администратора.", deal: safeDeal(updated, context.user.id, context.admin) });
  }
  if (action === "declare-transfer") {
    if (context.user.id !== String(deal.seller_id)) throw new HttpError(403, "Отметить передачу может только продавец.");
    if (deal.status !== "awaiting_gift_transfer") throw new HttpError(409, "Сейчас сделка не ожидает передачи подарка.");
    const r = await d.prepare("UPDATE deals SET status='transfer_declared',transfer_declared_at=?,updated_at=? WHERE id=? AND status='awaiting_gift_transfer'").bind(now, now, deal.id).run();
    if ((r.meta?.changes || 0) !== 1) throw new HttpError(409, "Статус сделки уже изменился.");
    const admins = [...adminIds(env)];
    await enqueueForUsers(env, admins, `Продавец отметил передачу в сделке #${deal.deal_number}. Проверьте фактическое получение именно ${deal.gift_name} #${deal.gift_number} на аккаунте @${custodyUsername(env)}. Не запускайте 24-часовой таймер до реального подтверждения custody.`, `deal:${deal.id}:admin-transfer-declared`);
    await enqueueNotification(env, String(deal.buyer_id), `Продавец отметил передачу подарка в сделке #${deal.deal_number}. Ожидается фактическая проверка получения администратором.`, `deal:${deal.id}:buyer-transfer-declared`);
    return ok({ message: "Заявление о передаче записано. Таймер не запущен; ожидается проверка администратора." });
  }
  if (action === "admin-confirm-transfer") {
    requireAdmin(context);
    const body = await readJson(request), proof = String(body.custodyProof || body.proof || "").trim();
    if (proof.length < 12 || proof.length > 800) throw new HttpError(400, "Укажите результат фактической проверки custody (12–800 символов).");
    if (deal.status !== "transfer_declared") throw new HttpError(409, "Сначала продавец должен заявить о передаче.");
    const releaseAt = new Date(Date.now() + 24 * 3600 * 1000).toISOString();
    const r = await d.prepare(`UPDATE deals SET status='confirmed_wait_24h',custody_confirmed_by=?,custody_proof=?,custody_confirmed_at=?,release_at=?,updated_at=? WHERE id=? AND status='transfer_declared'`)
      .bind(context.user.id, proof, now, releaseAt, now, deal.id).run();
    if ((r.meta?.changes || 0) !== 1) throw new HttpError(409, "Сделка уже изменилась.");
    await audit(env, context.user.id, "custody_confirmed", deal.id, proof);
    await queueDealParticipants(env, deal, `Администратор подтвердил получение подарка по сделке #${deal.deal_number}. Начался 24-часовой период ожидания. При споре средства не будут переданы продавцу до проверки.`, `deal:${deal.id}:custody-confirmed`);
    return ok({ message: "Получение подтверждено. 24-часовой таймер запущен.", releaseAt });
  }
  if (action === "dispute") {
    const body = await readJson(request), reason = String(body.reason || "").trim();
    if (![String(deal.buyer_id), String(deal.seller_id)].includes(context.user.id)) throw new HttpError(403, "Только участник сделки может открыть спор.");
    if (["completed", "rejected", "refunded", "paying_out"].includes(deal.status)) throw new HttpError(409, "Эта сделка уже завершена или находится на этапе внутреннего зачисления; откройте обращение к администратору.");
    if (reason.length < 5 || reason.length > 800) throw new HttpError(400, "Укажите причину спора.");
    await d.prepare("UPDATE deals SET status='disputed',dispute_reason=?,disputed_by=?,updated_at=? WHERE id=?").bind(reason, context.user.id, now, deal.id).run();
    await enqueueForUsers(env, [...adminIds(env)], `Открыт спор по сделке #${deal.deal_number}. Участник: ${context.user.id}. Причина: ${reason}`, `deal:${deal.id}:dispute-admin`);
    await queueDealParticipants(env, deal, `По сделке #${deal.deal_number} открыт спор. Автоматическое внутреннее зачисление продавцу остановлено до проверки.`, `deal:${deal.id}:dispute-parties`);
    await audit(env, context.user.id, "deal_disputed", deal.id, reason);
    return ok({ message: "Спор зарегистрирован. Выплата приостановлена." });
  }
  if (action === "pause") {
    requireAdmin(context);
    const body = await readJson(request), reason = String(body.reason || "").trim();
    if (reason.length < 5 || reason.length > 800) throw new HttpError(400, "Укажите причину остановки сделки.");
    if (["completed", "rejected", "refunded", "paying_out"].includes(deal.status)) throw new HttpError(409, "Эту сделку нельзя приостановить на текущем этапе.");
    await d.prepare("UPDATE deals SET status='paused',paused_from_status=?,pause_reason=?,paused_by=?,updated_at=? WHERE id=?").bind(deal.status, reason, context.user.id, now, deal.id).run();
    await queueDealParticipants(env, deal, `Администратор приостановил сделку #${deal.deal_number}. Причина: ${reason}. Средства остаются заблокированными.`, `deal:${deal.id}:paused`);
    await audit(env, context.user.id, "deal_paused", deal.id, reason);
    return ok({ message: "Сделка приостановлена. Резерв не освобождён." });
  }
  if (action === "resume") {
    requireAdmin(context);
    if (deal.status !== "paused" || !deal.paused_from_status) throw new HttpError(409, "Сделка не находится на паузе.");
    const previous = deal.paused_from_status;
    await d.prepare("UPDATE deals SET status=?,paused_from_status=NULL,pause_reason=NULL,paused_by=NULL,updated_at=? WHERE id=? AND status='paused'").bind(previous, now, deal.id).run();
    await queueDealParticipants(env, deal, `Администратор возобновил сделку #${deal.deal_number}. Текущий статус: ${previous}.`, `deal:${deal.id}:resumed`);
    await audit(env, context.user.id, "deal_resumed", deal.id, previous);
    return ok({ message: "Сделка возобновлена.", status: previous });
  }
  if (action === "refund") {
    requireAdmin(context);
    const body = await readJson(request), reason = String(body.reason || "").trim();
    if (reason.length < 5 || reason.length > 800) throw new HttpError(400, "Укажите причину возврата.");
    if (!deal.payment_reserved || ["completed", "paying_out", "refunded"].includes(deal.status)) throw new HttpError(409, "Эта сделка не может быть возвращена автоматически. Требуется ручная сверка.");
    const ledgerId = await moveHeldToBuyerAvailable(env, deal, context.user.id, reason);
    await d.prepare("UPDATE deals SET status='refunded',payment_reserved=0,refund_reason=?,refunded_by=?,refunded_at=?,updated_at=? WHERE id=? AND status NOT IN ('completed','paying_out','refunded')")
      .bind(reason, context.user.id, now, now, deal.id).run();
    await queueDealParticipants(env, deal, `По сделке #${deal.deal_number} администратор оформил возврат резерва покупателю. Средства возвращены на внутренний баланс GIFTGUARD.`, `deal:${deal.id}:refunded`);
    await audit(env, context.user.id, "deal_refunded", deal.id, `${reason}; ledger=${ledgerId}`);
    return ok({ message: "Резерв возвращён покупателю на внутренний баланс.", ledgerEntryId: ledgerId });
  }
  throw new HttpError(404, "Неизвестное действие со сделкой.");
}
async function dealsApi(request, url, env, context) {
  const parts = url.pathname.split("/").filter(Boolean);
  if (request.method === "GET" && parts.length === 2) {
    const rows = await db(env).prepare("SELECT * FROM deals WHERE buyer_id=? OR seller_id=? ORDER BY created_at DESC LIMIT 100").bind(context.user.id, context.user.id).all();
    return ok({ deals: (rows.results || []).map(row => safeDeal(row, context.user.id, context.admin)) });
  }
  if (request.method === "POST" && parts.length === 2) return createDeal(request, env, context);
  if (parts.length === 4 && parts[3] === "invite" && request.method === "GET") return dealInvitePreview(env, parts[2], context);
  if (parts.length === 4 && parts[3] === "join" && request.method === "POST") return joinDeal(env, parts[2], context);
  if (parts.length === 3 && request.method === "GET") {
    const deal = await getDealForUser(env, parts[2], context);
    return ok({ deal: safeDeal(deal, context.user.id, context.admin) });
  }
  if (parts.length === 4 && request.method === "POST") return dealAction(request, env, context, parts[2], parts[3]);
  throw new HttpError(404, "Маршрут сделки не найден.");
}
async function starsInvoice(request, env, context) {
  const body = await readJson(request);
  const amount = Number(body.amount);
  if (!Number.isSafeInteger(amount) || amount < 1 || amount > 10000) throw new HttpError(400, "Укажите целое количество Stars от 1 до 10000.");
  const payload = `ggtopup:${context.user.id}:${uuid()}`;
  await db(env).prepare(`INSERT INTO payment_intents (id,payload,user_id,currency,amount_minor,status,created_at,updated_at) VALUES (?,?,?,'XTR',?,'pending',?,?)`)
    .bind(uuid(), payload, context.user.id, amount, nowIso(), nowIso()).run();
  const invoice = await telegram(env, "createInvoiceLink", { title: "Пополнение GIFTGUARD", description: `Зачисление ${amount} Telegram Stars на внутренний баланс GIFTGUARD.`, payload, currency: "XTR", prices: [{ label: "Пополнение баланса GIFTGUARD", amount }] });
  return ok({ invoiceUrl: invoice, amount, currency: "XTR" });
}
async function walletTransactions(url, env, context) {
  const currency = url.searchParams.get("currency");
  const rows = currency
    ? await db(env).prepare("SELECT * FROM wallet_ledger WHERE user_id=? AND currency=? ORDER BY created_at DESC LIMIT 100").bind(context.user.id, currency).all()
    : await db(env).prepare("SELECT * FROM wallet_ledger WHERE user_id=? ORDER BY created_at DESC LIMIT 100").bind(context.user.id).all();
  return ok({ transactions: (rows.results || []).map(r => ({ id: r.id, currency: r.currency, deltaAvailable: minorToMoney(Math.abs(r.delta_available_minor), r.currency), deltaAvailableMinor: r.delta_available_minor, deltaHeldMinor: r.delta_held_minor, type: r.entry_type, reason: r.reason, createdAt: r.created_at })) });
}
async function adminBroadcast(request, env, context) {
  requireAdmin(context);
  const body = await readJson(request), text = String(body.text || "").trim();
  if (!text || text.length > 3500) throw new HttpError(400, "Текст рассылки должен быть от 1 до 3500 символов.");
  const scheduledAt = body.scheduledAt ? new Date(body.scheduledAt) : new Date();
  if (!Number.isFinite(scheduledAt.getTime()) || scheduledAt.getTime() < Date.now() - 60_000) throw new HttpError(400, "Укажите корректное будущее время рассылки.");
  const users = await db(env).prepare("SELECT id FROM users WHERE blocked=0 AND bot_started=1 ORDER BY created_at").all();
  const recipients = users.results || [];
  const broadcastId = uuid();
  await db(env).prepare("INSERT INTO broadcasts (id,created_by,text,scheduled_at,status,recipient_count,created_at) VALUES (?,?,?,?,'queued',?,?)")
    .bind(broadcastId, context.user.id, text, scheduledAt.toISOString(), recipients.length, nowIso()).run();
  for (const user of recipients) {
    await db(env).prepare(`INSERT OR IGNORE INTO notification_queue (id,chat_id,text,reply_markup_json,status,attempts,next_attempt_at,locked_until,last_error,idempotency_key,created_at,updated_at)
      VALUES (?,?,?,NULL,'pending',0,?,NULL,NULL,?,?,?)`)
      .bind(uuid(), String(user.id), text, scheduledAt.toISOString(), `broadcast:${broadcastId}:${user.id}`, nowIso(), nowIso()).run();
  }
  await audit(env, context.user.id, "broadcast_queued", broadcastId, `recipients=${recipients.length}; scheduled=${scheduledAt.toISOString()}`);
  return ok({ broadcastId, recipientCount: recipients.length, scheduledAt: scheduledAt.toISOString() });
}
async function route(request, env, ctx) {
  const url = new URL(request.url), path = url.pathname;
  if (request.method === "OPTIONS") {
    const origin = request.headers.get("Origin"), allowed = String(env.APP_ORIGIN || "").replace(/\/$/, "");
    if (origin && origin !== originOf(request) && (!allowed || origin !== allowed)) throw new HttpError(403, "Origin is not allowed.");
    return new Response(null, { status: 204, headers: corsHeaders(request, env) });
  }
  if (request.method === "GET" && path === "/") return new Response(`GIFTGUARD service status: online version ${WORKER_VERSION}`, { headers: { "content-type": "text/plain; charset=utf-8" } });
  if (request.method === "GET" && path === "/setup") {
    return new Response(`<!doctype html><meta charset="utf-8"><title>GIFTGUARD API setup</title><body style="font:16px system-ui;background:#100e0a;color:#f2dfb6;padding:24px"><h1>GIFTGUARD API</h1><p>Worker запущен. Для настройки webhook выполните POST /setup-webhook с заголовком X-Setup-Secret, равным WEBHOOK_SECRET.</p><p>Нужны D1 binding DB, BOT_TOKEN, WEBHOOK_SECRET, WEBAPP_URL и ADMIN_IDS.</p></body>`, { headers: { "content-type": "text/html; charset=utf-8" } });
  }
  if (request.method === "GET" && path === "/api/health") {
    await db(env).prepare("SELECT 1 AS ok").first();
    return ok({ service: "GIFTGUARD", version: WORKER_VERSION, database: "connected", time: nowIso() });
  }
  if (request.method === "POST" && path === "/setup-webhook") {
    if (!env.WEBHOOK_SECRET || request.headers.get("X-Setup-Secret") !== env.WEBHOOK_SECRET) throw new HttpError(403, "Неверный setup secret.");
    if (!/^[A-Za-z0-9_-]{1,256}$/.test(env.WEBHOOK_SECRET)) throw new HttpError(500, "WEBHOOK_SECRET должен содержать 1–256 символов: латинские буквы, цифры, дефис или подчёркивание.");
    const hookUrl = `${originOf(request)}/telegram/webhook`;
    const result = await telegram(env, "setWebhook", { url: hookUrl, secret_token: env.WEBHOOK_SECRET, allowed_updates: ["message", "edited_message", "pre_checkout_query", "callback_query"], drop_pending_updates: false });
    let menu = null;
    if (webAppUrl(env)) menu = await telegram(env, "setChatMenuButton", { menu_button: { type: "web_app", text: "Открыть GIFTGUARD", web_app: { url: webAppUrl(env) } } });
    return ok({ webhook: result, menuButtonConfigured: Boolean(menu), hookUrl });
  }
  if (request.method === "POST" && path === "/telegram/webhook") {
    if (!env.WEBHOOK_SECRET || request.headers.get("X-Telegram-Bot-Api-Secret-Token") !== env.WEBHOOK_SECRET) throw new HttpError(403, "Webhook secret mismatch.");
    const update = await readJson(request);
    await handleWebhookUpdate(env, update);
    ctx.waitUntil(processNotifications(env, 10));
    return ok();
  }
  if (path === "/api/market/listings" && request.method === "GET") return await publicListings(env);
  if (path === "/api/gifts/resolve" && request.method === "POST") return await resolveGiftRoute(request, env);
  if (path === "/api/gifts/sticker" && request.method === "GET") return await stickerRoute(request, url, env);

  const context = await auth(request, env);
  if (path === "/api/me" && request.method === "GET") return await apiMe(context, env);
  if (path === "/api/share/invite-message" && request.method === "POST") return await prepareShare(request, env, context);
  if (path === "/api/wallet/stars-invoice" && request.method === "POST") return await starsInvoice(request, env, context);
  if (path === "/api/wallet/transactions" && request.method === "GET") return await walletTransactions(url, env, context);
  if (path === "/api/deals" || path.startsWith("/api/deals/")) return await dealsApi(request, url, env, context);
  if (path === "/api/admin/users/lookup" && request.method === "GET") { requireAdmin(context); return await adminLookup(url, env); }
  if (path === "/api/admin/deals" && request.method === "GET") return await adminDeals(env, context);
  if (path === "/api/admin/balances/credit" && request.method === "POST") return await adminCredit(request, env, context);
  if (path === "/api/admin/listings" && request.method === "POST") return await adminCreateListing(request, env, context);
  if (path === "/api/admin/listings" && request.method === "GET") { requireAdmin(context); return await adminListings(env); }
  const verifyMatch = path.match(/^\/api\/admin\/listings\/([A-Za-z0-9-]+)\/verify$/);
  if (verifyMatch && request.method === "POST") return await adminVerifyListing(request, env, context, verifyMatch[1]);
  if (path === "/api/admin/broadcast" && request.method === "POST") return await adminBroadcast(request, env, context);
  if (path === "/api/admin/notifications" && request.method === "GET") {
    requireAdmin(context);
    const rows = await db(env).prepare("SELECT id,chat_id,status,attempts,next_attempt_at,last_error,idempotency_key,created_at,updated_at FROM notification_queue ORDER BY created_at DESC LIMIT 100").all();
    return ok({ notifications: rows.results || [] });
  }
  if (path === "/api/admin/audit" && request.method === "GET") {
    requireAdmin(context);
    const rows = await db(env).prepare("SELECT * FROM admin_audit ORDER BY created_at DESC LIMIT 100").all();
    return ok({ audit: rows.results || [] });
  }
  throw new HttpError(404, "Маршрут не найден.");
}

export default {
  async fetch(request, env, ctx) {
    try {
      if (request.method === "OPTIONS") {
        const origin = request.headers.get("Origin"), allowed = String(env.APP_ORIGIN || "").replace(/\/$/, "");
        if (origin && origin !== originOf(request) && (!allowed || origin !== allowed)) return responseWithCors(fail(403, "Origin is not allowed."), request, env);
        return responseWithCors(new Response(null, { status: 204 }), request, env);
      }
      const response = await route(request, env, ctx);
      if (new URL(request.url).pathname.startsWith("/api/")) ctx.waitUntil(processNotifications(env, 10));
      return responseWithCors(response, request, env);
    } catch (error) {
      const status = error instanceof HttpError ? error.status : 500;
      if (status >= 500) console.error("GIFTGUARD_WORKER_ERROR", error?.stack || error?.message || String(error));
      return responseWithCors(fail(status, status >= 500 ? "Внутренняя ошибка сервера. Проверьте Worker Logs." : error.message), request, env);
    }
  },
  async scheduled(controller, env, ctx) {
    ctx.waitUntil((async () => {
      try {
        await processNotifications(env, 50);
        await processPayouts(env, 20);
        await db(env).prepare("DELETE FROM webhook_updates WHERE received_at < ?").bind(new Date(Date.now() - 14 * 86400_000).toISOString()).run();
        await db(env).prepare("DELETE FROM api_rate_limits WHERE window_start < ?").bind(Math.floor(Date.now() / 1000) - 2 * 86400).run();
        await db(env).prepare("DELETE FROM gift_cache WHERE cached_at < ?").bind(new Date(Date.now() - 10 * 86400_000).toISOString()).run();
      } catch (e) { console.error("GIFTGUARD_SCHEDULED_ERROR", e?.stack || e?.message || String(e)); }
    })());
  }
};
