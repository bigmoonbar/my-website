"use strict";
/* 三國放置錄 帳號 / 雲端存檔 / 錢包伺服器(無外部套件,Node.js 18+)
   功能:註冊、登入、雲端存檔、同帳號單一裝置登入、刪除帳號、綁定 Email、忘記密碼(Email 驗證碼)、
         玉璧與禮包由伺服器保管(存檔上傳時會忽略 jb / pk)、隱私權政策與使用條款頁面。
   環境變數請見 README.md。 */
const http = require("http"), crypto = require("crypto"), fs = require("fs"), path = require("path");
const PORT = +process.env.PORT || 8787;
const FILE = process.env.DATA_FILE || path.join(__dirname, "data.json");
const MAX_BODY = 3 * 1024 * 1024;
const OPERATOR = process.env.OPERATOR_NAME || "(請設定環境變數 OPERATOR_NAME)";
const CONTACT = process.env.CONTACT_EMAIL || "(請設定環境變數 CONTACT_EMAIL)";
const ALLOW_TEST = process.env.ALLOW_TEST_PURCHASE === "1";      // 測試用:不經付款直接入帳玉璧,正式環境務必關閉
const RC_AUTH = (process.env.RC_WEBHOOK_AUTH || "").replace(/^Bearer\s+/i, "");   // RevenueCat Webhook 授權碼
const MAIL_KEY = process.env.MAIL_API_KEY || "", MAIL_FROM = process.env.MAIL_FROM || "";
const JADE = { jade_60: 60, jade_330: 330, jade_680: 680, jade_1980: 1980, jade_6480: 6480 };
const PACK_PRICE = 1280;

let DB = { users: {} };
try { DB = JSON.parse(fs.readFileSync(FILE, "utf8")); } catch (e) {}
let dirty = false;
const persist = () => { dirty = true; };
function flush() { if (!dirty) return; dirty = false; const tmp = FILE + ".tmp"; fs.writeFileSync(tmp, JSON.stringify(DB)); fs.renameSync(tmp, FILE); }
setInterval(flush, 2000);
for (const sig of ["SIGINT", "SIGTERM"]) process.on(sig, () => { flush(); process.exit(0); });

const sha = x => crypto.createHash("sha256").update(x).digest("hex");
const hashPw = (pw, salt) => crypto.scryptSync(pw, salt, 32).toString("hex");
const timingEq = (a, b) => { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && crypto.timingSafeEqual(x, y); };
const sessions = new Map(), kicked = new Set();
for (const [n, u] of Object.entries(DB.users)) {
  u.jb = u.jb || 0; u.pk = u.pk ? 1 : 0; u.txs = u.txs || [];
  if (u.tok) sessions.set(u.tok, n);
  (u.old || []).forEach(h => kicked.add(h));
}

const tries = new Map();
function limited(ip) {
  const now = Date.now(), r = tries.get(ip) || { n: 0, t: now };
  if (now - r.t > 60000) { r.n = 0; r.t = now; }
  r.n++; tries.set(ip, r); return r.n > 15;
}
function revoke(u) { if (u.tok) { u.old = (u.old || []).concat([u.tok]).slice(-20); kicked.add(u.tok); sessions.delete(u.tok); u.tok = null; } }
function newSession(name, u) {
  const token = crypto.randomBytes(24).toString("hex");
  revoke(u); u.tok = sha(token); sessions.set(u.tok, name); persist();
  return token;
}
const wallet = u => ({ jb: u.jb, pk: u.pk ? 1 : 0 });
const maskEmail = e => e ? e.replace(/^(.).*(@.*)$/, "$1***$2") : "";
const EMAIL_RE = /^[^\s@]{1,64}@[^\s@]{1,200}\.[^\s@]{2,}$/;
function info(u) { return { wallet: wallet(u), email: maskEmail(u.email) }; }
function checkPw(u, pass) { const a = Buffer.from(hashPw(String(pass || ""), u.salt), "hex"), c = Buffer.from(u.h, "hex"); return a.length === c.length && crypto.timingSafeEqual(a, c); }
function credit(u, productId, txid) {
  if (!JADE[productId]) return false;
  if (txid && u.txs.includes(txid)) return false;              // 同一筆交易只入帳一次
  u.jb += JADE[productId]; if (txid) { u.txs.push(txid); if (u.txs.length > 1000) u.txs.shift(); }
  persist(); return true;
}
async function sendMail(to, subject, text) {
  if (MAIL_KEY && MAIL_FROM) {
    try {
      const r = await fetch("https://api.resend.com/emails", { method: "POST", headers: { Authorization: "Bearer " + MAIL_KEY, "Content-Type": "application/json" }, body: JSON.stringify({ from: MAIL_FROM, to: [to], subject, text }) });
      if (!r.ok) console.error("寄信失敗", r.status, await r.text());
    } catch (e) { console.error("寄信錯誤", e.message); }
  } else console.log("[mail:dev] to=" + to + " subject=" + subject + "\n" + text);   // 未設定寄信服務:只印在日誌
}

const esc = s => String(s).replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const page = (title, body) => `<!doctype html><html lang="zh-Hant"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${title}</title><style>body{font-family:system-ui,"Noto Sans TC","PingFang TC",sans-serif;max-width:720px;margin:0 auto;padding:20px;line-height:1.75;color:#222}h1{font-size:24px}h2{font-size:18px;margin-top:28px}</style></head><body><h1>${title}</h1>${body}</body></html>`;
const updated = () => { const d = new Date(); return d.getFullYear() + " 年 " + (d.getMonth() + 1) + " 月 " + d.getDate() + " 日"; };
const privacyPage = () => page("《三國放置錄》隱私權政策", `<p>最後更新:${updated()}。本政策說明「${esc(OPERATOR)}」(以下稱「我們」)如何處理你在《三國放置錄》中的個人資料。</p>
<h2>1. 我們蒐集的資料</h2><ul><li>帳號名稱。</li><li>密碼:經加鹽雜湊後儲存,我們無法讀取原文。</li><li>Email(選填):僅用於寄送找回密碼的驗證碼。</li><li>遊戲存檔:進度、貨幣、道具等資料,用於跨裝置同步。</li><li>購買紀錄:玉璧入帳所需的交易編號。</li></ul>
<p>為防止濫用,伺服器會在記憶體中暫時使用連線 IP 計算登入次數限制,不會將 IP 寫入持久記錄。我們不蒐集你的通訊錄、定位或裝置廣告識別碼。</p>
<h2>2. 使用目的</h2><p>提供登入與跨裝置同步、找回密碼、處理購買與入帳、防止濫用與作弊。</p>
<h2>3. 第三方服務</h2><p>付款由 Google Play 或 Apple App Store 處理,我們不會取得你的付款卡資訊。若啟用,我們會使用 RevenueCat 協助處理內購、使用電子郵件寄送服務寄出驗證碼,這些服務僅取得完成各自功能所需的資料。我們不出售個人資料,遊戲內沒有廣告。</p>
<h2>4. 保存與刪除</h2><p>帳號存續期間我們會保存上述資料。你可以隨時在遊戲「帳號設定」中選擇「刪除帳號」,伺服器上的帳號、Email、存檔與錢包資料會立即刪除。系統備份可能在一段時間後才被覆蓋。</p>
<h2>5. 資料安全</h2><p>連線全程使用 HTTPS。我們採取合理措施保護資料,但任何網路服務都無法保證百分之百安全。</p>
<h2>6. 未成年人</h2><p>本遊戲含有付費項目,未成年人購買前請取得法定代理人同意。</p>
<h2>7. 政策變更與聯絡我們</h2><p>政策更新時會公告於本頁。若有任何問題或要行使資料相關權利,請聯絡:${esc(CONTACT)}。</p>`);
const termsPage = () => page("《三國放置錄》使用條款", `<p>最後更新:${updated()}。使用本遊戲即表示你同意以下條款。</p>
<h2>1. 帳號</h2><p>你需妥善保管帳號與密碼,並對帳號下的行為負責。同一帳號同一時間只能在一台裝置登入,新裝置登入會使舊裝置登出。</p>
<h2>2. 虛擬貨幣與道具</h2><p>「玉璧」為付費虛擬貨幣,可 1:1 兌換成「元寶」;「元寶」可由遊戲內活動取得。虛擬貨幣與道具僅供遊戲內使用,不可兌換現金或轉讓。購買後的退款依 Google Play / Apple App Store 的退款政策辦理。</p>
<h2>3. 招募機率</h2><p>各稀有度的招募機率與保底規則公開於遊戲內「招募」頁面。</p>
<h2>4. 禁止行為</h2><p>禁止使用外掛、修改存檔或封包、利用程式漏洞、盜用他人帳號或其他影響遊戲公平的行為。違反者我們得限制或停用其帳號。</p>
<h2>5. 服務變更</h2><p>我們可能調整、暫停或終止部分或全部服務,並會盡量事先公告。</p>
<h2>6. 責任限制</h2><p>在法律允許的範圍內,我們對因服務中斷、資料遺失或不可抗力造成的損害不負賠償責任。</p>
<h2>7. 聯絡我們</h2><p>${esc(OPERATOR)},${esc(CONTACT)}。</p>`);

function send(res, code, obj) {
  res.writeHead(code, { "Content-Type": "application/json; charset=utf-8", "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Headers": "Content-Type, Authorization", "Access-Control-Allow-Methods": "POST, GET, OPTIONS" });
  res.end(JSON.stringify(obj));
}
const html = (res, body) => { res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" }); res.end(body); };
const err = (res, code, e, msg) => send(res, code, { err: e, msg });

function auth(req, body) {
  const tok = (req.headers.authorization || "").replace(/^Bearer\s+/i, "") || body.token || "";
  const h = sha(String(tok)), name = sessions.get(h);
  if (!name || !DB.users[name]) return { e: kicked.has(h) ? "kicked" : "auth" };
  return { name, u: DB.users[name] };
}

const server = http.createServer((req, res) => {
  if (req.method === "OPTIONS") return send(res, 204, {});
  if (req.method === "GET") {
    const p = req.url.split("?")[0];
    if (p === "/privacy") return html(res, privacyPage());
    if (p === "/terms") return html(res, termsPage());
    return send(res, 200, { ok: true, service: "sanguo-idle" });
  }
  let size = 0, chunks = [];
  req.on("data", c => { size += c.length; if (size > MAX_BODY) { err(res, 413, "big", "資料過大。"); req.destroy(); } else chunks.push(c); });
  req.on("end", () => {
    let b = {}; try { b = JSON.parse(Buffer.concat(chunks).toString() || "{}"); } catch (e) { return err(res, 400, "bad", "格式錯誤。"); }
    const ip = (process.env.TRUST_PROXY ? String(req.headers["x-forwarded-for"] || "").split(",")[0].trim() : "") || req.socket.remoteAddress || "?", url = req.url.split("?")[0];

    if (url === "/api/iap/revenuecat") {                    // RevenueCat Webhook(不使用玩家 token)
      if (!RC_AUTH) return err(res, 503, "off", "未啟用。");
      if (!timingEq((req.headers.authorization || "").replace(/^Bearer\s+/i, ""), RC_AUTH)) return err(res, 401, "auth", "未授權。");
      const ev = b.event || {};
      if (["NON_RENEWING_PURCHASE", "INITIAL_PURCHASE"].includes(ev.type)) {
        const u = DB.users[String(ev.app_user_id || "").toLowerCase()], pid = String(ev.product_id || "").split(":")[0], tx = String(ev.transaction_id || ev.id || "");
        if (u && tx) credit(u, pid, "rc:" + tx);
      }
      return send(res, 200, { ok: true });
    }

    if (url === "/api/register" || url === "/api/login" || url === "/api/forgot" || url === "/api/reset") {
      if (limited(ip)) return err(res, 429, "rate", "嘗試次數過多,請稍後再試。");
      const user = String(b.user || ""), pass = String(b.pass || ""), key = user.toLowerCase();
      if (url === "/api/register") {
        const email = String(b.email || "").trim().toLowerCase();
        if (!/^[A-Za-z0-9_]{3,20}$/.test(user) || pass.length < 6 || pass.length > 64) return err(res, 400, "bad", "帳號需為 3~20 個英數字或底線,密碼 6~64 碼。");
        if (email && !EMAIL_RE.test(email)) return err(res, 400, "bad", "Email 格式不正確。");
        if (DB.users[key]) return err(res, 409, "exists", "此帳號已被註冊。");
        const salt = crypto.randomBytes(16).toString("hex");
        const u = DB.users[key] = { name: user, salt, h: hashPw(pass, salt), email, tok: null, old: [], save: null, ver: 0, jb: 0, pk: 0, txs: [], created: Date.now() };
        return send(res, 200, Object.assign({ token: newSession(key, u), user: u.name, save: null, ver: 0 }, info(u)));
      }
      if (url === "/api/login") {
        const u = DB.users[key];
        if (!u || !checkPw(u, pass)) return err(res, 401, "cred", "帳號或密碼錯誤。");
        return send(res, 200, Object.assign({ token: newSession(key, u), user: u.name, save: u.save, ver: u.ver }, info(u)));
      }
      if (url === "/api/forgot") {
        const u = DB.users[key];
        if (u && u.email && (!u.rsAt || Date.now() - u.rsAt > 60000)) {
          const code = String(crypto.randomInt(0, 1000000)).padStart(6, "0");
          u.rs = { h: sha(code + ":" + u.salt), exp: Date.now() + 15 * 60000, tries: 0 }; u.rsAt = Date.now(); persist();
          sendMail(u.email, "三國放置錄 重設密碼驗證碼", "你的驗證碼是 " + code + "(15 分鐘內有效)。如果這不是你本人的操作,請忽略此信。");
        }
        return send(res, 200, { ok: true, msg: "若此帳號已綁定 Email,驗證碼已寄出(15 分鐘內有效)。" });
      }
      const u = DB.users[key], code = String(b.code || "");     // /api/reset
      if (pass.length < 6 || pass.length > 64) return err(res, 400, "bad", "密碼需為 6~64 碼。");
      if (!u || !u.rs || Date.now() > u.rs.exp) return err(res, 400, "code", "驗證碼無效或已過期。");
      u.rs.tries++;
      if (u.rs.tries > 5) { u.rs = null; persist(); return err(res, 429, "code", "嘗試次數過多,請重新取得驗證碼。"); }
      if (!timingEq(sha(code + ":" + u.salt), u.rs.h)) { persist(); return err(res, 400, "code", "驗證碼錯誤。"); }
      u.salt = crypto.randomBytes(16).toString("hex"); u.h = hashPw(pass, u.salt); u.rs = null; revoke(u); persist();
      return send(res, 200, { ok: true });
    }

    const a = auth(req, b);
    if (a.e) return err(res, 401, a.e, a.e === "kicked" ? "此帳號已在其他裝置登入,你已被自動登出。" : "登入已失效,請重新登入。");
    const u = a.u;
    if (url === "/api/ping") return send(res, 200, Object.assign({ ok: true, ver: u.ver }, info(u)));
    if (url === "/api/load") return send(res, 200, Object.assign({ save: u.save, ver: u.ver }, info(u)));
    if (url === "/api/save") {
      if (typeof b.save !== "string" || b.save.length > 2.5 * 1024 * 1024) return err(res, 400, "bad", "存檔格式錯誤。");
      let obj; try { obj = JSON.parse(b.save); } catch (e) { return err(res, 400, "bad", "存檔格式錯誤。"); }
      if (!obj || typeof obj !== "object" || Array.isArray(obj)) return err(res, 400, "bad", "存檔格式錯誤。");
      if ((b.base || 0) !== u.ver) return err(res, 409, "conflict", "雲端存檔已在其他裝置更新。");
      obj.jb = 0; obj.pk = 0;                                // 玉璧與禮包以伺服器為準,忽略用戶端上傳的值
      u.save = JSON.stringify(obj); u.ver++; u.savedAt = Date.now(); persist();
      return send(res, 200, Object.assign({ ok: true, ver: u.ver }, info(u)));
    }
    if (url === "/api/logout") { sessions.delete(u.tok); u.tok = null; persist(); return send(res, 200, { ok: true }); }
    if (["/api/setemail", "/api/delete"].includes(url)) {
      if (limited(ip)) return err(res, 429, "rate", "嘗試次數過多,請稍後再試。");
      if (!checkPw(u, b.pass)) return err(res, 401, "cred", "密碼錯誤。");
      if (url === "/api/setemail") {
        const email = String(b.email || "").trim().toLowerCase();
        if (email && !EMAIL_RE.test(email)) return err(res, 400, "bad", "Email 格式不正確。");
        u.email = email; persist(); return send(res, 200, Object.assign({ ok: true }, info(u)));
      }
      sessions.delete(u.tok); delete DB.users[a.name]; persist();
      return send(res, 200, { ok: true });
    }
    if (url === "/api/exchange") {                          // 玉璧 → 元寶(1:1),伺服器扣玉璧
      const n = Math.floor(+b.n);
      if (!(n >= 1) || n > u.jb) return err(res, 400, "jade", "玉璧不足。");
      u.jb -= n; persist(); return send(res, 200, { ok: true, yb: n, wallet: wallet(u), email: maskEmail(u.email) });
    }
    if (url === "/api/buy") {                               // 購買禮包,伺服器扣玉璧並記錄權益
      if (b.item !== "pack") return err(res, 400, "bad", "未知的商品。");
      if (u.pk) return err(res, 400, "owned", "你已購買過禮包。");
      if (u.jb < PACK_PRICE) return err(res, 400, "jade", "玉璧不足,需要 " + PACK_PRICE + " 玉璧。");
      u.jb -= PACK_PRICE; u.pk = 1; persist(); return send(res, 200, Object.assign({ ok: true }, info(u)));
    }
    if (url === "/api/iap/test") {                          // 測試用入帳(僅在 ALLOW_TEST_PURCHASE=1 時可用)
      if (!ALLOW_TEST) return err(res, 403, "off", "測試購買未開啟。");
      if (!JADE[b.productId]) return err(res, 400, "bad", "未知的商品。");
      credit(u, b.productId, b.txid ? "test:" + b.txid : null);
      return send(res, 200, Object.assign({ ok: true }, info(u)));
    }
    err(res, 404, "404", "未知的請求。");
  });
});
server.listen(PORT, () => console.log("三國放置錄伺服器已啟動:http://localhost:" + PORT));
