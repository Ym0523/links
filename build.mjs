// src/*.html をパスワードで AES-GCM 暗号化し、ログイン画面つきの HTML をリポジトリ直下に書き出す。
// 平文（src/）とパスワード（.password）はコミットしない。公開リポでもパスワード無しでは中身を復元できない。
// 使い方: node build.mjs   （パスワードは .password の1行目、または環境変数 LINKS_PW）
import { webcrypto as wc } from 'node:crypto';
import { readFileSync, writeFileSync, readdirSync } from 'node:fs';

const ITER = 210000;
const PWKEY = 'linksPw';
const pw = (process.env.LINKS_PW || readFileSync('.password', 'utf8')).trim();
if (!pw) throw new Error('パスワードが空です');
const b64 = (buf) => Buffer.from(buf).toString('base64');

async function encrypt(plaintext) {
  const enc = new TextEncoder();
  const salt = wc.getRandomValues(new Uint8Array(16));
  const iv = wc.getRandomValues(new Uint8Array(12));
  const baseKey = await wc.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveKey']);
  const key = await wc.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: ITER, hash: 'SHA-256' }, baseKey, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
  const ct = await wc.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(plaintext));
  return { salt: b64(salt), iv: b64(iv), ct: b64(ct), iter: ITER };
}

const gate = (payload) => `<!doctype html>
<html lang="ja"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>リンク集</title>
<style>
*{box-sizing:border-box}
:root{--bg:#f4f5f7;--surface:#fff;--fg:#1c2230;--muted:#5d6576;--line:#dde1e8;--accent:#2d5bd1;--err:#a23b3b}
@media(prefers-color-scheme:dark){:root{--bg:#12151c;--surface:#1a1f29;--fg:#e5e8ef;--muted:#9aa2b3;--line:#2b3240;--accent:#86a6ff;--err:#f09a9a;color-scheme:dark}}
html,body{margin:0;background:var(--bg);color:var(--fg);font-family:"Hiragino Sans","Yu Gothic UI","Meiryo",system-ui,sans-serif}
.gate{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px 16px}
form{background:var(--surface);border:1px solid var(--line);border-radius:12px;padding:24px;max-width:340px;width:100%;display:grid;gap:10px}
h1{font-size:18px;margin:0}
p{color:var(--muted);font-size:13px;margin:0}
input[type=password]{width:100%;padding:10px 12px;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--fg);font-size:15px}
label.rem{display:flex;align-items:center;gap:8px;font-size:13px;color:var(--muted)}
button{padding:10px;border:0;border-radius:8px;background:var(--accent);color:var(--bg);font-size:15px;font-weight:700;cursor:pointer}
button:disabled{opacity:.6}
.err{color:var(--err);font-size:13px;min-height:18px;margin:0}
</style></head>
<body>
<div class="gate"><form id="f">
  <h1>リンク集</h1>
  <p>パスワードを入力してください。</p>
  <input id="pw" type="password" autocomplete="current-password" aria-label="パスワード" autofocus>
  <label class="rem"><input id="rem" type="checkbox"> この端末に保存する</label>
  <button id="btn" type="submit">開く</button>
  <p class="err" id="err" role="alert"></p>
</form></div>
<script>
const P=${JSON.stringify(payload)};
const b64d=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
async function decrypt(pw){
  const base=await crypto.subtle.importKey('raw',new TextEncoder().encode(pw),'PBKDF2',false,['deriveKey']);
  const k=await crypto.subtle.deriveKey({name:'PBKDF2',salt:b64d(P.salt),iterations:P.iter,hash:'SHA-256'},base,{name:'AES-GCM',length:256},false,['decrypt']);
  return new TextDecoder().decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:b64d(P.iv)},k,b64d(P.ct)));
}
function show(html){document.open();document.write(html);document.close();}
const KEY=${JSON.stringify(PWKEY)};
const get=s=>{try{return s.getItem(KEY)}catch(e){return null}};
const f=document.getElementById('f'),err=document.getElementById('err'),btn=document.getElementById('btn');
f.addEventListener('submit',async e=>{
  e.preventDefault();err.textContent='';btn.disabled=true;btn.textContent='開いています…';
  const pw=document.getElementById('pw').value;
  try{
    const html=await decrypt(pw);
    try{sessionStorage.setItem(KEY,pw);if(document.getElementById('rem').checked)localStorage.setItem(KEY,pw);else localStorage.removeItem(KEY);}catch(_){}
    show(html);
  }catch(_){err.textContent='パスワードが違います。';btn.disabled=false;btn.textContent='開く';document.getElementById('pw').select();}
});
(function(){const saved=get(sessionStorage)||get(localStorage);if(saved)decrypt(saved).then(show).catch(()=>{try{sessionStorage.removeItem(KEY);localStorage.removeItem(KEY)}catch(_){}});})();
</script>
</body></html>
`;

for (const name of readdirSync('src').filter((n) => n.endsWith('.html'))) {
  const payload = await encrypt(readFileSync(`src/${name}`, 'utf8'));
  writeFileSync(name, gate(payload));
  console.log('built', name);
}
