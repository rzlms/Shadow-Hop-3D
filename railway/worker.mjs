const PAGE="Shadow Hop leaderboard service";
const headers = {'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'};
const json=(data,status=200,extra={})=>new Response(JSON.stringify(data),{status,headers:{...headers,...extra}});
const encoder=new TextEncoder();
const digest=async(value)=>new Uint8Array(await crypto.subtle.digest('SHA-256',encoder.encode(value)));
const hex=(bytes)=>Array.from(bytes,b=>b.toString(16).padStart(2,'0')).join('');
const hash=async(token)=>hex(await digest(token));
function newToken(){return hex(crypto.getRandomValues(new Uint8Array(32)))}
const has=(o,key)=>Object.prototype.hasOwnProperty.call(o,key);

// Stable comparison key, separate from the displayed nickname. Do not treat
// similar-looking unrelated letters/scripts as identical beyond these common
// Arabic/English spelling and typography variants.
function nicknameKey(value){
 if(typeof value!=='string')return '';
 return value.normalize('NFKD').toLocaleLowerCase('en-US')
  .replace(/[\p{M}\u0640]/gu,'')
  .replace(/[أإآٱ]/g,'ا')
  .replace(/ؤ/g,'و').replace(/[ئىی]/g,'ي')
  .replace(/ک/g,'ك').replace(/ة/g,'ه')
  .replace(/[٠-٩]/g,d=>String(d.charCodeAt(0)-0x660))
  .replace(/[۰-۹]/g,d=>String(d.charCodeAt(0)-0x6f0))
  .replace(/ß/g,'ss').replace(/æ/g,'ae').replace(/œ/g,'oe').replace(/ø/g,'o').replace(/ł/g,'l')
  .replace(/[ ._-]+/g,'');
}
function cleanName(value){
 if(typeof value!=='string')return null;
 const n=value.trim().normalize('NFKC').replace(/ +/g,' ');
 if([...n].length>20||!/^[\p{L}\p{M}0-9٠-٩۰-۹ _.-]+$/u.test(n))return null;
 for(const c of n)if(/\p{L}/u.test(c)&&!/[\p{Script_Extensions=Arabic}\p{Script_Extensions=Latin}]/u.test(c))return null;
 const canonical=nicknameKey(n);
 if([...canonical].length<2||!/[\p{L}\p{N}]/u.test(canonical))return null;
 return n;
}
function legacyKey(value){
 return typeof value==='string'?value.trim().normalize('NFC').toLocaleLowerCase('en-US'):'';
}
const reserved=new Set([
 'admin','administrator','developer','owner','moderator','shadowhop','shadow hop 3d',
 'إدارة','الادارة','مدير','المدير','المطور','مطور','مالك','المالك',
 'Raafat','Rafat','Raafat Saadeh','Rafat Saadeh','Raafat Saadah','Rafat Saadah','Raafat Saada','Rafat Saada',
 'Raafat Saade','Rafat Saade','Raafat Alsaadeh','Rafat Alsaadeh',
 'رأفت','رأفت سعادة','رأفت السعادة','رأفت لافي سعادة','رأفت زياد سعادة','رأفت زياد لافي سعادة'
].map(nicknameKey));
const CROSS_ORIGINS=new Set(['https://appassets.androidplatform.net','https://rzlms.github.io']);
function sameOrigin(request){
 const origin=request.headers.get('Origin');
 return !origin||origin===new URL(request.url).origin||CROSS_ORIGINS.has(origin);
}
function apiCors(request,response){
 const origin=request.headers.get('Origin');
 if(!CROSS_ORIGINS.has(origin))return response;
 // Two explicitly supported origins: Android asset host and the owner's
 // GitHub Pages host. No wildcard or arbitrary Origin reflection. Cross-origin
 // clients use signed session JSON rather than cross-site cookies.
 const h=new Headers(response.headers);
 h.set('Access-Control-Allow-Origin',origin);
 h.set('Vary','Origin');
 h.set('Access-Control-Allow-Methods','GET, POST, DELETE, OPTIONS');
 h.set('Access-Control-Allow-Headers','Content-Type');
 h.set('Access-Control-Max-Age','600');
 return new Response(response.body,{status:response.status,headers:h});
}
async function bodyJSON(request){
 if(!sameOrigin(request))return {error:json({error:'الطلب غير مسموح'},403)};
 if(!request.headers.get('Content-Type')?.toLowerCase().startsWith('application/json'))return {error:json({error:'صيغة غير مقبولة'},415)};
 if(Number(request.headers.get('Content-Length')||0)>4096)return {error:json({error:'طلب كبير'},413)};
 try{const text=await request.text();if(text.length>4096)return {error:json({error:'طلب كبير'},413)};const body=JSON.parse(text);return body&&typeof body==='object'&&!Array.isArray(body)?{body}:{error:json({error:'طلب غير صالح'},400)}}catch{return {error:json({error:'طلب غير صالح'},400)}};
}

// Secure developer-practice capability. The configured high-entropy secret is
// used solely server-side and never returned, embedded, or logged. A signed,
// short-lived HttpOnly capability additionally blocks accidental official score
// submissions in the same browser. Client-reported normal scores remain
// experimental and are NOT a tamper-proof competitive ranking.
const ADMIN_COOKIE='__Host-shadow_practice';
const ADMIN_TTL=30*60*1000;
const AUTH_WINDOW=5*60*1000;
const AUTH_LIMIT=6;
const keyConfigured=(env)=>typeof env.SHADOW_ADMIN_KEY==='string'&&env.SHADOW_ADMIN_KEY.length>=32;
async function hmac(secret,value){
 const key=await crypto.subtle.importKey('raw',encoder.encode(secret),{name:'HMAC',hash:'SHA-256'},false,['sign']);
 return hex(new Uint8Array(await crypto.subtle.sign('HMAC',key,encoder.encode(value))));
}
async function equalDigest(left,right){
 // Compare fixed-sized digests with no data-dependent early exit.
 const [a,b]=await Promise.all([digest(left),digest(right)]);
 let delta=0;for(let i=0;i<32;i++)delta|=a[i]^b[i];
 return delta===0;
}
function clearAdminCookie(){return `${ADMIN_COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0`}
async function verifySession(token,env){
 if(!keyConfigured(env)||typeof token!=='string'||token.length>180)return false;
 const parts=token.split('.');
 if(parts.length!==3||!/^\d{10,14}$/.test(parts[0])||!/^[a-f0-9]{64}$/.test(parts[1])||!/^[a-f0-9]{64}$/.test(parts[2]))return false;
 const until=Number(parts[0]),now=Date.now();
 if(until<=now||until>now+ADMIN_TTL)return false;
 const mac=await hmac(env.SHADOW_ADMIN_KEY,`shadow-practice-v33:${parts[0]}.${parts[1]}`);
 return equalDigest(mac,parts[2]);
}
async function activeAdmin(request,env){
 const cookie=request.headers.get('Cookie')||'';
 const entry=cookie.split(';').map(c=>c.trim()).find(c=>c.startsWith(ADMIN_COOKIE+'='));
 return entry?verifySession(entry.slice(ADMIN_COOKIE.length+1),env):false;
}
async function admin(request,env){
 if(!sameOrigin(request))return json({error:'الطلب غير مسموح'},403);
 if(request.method==='DELETE')return json({ok:true,practice:false},200,{'Set-Cookie':clearAdminCookie()});
 if(request.method!=='POST')return json({error:'طريقة غير متاحة'},405);
 if(!env.DB||!keyConfigured(env))return json({error:'وضع المطور غير متاح'},503);
 const parsed=await bodyJSON(request);if(parsed.error)return parsed.error;
 const key=parsed.body.key,session=parsed.body.session;
 const suppliedKey=has(parsed.body,'key'),suppliedSession=has(parsed.body,'session');
 if(suppliedKey===suppliedSession||(suppliedKey&&(typeof key!=='string'||key.length>1024))||(suppliedSession&&(typeof session!=='string'||session.length>180)))return json({error:'مفتاح غير صالح'},400);
 const now=Date.now();
 // CF-Connecting-IP is supplied by Cloudflare. HMAC ensures raw IPs need not
 // enter the database; missing IPs share a bounded fallback bucket. The
 // conditional atomic upsert means parallel failures cannot evade the limit.
 const subject=await hmac(env.SHADOW_ADMIN_KEY,'shadow-admin-attempt:'+ (request.headers.get('CF-Connecting-IP')||'unknown'));
 const limit=await env.DB.prepare(`INSERT INTO admin_attempts(subject_key,window_start,attempts) VALUES(?,?,1)
  ON CONFLICT(subject_key) DO UPDATE SET
   attempts=CASE WHEN excluded.window_start-admin_attempts.window_start>=? THEN 1 ELSE admin_attempts.attempts+1 END,
   window_start=CASE WHEN excluded.window_start-admin_attempts.window_start>=? THEN excluded.window_start ELSE admin_attempts.window_start END
  WHERE excluded.window_start-admin_attempts.window_start>=? OR admin_attempts.attempts<?
  RETURNING attempts`).bind(subject,now,AUTH_WINDOW,AUTH_WINDOW,AUTH_WINDOW,AUTH_LIMIT).first();
 if(!limit)return json({error:'محاولات كثيرة. حاول بعد خمس دقائق.'},429,{'Retry-After':'300'});
 const authenticated=suppliedKey?await equalDigest(key,env.SHADOW_ADMIN_KEY):await verifySession(session,env);
 if(!authenticated)return json({error:'مفتاح غير صالح'},403);
 await env.DB.prepare('DELETE FROM admin_attempts WHERE subject_key=?').bind(subject).run();
 // Keep the table limited to recent unsuccessful attempts.
 await env.DB.prepare('DELETE FROM admin_attempts WHERE window_start<?').bind(now-24*60*60*1000).run();
 const expire=now+ADMIN_TTL,nonce=newToken(),payload=`${expire}.${nonce}`;
 const mac=await hmac(env.SHADOW_ADMIN_KEY,'shadow-practice-v33:'+payload);
 const capability=`${payload}.${mac}`;
 return json({ok:true,practice:true,session:capability,expires_at:expire},200,{'Set-Cookie':`${ADMIN_COOKIE}=${capability}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=${ADMIN_TTL/1000}`});
}

async function leaderboard(request,env){
 if(!env.DB)return json({error:'لوحة النتائج قيد التهيئة'},503);
 if(request.method==='GET'){
  const data=await env.DB.prepare('SELECT nickname, best_score, fastest_ms FROM leaderboard WHERE is_public=1 ORDER BY best_score DESC, COALESCE(fastest_ms, 999999) ASC, updated_at ASC LIMIT 20').all();
  return json({rows:data.results||[]});
 }
 if(request.method!=='POST')return json({error:'طريقة غير متاحة'},405);
 const parsed=await bodyJSON(request);if(parsed.error)return parsed.error;
 const body=parsed.body;
 if((has(body,'practice')&&typeof body.practice!=='boolean')||(has(body,'public')&&typeof body.public!=='boolean'))return json({error:'طلب غير صالح'},400);
 if(body.practice===true||has(body,'admin_session')||await activeAdmin(request,env))return json({error:'وضع التدريب لا يرسل نتائج رسمية'},403);
 const score=body.score,ms=body.fastest_ms??null,token=body.token??null;
 if(!Number.isInteger(score)||score<0||score>1000000||score%5!==0||(ms!==null&&(!Number.isInteger(ms)||ms<1000||ms>180000)))return json({error:'اسم أو نتيجة غير صالحة'},400);
 const nickname=cleanName(body.nickname),key=nickname?nicknameKey(nickname):'',oldKey=legacyKey(body.nickname),now=Date.now();
 if(token!==null){
  if(typeof token!=='string'||!/^[a-f0-9]{64}$/.test(token))return json({error:'رمز اللاعب غير صالح'},401);
  const secret=await hash(token);
  const row=await env.DB.prepare('SELECT nickname,nickname_key,nickname_canonical,best_score,fastest_ms,updated_at,is_public FROM leaderboard WHERE token_hash=?').bind(secret).first();
  // Preserve old tokens using their original legacy keys; stronger keys are
  // accepted only for the existing rightful token, never to claim ownership.
  if(!row||!(row.nickname_key===oldKey||(key!==''&&key===(row.nickname_canonical||nicknameKey(row.nickname)))))return json({error:'هذا الاسم مرتبط بلاعب آخر. اختر اسمًا مختلفًا.'},403);
  const ownKey=row.nickname_canonical||nicknameKey(row.nickname);
  const wantedPublic=has(body,'public')?Number(body.public):Number(row.is_public);
  const legalPublic=cleanName(row.nickname)&&ownKey&&!reserved.has(ownKey);
  if(wantedPublic===1&&!legalPublic)return json({error:'هذا الاسم لا يمكن نشره. الاسم محجوز أو غير صالح.'},409);
  // A legacy collision remains a valid private token. Only one normalized
  // nickname may be claimed/published. If two old rows fold to the same key,
  // the first authenticated holder to claim it wins the public name; the
  // other keeps their private score and ownership.
  let claim=row.nickname_canonical|| (legalPublic?ownKey:null);
  if(!row.nickname_canonical&&claim){
   const taken=await env.DB.prepare('SELECT token_hash FROM leaderboard WHERE nickname_canonical=?').bind(claim).first();
   if(taken&&taken.token_hash!==secret){
    if(wantedPublic===1)return json({error:'هذا الاسم مستخدم بالفعل بصيغة مماثلة'},409);
    claim=null;
   }
  }
  const elapsed=now-row.updated_at;
  const privacyChange=wantedPublic!==Number(row.is_public);
  if(elapsed<1000&&!privacyChange)return json({error:'انتظر ثانية قبل إرسال نتيجة جديدة'},429);
  // Privacy choices are immediate even during score cooldown. This exception
  // does not modify recorded score, time, or cooldown timestamp.
  const saveScore=elapsed>=1000;
  try{
   if(saveScore)await env.DB.prepare('UPDATE leaderboard SET best_score=MAX(best_score,?),fastest_ms=CASE WHEN ? IS NULL THEN fastest_ms WHEN fastest_ms IS NULL THEN ? ELSE MIN(fastest_ms,?) END,updated_at=?,is_public=?,nickname_canonical=? WHERE token_hash=?').bind(score,ms,ms,ms,now,wantedPublic,claim,secret).run();
   else await env.DB.prepare('UPDATE leaderboard SET is_public=?,nickname_canonical=? WHERE token_hash=?').bind(wantedPublic,claim,secret).run();
  }catch(error){
   // A concurrent claim can race the lookup. A unique constraint prevents
   // duplicate publication without changing existing token or private data.
   if(wantedPublic===1)return json({error:'الاسم غير متاح الآن. اختر لقبًا آخر.'},409);
   if(saveScore)await env.DB.prepare('UPDATE leaderboard SET best_score=MAX(best_score,?),fastest_ms=CASE WHEN ? IS NULL THEN fastest_ms WHEN fastest_ms IS NULL THEN ? ELSE MIN(fastest_ms,?) END,updated_at=?,is_public=0 WHERE token_hash=?').bind(score,ms,ms,ms,now,secret).run();
   else await env.DB.prepare('UPDATE leaderboard SET is_public=0 WHERE token_hash=?').bind(secret).run();
  }
  return json({ok:true,nickname:row.nickname,public:Boolean(wantedPublic),score_saved:saveScore});
 }
 if(!nickname)return json({error:'اسم أو نتيجة غير صالحة'},400);
 if(reserved.has(key))return json({error:'هذا الاسم محجوز. اختر لقبًا مختلفًا.'},409);
 const existing=await env.DB.prepare('SELECT nickname_key FROM leaderboard WHERE nickname_canonical=? OR nickname_key=?').bind(key,legacyKey(nickname)).first();
 if(existing)return json({error:'الاسم مستخدم من جهاز آخر. اختر لقبًا مختلفًا.'},409);
 // Legacy rows are checked even if they are private. Their canonical key is
 // not known to SQLite until a token holder is authenticated; this scan is
 // confined to the fixed migration cohort, never current registrations.
 const legacy=await env.DB.prepare('SELECT nickname FROM leaderboard WHERE nickname_canonical IS NULL').all();
 if((legacy.results||[]).some(row=>nicknameKey(row.nickname)===key))return json({error:'الاسم مستخدم من جهاز آخر. اختر لقبًا مختلفًا.'},409);
 const issued=newToken(),secret=await hash(issued),isPublic=body.public===true?1:0;
 try{await env.DB.prepare('INSERT INTO leaderboard(token_hash,nickname,nickname_key,nickname_canonical,best_score,fastest_ms,created_at,updated_at,is_public) VALUES(?,?,?,?,?,?,?,?,?)').bind(secret,nickname,legacyKey(nickname),key,score,ms,now,now,isPublic).run()}
 catch{return json({error:'الاسم غير متاح الآن. اختر لقبًا آخر.'},409)}
 return json({ok:true,token:issued,nickname,public:Boolean(isPublic),score_saved:true},201);
}
export default{async fetch(request,env){const url=new URL(request.url);try{
 if(url.pathname==='/api/leaderboard'||url.pathname==='/api/admin'){
  if(!sameOrigin(request))return json({error:'الطلب غير مسموح'},403);
  if(request.method==='OPTIONS')return apiCors(request,new Response(null,{status:204,headers:{'Cache-Control':'no-store'}}));
  let response;try{response=url.pathname==='/api/admin'?await admin(request,env):await leaderboard(request,env)}
  catch{response=json({error:'تعذر إكمال الطلب الآن'},503)}
  return apiCors(request,response);
 }
 if((url.pathname==='/'||url.pathname==='/index.html')&&(request.method==='GET'||request.method==='HEAD'))return new Response(request.method==='HEAD'?null:PAGE,{headers:{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-cache','X-Content-Type-Options':'nosniff'}});
 return new Response('Not found',{status:404});
}catch{return json({error:'تعذر إكمال الطلب الآن'},503)}}};
