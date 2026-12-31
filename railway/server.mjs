import http from 'node:http';
import {DatabaseSync} from 'node:sqlite';
import {existsSync,mkdirSync,readdirSync,readFileSync} from 'node:fs';
import {dirname,join} from 'node:path';
import worker from './worker.mjs';
const file=process.env.DB_PATH||'/data/leaderboard.sqlite';
if(process.env.RAILWAY_ENVIRONMENT_ID&&!existsSync('/data'))throw Error('Mount persistent volume /data first');
if(!process.env.SHADOW_ADMIN_KEY||process.env.SHADOW_ADMIN_KEY.length<32)throw Error('Missing private SHADOW_ADMIN_KEY env variable');
mkdirSync(dirname(file),{recursive:true});const db=new DatabaseSync(file);db.exec('PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000; CREATE TABLE IF NOT EXISTS _migration(name TEXT PRIMARY KEY);');
const dir=new URL('./drizzle/',import.meta.url);for(const f of readdirSync(dir).filter(x=>x.endsWith('.sql')).sort()){if(db.prepare('SELECT 1 FROM _migration WHERE name=?').get(f))continue;db.exec('BEGIN IMMEDIATE');try{db.exec(readFileSync(new URL(f,dir),'utf8'));db.prepare('INSERT INTO _migration VALUES (?)').run(f);db.exec('COMMIT')}catch(e){db.exec('ROLLBACK');throw e}}
const DB={prepare(sql){const q=db.prepare(sql);return {bind(...v){return {async first(){return q.get(...v)||null},async all(){return {results:q.all(...v)}},async run(){const r=q.run(...v);return {success:true,meta:{changes:r.changes}}}}},async first(){return q.get()||null},async all(){return {results:q.all()}},async run(){return {success:true,meta:{changes:q.run().changes}}}}}};
const env={DB,SHADOW_ADMIN_KEY:process.env.SHADOW_ADMIN_KEY};
const server=http.createServer(async(req,res)=>{try{if(req.url==='/health'){res.writeHead(200,{'Content-Type':'application/json'});return res.end('{"ok":true}')}const chunks=[];let bytes=0;for await(const c of req){bytes+=c.length;if(bytes>4096){res.writeHead(413);return res.end()}chunks.push(c)}const host=req.headers.host||'localhost',scheme=process.env.RAILWAY_ENVIRONMENT_ID?'https':'http';const r=new Request(scheme+'://'+host+req.url,{method:req.method,headers:req.headers,...(!['GET','HEAD'].includes(req.method)?{body:Buffer.concat(chunks)}:{})});const out=await worker.fetch(r,env);res.writeHead(out.status,Object.fromEntries(out.headers));res.end(Buffer.from(await out.arrayBuffer()))}catch{res.writeHead(500);res.end('Temporary server error')}});
server.listen(Number(process.env.PORT||8080),'0.0.0.0',()=>console.log('Shadow Hop API listening'));
