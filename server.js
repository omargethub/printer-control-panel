const http = require('http');
const fs = require('fs');
const path = require('path');
const net = require('net');
const dgram = require('dgram');
const os = require('os');

const PORT = Number(process.env.PORT || 8787);
const ROOT = __dirname;
const DATA = path.join(ROOT, 'data.json');
let printers = fs.existsSync(DATA) ? JSON.parse(fs.readFileSync(DATA, 'utf8')) : [];

function save() { fs.writeFileSync(DATA, JSON.stringify(printers, null, 2)); }
function json(res, code, body) { res.writeHead(code, {'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store'}); res.end(JSON.stringify(body)); }
function body(req) { return new Promise((resolve,reject)=>{ let s=''; req.on('data',c=>s+=c); req.on('end',()=>{ try { resolve(s ? JSON.parse(s) : {}); } catch(e){reject(e);} }); }); }
function ipNumber(ip) { return ip.split('.').reduce((a,n)=>(a*256)+Number(n),0); }
function numberIp(n) { return [24,16,8,0].map(s=>(n>>s)&255).join('.'); }
function range(cidr) {
  const [ip,bitsText] = cidr.split('/'); const bits = Number(bitsText || 24);
  if (!/^\d+\.\d+\.\d+\.\d+$/.test(ip) || bits < 16 || bits > 30) throw Error('استخدم نطاقًا مثل 192.168.1.0/24');
  const mask = (0xffffffff << (32-bits)) >>> 0; const start = (ipNumber(ip) & mask) + 1; const end = ((ipNumber(ip)&mask) | (~mask>>>0)) - 1;
  if (end-start > 4094) throw Error('النطاق كبير جدًا');
  return Array.from({length:end-start+1},(_,i)=>numberIp(start+i));
}
function probe(ip, port, timeout=350) { return new Promise(resolve=>{ const s=new net.Socket(); let done=false; const finish=v=>{if(!done){done=true;s.destroy();resolve(v);}}; s.setTimeout(timeout); s.once('connect',()=>finish(true)); s.once('timeout',()=>finish(false)); s.once('error',()=>finish(false)); s.connect(port,ip); }); }
function snmp(ip, community='public', timeout=650) {
  // SNMPv1 GET sysDescr(1.3.6.1.2.1.1.1.0), sysName(1.3.6.1.2.1.1.5.0), and sysLocation.
  const oid=[1,3,6,1,2,1,1,1,0]; const encLen=n=>n<128?[n]:[0x81,n]; const oidEnc=a=>{let out=[40+a[1]]; for(let i=2;i<a.length;i++){let v=a[i], b=[v&127]; while(v>>=7)b.unshift((v&127)|128); out.push(...b);} return out;};
  const tlv=(t,a)=>[t,...encLen(a.length),...a]; const vb=tlv(0x30,[...tlv(0x06,oidEnc(oid)),...tlv(0x05,[])]);
  const pkt=Buffer.from(tlv(0x30,[...tlv(0x02,[1]),...tlv(0x04,[...Buffer.from(community)]),...tlv(0xA0,[...tlv(0x02,[Math.floor(Math.random()*120)+1]),...tlv(0x02,[0]),...tlv(0x02,[0]),...tlv(0x30,[...vb])])]));
  return new Promise(resolve=>{ const u=dgram.createSocket('udp4'); let done=false; const finish=v=>{if(!done){done=true;try{u.close()}catch{};resolve(v)}}; u.once('message',msg=>{ const text=msg.toString('latin1'); const printable=text.replace(/[^\x20-\x7E\u0600-\u06FF]/g,' ').replace(/\s+/g,' ').trim(); finish(printable || 'SNMP device'); }); u.once('error',()=>finish(null)); u.bind(()=>u.send(pkt,161,ip)); setTimeout(()=>finish(null),timeout); });
}
async function inspect(ip, community) {
  const [web, https, ipp, jetdirect, snmpInfo] = await Promise.all([probe(ip,80),probe(ip,443),probe(ip,631),probe(ip,9100),snmp(ip,community)]);
  if (!web && !https && !ipp && !jetdirect && !snmpInfo) return null;
  const text = snmpInfo || ''; const brand = /brother/i.test(text)?'Brother':/canon/i.test(text)?'Canon':/hp|hewlett/i.test(text)?'HP':/epson/i.test(text)?'Epson':'Unknown';
  return { id: ip, ip, brand, model: text.slice(0,140) || 'Network printer/device', snmp: !!snmpInfo, ports:{http:web,https,ipp,jetdirect}, adminUrl: https ? `https://${ip}` : `http://${ip}`, lastSeen:new Date().toISOString(), status:'online' };
}
async function scan(cidr, community) { const ips=range(cidr), found=[]; let index=0; const worker=async()=>{while(index<ips.length){const ip=ips[index++]; const p=await inspect(ip,community); if(p) found.push(p);}}; await Promise.all(Array.from({length:Math.min(32,ips.length)},worker)); printers = [...found, ...printers.filter(p=>!found.some(x=>x.ip===p.ip))]; save(); return found.sort((a,b)=>ipNumber(a.ip)-ipNumber(b.ip)); }
function page(res) { fs.readFile(path.join(ROOT,'public','index.html'),(e,b)=>{ if(e)return res.writeHead(500).end('Missing UI'); res.writeHead(200,{'Content-Type':'text/html; charset=utf-8'}); res.end(b); }); }
const server=http.createServer(async(req,res)=>{
  try {
    const u=new URL(req.url,`http://${req.headers.host}`);
    if(req.method==='GET' && u.pathname==='/api/printers') return json(res,200,printers);
    if(req.method==='POST' && u.pathname==='/api/scan'){const b=await body(req); return json(res,200,{ok:true,printers:await scan(b.cidr||'192.168.1.0/24',b.community||'public')});}
    if(req.method==='POST' && u.pathname==='/api/printers'){const b=await body(req); if(!b.ip || !/^\d+\.\d+\.\d+\.\d+$/.test(b.ip)) return json(res,400,{error:'IP غير صالح'}); const p={id:b.ip,ip:b.ip,brand:b.brand||'Unknown',model:b.model||'Manual device',adminUrl:b.adminUrl||`http://${b.ip}`,status:'unknown',ports:{},lastSeen:null}; printers=[p,...printers.filter(x=>x.ip!==p.ip)]; save(); return json(res,200,p);}
    if(req.method==='DELETE' && u.pathname.startsWith('/api/printers/')){const ip=decodeURIComponent(u.pathname.split('/').pop()); printers=printers.filter(p=>p.ip!==ip); save(); return json(res,200,{ok:true});}
    if(req.method==='GET' && u.pathname==='/') return page(res);
    res.writeHead(404).end('Not found');
  } catch(e) { json(res,400,{error:e.message||'حدث خطأ'}); }
});
server.listen(PORT,'0.0.0.0',()=>console.log(`Printer Control Panel: http://localhost:${PORT}`));
