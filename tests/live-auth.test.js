const http = require('http'), path = require('path');
// ---- mock UTMStack (JHipster) on :10001 ----
const b64 = o => Buffer.from(JSON.stringify(o)).toString('base64url');
const jwt = `${b64({alg:'HS256'})}.${b64({sub:'admin',exp:Math.floor(Date.now()/1000)+3600})}.s`;
let logins=0;
const utm = http.createServer((req,res)=>{ let b='';req.on('data',c=>b+=c);req.on('end',()=>{
  if(req.url==='/api/authenticate'){logins++;const j=JSON.parse(b||'{}');
    if(j.username==='admin'&&j.password==='S0c!Pass') return res.writeHead(200,{'Content-Type':'application/json'}).end(JSON.stringify({id_token:jwt}));
    return res.writeHead(401).end('bad creds');}
  const auth=req.headers['authorization'];
  if(!auth||!auth.startsWith('Bearer ')) return res.writeHead(401).end('no bearer');
  if(req.url==='/api/utm-alerts/count-open-alerts') return res.writeHead(200).end('3');
  if(req.url.startsWith('/api/elasticsearch/search')){res.writeHead(200,{'X-Total-Count':'3','Content-Type':'application/json'});
    return res.end(JSON.stringify([
      {_id:'u1',_source:{id:'u1',name:'UTMStack: SSH brute force',severity:3,status:2,tactic:'TA0006',technique:'T1110','host.name':'vpn-gw-02','source.ip':'45.9.148.12'}},
      {_id:'u2',_source:{id:'u2',name:'UTMStack: Suspicious sudo',severity:2,status:2,tactic:'TA0004','host.name':'srv-app-07','user.name':'root'}},
      {_id:'u3',_source:{id:'u3',name:'UTMStack: Malware detected',severity:4,status:2,tactic:'TA0002',technique:'T1059','host.name':'WIN-DC01'}}]));}
  res.writeHead(404).end();
});});
utm.listen(10001);

(async()=>{
  process.env.PORT='8920'; process.env.SIMULATOR_ENABLED='false';
  const { server } = require(path.resolve('server.js'));
  await new Promise(r=>setTimeout(r,2500));
  const base='http://localhost:8920';
  const call=(p,o={})=>fetch(base+p,{...o,headers:{'Content-Type':'application/json',...(o.headers||{})}}).then(async r=>({s:r.status,j:await r.json().catch(()=>null)}));
  const {j:login}=await call('/api/auth/login',{method:'POST',body:JSON.stringify({email:'admin@mssp.local',password:'ChangeMe!2026'})});
  const H={Authorization:'Bearer '+login.token};
  const {j:tl}=await call('/api/tenants',{headers:H}); const tid=tl.tenants[0].id;
  console.log('tenant:',tl.tenants[0].name,'| liveMode before:',tl.tenants[0].liveMode);

  // configure LOGIN (username/password) auth pointing at mock UTMStack
  await call('/api/tenants/'+tid,{method:'PUT',headers:H,body:JSON.stringify({utmstack:{baseUrl:'http://127.0.0.1:10001',authMode:'login',username:'admin',password:'S0c!Pass'}})});

  const {j:test}=await call('/api/tenants/'+tid+'/test-connection',{method:'POST',headers:H,body:JSON.stringify({utmstack:{baseUrl:'http://127.0.0.1:10001',authMode:'login',username:'admin',password:'S0c!Pass'}})});
  console.log('TEST-CONNECTION:',JSON.stringify(test));

  const {j:sync}=await call('/api/tenants/'+tid+'/sync',{method:'POST',headers:H});
  console.log('SYNC:',JSON.stringify(sync));

  const {j:al}=await call('/api/tenants/'+tid+'/alerts',{headers:H});
  const fromUtm=al.alerts.filter(a=>/UTMStack:/.test(a.name));
  console.log('alerts pulled from UTMStack:',fromUtm.length,'| sample:',fromUtm[0]&&fromUtm[0].name);

  const {j:dt}=await call('/api/tenants',{headers:H});
  console.log('liveMode after:',dt.tenants[0].liveMode,'| masked pass:',dt.tenants[0].utmstack.password);

  utm.close(); server.close();
  const pass = test.connected && test.authMode==='login' && sync.synced===3 && fromUtm.length===3 && dt.tenants[0].liveMode===true && dt.tenants[0].utmstack.password==='••••••' && logins>=1;
  console.log(pass?'\n✅ USERNAME/PASSWORD LIVE INTEGRATION WORKS END-TO-END':'\n❌ FAIL');
  process.exit(pass?0:1);
})();
