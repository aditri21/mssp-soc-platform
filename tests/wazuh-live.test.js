const http=require('http'),path=require('path');
// mock Wazuh indexer
const idx=http.createServer((req,res)=>{let b='';req.on('data',c=>b+=c);req.on('end',()=>{
  if(!(req.headers.authorization||'').startsWith('Basic '))return res.writeHead(401).end();
  if(req.url.includes('/_search')){res.writeHead(200,{'Content-Type':'application/json'});return res.end(JSON.stringify({hits:{total:{value:3},hits:[
    {_id:'w1',_source:{timestamp:'2026-07-17T10:00:00Z',rule:{level:12,description:'Wazuh: Multiple authentication failures then success',id:'5720',groups:['authentication_success'],mitre:{id:['T1110'],tactic:['Credential Access']}},agent:{name:'ubuntu-web-01',ip:'10.0.0.5'},data:{srcip:'45.9.148.12',dstuser:'root'}}},
    {_id:'w2',_source:{timestamp:'2026-07-17T10:01:00Z',rule:{level:7,description:'Wazuh: File integrity change /etc/passwd',id:'550',groups:['syscheck']},agent:{name:'db-server'}}},
    {_id:'w3',_source:{timestamp:'2026-07-17T10:02:00Z',rule:{level:13,description:'Wazuh: Rootkit detected',id:'510',groups:['rootcheck'],mitre:{id:['T1014']}},agent:{name:'db-server'}}}
  ]}}));}
  res.writeHead(404).end();
});});
idx.listen(9209,'127.0.0.1');
(async()=>{
  process.env.PORT='8950'; process.env.SIMULATOR_ENABLED='false';
  const { server }=require(path.resolve('server.js'));
  await new Promise(r=>setTimeout(r,2500));
  const base='http://localhost:8950';
  const call=(p,o={})=>fetch(base+p,{...o,headers:{'Content-Type':'application/json',...(o.headers||{})}}).then(async r=>({s:r.status,j:await r.json().catch(()=>null)}));
  const {j:login}=await call('/api/auth/login',{method:'POST',body:JSON.stringify({email:'admin@mssp.local',password:'ChangeMe!2026'})});
  const H={Authorization:'Bearer '+login.token};
  const {j:tl}=await call('/api/tenants',{headers:H}); const tid=tl.tenants[0].id;

  // configure Wazuh
  await call('/api/tenants/'+tid,{method:'PUT',headers:H,body:JSON.stringify({connectorType:'wazuh',wazuh:{indexerUrl:'http://127.0.0.1:9209',indexerUser:'admin',indexerPass:'SecretPass',alertIndex:'wazuh-alerts-*',insecureTls:true}})});
  const {j:test}=await call('/api/tenants/'+tid+'/test-connection',{method:'POST',headers:H,body:JSON.stringify({connectorType:'wazuh',config:{indexerUrl:'http://127.0.0.1:9209',indexerUser:'admin',indexerPass:'SecretPass'}})});
  console.log('TEST:',JSON.stringify({connected:test.connected,type:test.connectorType,alerts:test.openAlerts,diag:test.diagnostics.map(d=>d.ok?'✓':'✕').join('')}));
  const {j:sync}=await call('/api/tenants/'+tid+'/sync',{method:'POST',headers:H});
  console.log('SYNC:',JSON.stringify(sync));
  const {j:al}=await call('/api/tenants/'+tid+'/alerts',{headers:H});
  const wz=al.alerts.filter(a=>/Wazuh:/.test(a.name));
  console.log('alerts from Wazuh:',wz.length,'| sample:',wz[0]&&wz[0].name,'|',wz[0]&&wz[0].severity,'|',wz[0]&&wz[0].technique);
  const {j:dt}=await call('/api/tenants',{headers:H});
  console.log('liveMode:',dt.tenants[0].liveMode,'| type:',dt.tenants[0].connectorType,'| indexerPass masked:',dt.tenants[0].wazuh.indexerPass);
  idx.close();server.close();
  const pass=test.connected&&test.connectorType==='wazuh'&&sync.synced===3&&wz.length===3&&dt.tenants[0].liveMode===true&&dt.tenants[0].connectorType==='wazuh'&&dt.tenants[0].wazuh.indexerPass==='••••••';
  console.log(pass?'\n✅ WAZUH LIVE INTEGRATION WORKS END-TO-END':'\n❌ FAIL');
  process.exit(pass?0:1);
})();
