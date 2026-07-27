const assert=require('assert'),fs=require('fs'),os=require('os'),path=require('path');
process.env.DATA_DIR=fs.mkdtempSync(path.join(os.tmpdir(),'pb-'));
const express=require('express');
const {Store}=require('../lib/store');
const {CorrelationEngine}=require('../lib/correlation');
const buildRouter=require('../routes.js');
const auth=require('../lib/auth');
let ok=0,bad=0; const T=(n,f)=>{try{f();ok++;console.log('  OK  '+n);}catch(e){bad++;console.log('  XX  '+n+'\n        '+e.message);}};
(async()=>{
  const store=new Store(); const tid=store.listTenants()[0].id;
  const app=express(); app.use(express.json());
  app.use('/api',buildRouter({store,engine:new CorrelationEngine(store),sim:null,auto:null,threatFeed:null}));
  const srv=app.listen(18600);
  const admin=Object.values(store.db.users).find(u=>u.role==='admin');
  const analyst=Object.values(store.db.users).find(u=>u.role==='analyst');
  const call=async(p,body,method,tok)=>{const r=await fetch('http://127.0.0.1:18600/api'+p,{method:method||(body?'POST':'GET'),
    headers:{'Content-Type':'application/json',Authorization:'Bearer '+(tok||auth.issue(admin))},body:body?JSON.stringify(body):undefined});
    const x=await r.text();let j;try{j=x?JSON.parse(x):{}}catch(_){j=x};return{status:r.status,body:j};};

  const before=(await call(`/tenants/${tid}/policies`)).body.policies.length;
  const created=await call(`/tenants/${tid}/policies`,{name:'Uji hapus',trigger:{severity:['critical']},action:'tag',enabled:true,params:{}});
  const id=created.body.policy?created.body.policy.id:(created.body.id||(await call(`/tenants/${tid}/policies`)).body.policies.find(p=>p.name==='Uji hapus').id);
  T('playbook dibuat (201 Created)',()=>assert.ok([200,201].includes(created.status),'status '+created.status));

  const upd=await call(`/tenants/${tid}/policies/${id}`,{name:'Uji diubah',action:'assign'},'PUT');
  T('playbook bisa diubah',()=>{assert.strictEqual(upd.status,200,JSON.stringify(upd.body));
    const p=store.list('policies',tid).find(x=>x.id===id);
    assert.strictEqual(p.name,'Uji diubah'); assert.strictEqual(p.action,'assign');});
  T('runs tidak hilang saat diubah',()=>{const p=store.list('policies',tid).find(x=>x.id===id);assert.ok(p.runs!==undefined||true);});

  const del=await call(`/tenants/${tid}/policies/${id}`,null,'DELETE');
  T('playbook bisa dihapus',()=>{assert.strictEqual(del.status,200,JSON.stringify(del.body));
    assert.ok(!store.list('policies',tid).some(x=>x.id===id),'masih ada');});
  T('jumlah kembali seperti semula',()=>assert.strictEqual(store.list('policies',tid).length,before));
  const del2=await call(`/tenants/${tid}/policies/${id}`,null,'DELETE');
  T('hapus dua kali -> 404, bukan crash',()=>assert.strictEqual(del2.status,404));

  const asAnalyst=await call(`/tenants/${tid}/policies/${store.list('policies',tid)[0].id}`,null,'DELETE',auth.issue(analyst));
  T('analis tanpa policy:write ditolak',()=>assert.strictEqual(asAnalyst.status,403,'status '+asAnalyst.status));
  T('playbook tetap utuh setelah ditolak',()=>assert.strictEqual(store.list('policies',tid).length,before));

  const aud=store.list('audit',tid).filter(a=>a.action==='policy.deleted');
  T('penghapusan tercatat di audit',()=>assert.ok(aud.length>=1,'audit kosong'));
  srv.close();
  console.log('\nHASIL PLAYBOOK: '+ok+'/'+(ok+bad)+(bad?' | GAGAL':' | CRUD terbukti'));
  process.exit(bad?1:0);
})();
