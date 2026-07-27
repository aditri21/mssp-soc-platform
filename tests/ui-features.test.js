const { JSDOM } = require('jsdom');
const fs = require('fs'), path = require('path');
(async () => {
  process.env.PORT = '8921';
  const { server } = require(path.resolve(__dirname,'..','server.js'));
  await new Promise(r => setTimeout(r, 3500));
  const html = fs.readFileSync(path.resolve(__dirname,'..','public','index.html'), 'utf8');
  const errors = [];
  const dom = new JSDOM(html, { runScripts:'dangerously', pretendToBeVisual:true, url:'http://localhost:8921/',
    beforeParse(w){
      w.Chart=class{constructor(){this.data={labels:[],datasets:[{data:[0,0,0]},{data:[0,0,0]}]};}update(){}destroy(){}resize(){}};
      w.Chart.defaults={color:'',font:{}};
      w.WebSocket=class{constructor(){this.readyState=1;setTimeout(()=>this.onopen&&this.onopen(),0);}send(){}close(){}};
      w.WebSocket.OPEN=1; w.HTMLCanvasElement.prototype.getContext=()=>({});
      w.fetch=(u,o)=>fetch('http://localhost:8921'+u,o).then(r=>({status:r.status,ok:r.ok,text:()=>r.text(),json:()=>r.json()}));
      w.addEventListener('error',e=>errors.push((e.error&&e.error.message)||e.message));
    }});
  const w=dom.window;
  await new Promise(r=>setTimeout(r,400));
  await w.eval('doLogin("admin@mssp.local","ChangeMe!2026")');
  await new Promise(r=>setTimeout(r,700));

  // ---- all views render ----
  const views=w.eval('Object.keys(VIEWS)'); let bad=0;
  for(const v of views){ try{ await w.eval(`go(${JSON.stringify(v)})`); await new Promise(r=>setTimeout(r,180));
    const k=w.document.getElementById('view-root').querySelectorAll('*').length; if(k<5){bad++;console.log('  THIN',v);} }catch(e){bad++;errors.push(v+': '+e.message);} }
  console.log('views rendered OK:', views.length-bad+'/'+views.length);

  // ---- collapsible sidebar ----
  const app=w.document.getElementById('app');
  const beforeCols=w.getComputedStyle(app).gridTemplateColumns;
  w.eval('toggleSidebar()'); await new Promise(r=>setTimeout(r,50));
  const collapsed=app.classList.contains('collapsed');
  const persisted=w.localStorage.getItem('sidebar');
  w.eval('toggleSidebar()'); await new Promise(r=>setTimeout(r,50));
  const restored=!app.classList.contains('collapsed');
  console.log('sidebar toggle · collapse:',collapsed,'· persisted:',persisted,'· restore:',restored,'· hamburger:',!!w.document.getElementById('btn-collapse'));

  // ---- tenant config modal auth selector ----
  await w.eval('go("tenants")'); await new Promise(r=>setTimeout(r,250));
  const tid = await w.eval('api("/tenants").then(r=>r.tenants[0].id)');
  await w.eval(`configTenant(${JSON.stringify(tid)})`); await new Promise(r=>setTimeout(r,400));
  const seg = w.document.getElementById('cfAuth');
  const modes = seg ? [...seg.querySelectorAll('button')].map(b=>b.dataset.m) : [];
  const loginFields = !!w.document.getElementById('cfUser') && !!w.document.getElementById('cfPass');
  const internalField = !!w.document.getElementById('cfInternal');
  // switch to internal mode and confirm visibility toggles
  w.eval('document.querySelector(\'#cfAuth button[data-m="internal"]\').click()'); await new Promise(r=>setTimeout(r,50));
  const loginHidden = w.document.getElementById('cfAuthLogin').style.display==='none';
  const internalShown = w.document.getElementById('cfAuthInternal').style.display==='block';
  console.log('auth selector · modes:',JSON.stringify(modes),'· login fields:',loginFields,'· internal field:',internalField);
  console.log('mode switch · login hidden:',loginHidden,'· internal shown:',internalShown);

  console.log('\nRUNTIME ERRORS:',errors.length); errors.slice(0,6).forEach(e=>console.log('  •',e));
  server.close();
  const pass = bad===0 && collapsed && restored && modes.join()==='login,internal,apikey' && loginFields && internalField && loginHidden && internalShown && errors.length===0;
  console.log(pass?'\n✅ AUTH SELECTOR + COLLAPSIBLE SIDEBAR OK':'\n❌ FAIL');
  process.exit(pass?0:1);
})();
