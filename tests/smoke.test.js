const { JSDOM } = require('jsdom');
const fs = require('fs'), path = require('path');
(async () => {
  process.env.PORT = '8902';
  const { server } = require(path.resolve(__dirname,'..','server.js'));
  await new Promise(r => setTimeout(r, 3500));
  const html = fs.readFileSync(path.resolve(__dirname,'..','public','index.html'), 'utf8');
  const errors = [];
  const dom = new JSDOM(html, {
    runScripts: 'dangerously', pretendToBeVisual: true, url: 'http://localhost:8902/',
    beforeParse(w) {
      w.Chart = class { constructor(){ this.data={labels:[],datasets:[{data:[0,0,0]},{data:[0,0,0]}]}; } update(){} destroy(){} };
      w.Chart.defaults = { color:'', font:{} };
      w.WebSocket = class { constructor(){ this.readyState=1; this.OPEN=1; setTimeout(()=>this.onopen&&this.onopen(),0);} send(){} close(){} };
      w.WebSocket.OPEN = 1;
      w.HTMLCanvasElement.prototype.getContext = () => ({ canvas:{} });
      w.fetch = (url, opts) => fetch('http://localhost:8902' + url, opts).then(r => ({
        status:r.status, ok:r.ok, text:()=>r.text(), json:()=>r.json() }));
      w.addEventListener('error', e => errors.push((e.error&&e.error.message)||e.message));
    }
  });
  const w = dom.window;
  await new Promise(r => setTimeout(r, 500)); // restore-session IIFE runs (logs out, no token)

  // login as manager
  await w.eval('doLogin("manager@mssp.local","Manager!2026")');
  await new Promise(r => setTimeout(r, 800));
  const loggedIn = !w.document.getElementById('app').classList.contains('hidden');
  const navItems = w.document.querySelectorAll('.nav-item').length;
  console.log('LOGIN ok:', loggedIn, '| nav items:', navItems);

  const views = w.eval('Object.keys(VIEWS)');
  const results = {};
  for (const v of views) {
    try {
      await w.eval(`go(${JSON.stringify(v)})`);
      await new Promise(r => setTimeout(r, 300));
      const root = w.document.getElementById('view-root');
      const kids = root ? root.querySelectorAll('*').length : 0;
      const errBox = root && /Loading…|null|undefined NaN/.test(root.textContent) && kids<5;
      results[v] = kids > 4 ? ('OK ('+kids+' nodes)') : ('THIN ('+kids+')');
    } catch(e){ results[v] = 'ERR '+e.message; errors.push(v+': '+e.message); }
  }
  console.log('\nVIEW RENDER:');
  for (const [k,val] of Object.entries(results)) console.log('  '+k.padEnd(15)+val);

  // exercise an incident modal + AI analyze + report (deep path)
  try {
    const inc = await w.eval('api("/tenants/"+S.tenant.id+"/incidents").then(r=>r.incidents[0]&&r.incidents[0].id)');
    if (inc) {
      await w.eval(`openIncident(${JSON.stringify(inc)})`); await new Promise(r=>setTimeout(r,400));
      const modal = w.document.querySelector('.modal'); 
      console.log('\nINCIDENT MODAL:', modal ? 'rendered ('+modal.querySelectorAll('*').length+' nodes, chain nodes='+w.document.querySelectorAll('.chain-node').length+')' : 'MISSING');
      await w.eval('document.getElementById("aiBtn").click()'); await new Promise(r=>setTimeout(r,500));
      console.log('AI PANEL after analyze:', w.document.getElementById('aiPanel').textContent.includes('AI Analysis') ? 'populated' : 'empty');
    }
  } catch(e){ errors.push('deep: '+e.message); }

  console.log('\nRUNTIME ERRORS:', errors.length);
  [...new Set(errors)].slice(0,10).forEach(e=>console.log('  • '+e));
  server.close();
  process.exit(errors.length ? 2 : 0);
})();
