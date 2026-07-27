const { JSDOM } = require('jsdom');
const fs = require('fs'), path = require('path');
(async () => {
  process.env.PORT = '8941';
  const { server } = require(path.resolve(__dirname,'..','server.js'));
  await new Promise(r => setTimeout(r, 3500));
  const html = fs.readFileSync(path.resolve(__dirname,'..','public','index.html'), 'utf8');
  const errors = [];
  const dom = new JSDOM(html, { runScripts:'dangerously', pretendToBeVisual:true, url:'http://localhost:8941/',
    beforeParse(w){
      w.Chart=class{constructor(){this.data={labels:[],datasets:[{data:[0]}]};}update(){}destroy(){}resize(){}};
      w.Chart.defaults={color:'',font:{}};
      w.WebSocket=class{constructor(){this.readyState=1;setTimeout(()=>this.onopen&&this.onopen(),0);}send(){}close(){}};
      w.WebSocket.OPEN=1; w.HTMLCanvasElement.prototype.getContext=()=>({});
      w.fetch=(u,o)=>fetch('http://localhost:8941'+u,o).then(r=>({status:r.status,ok:r.ok,text:()=>r.text(),json:()=>r.json()}));
      w.addEventListener('error',e=>errors.push((e.error&&e.error.message)||e.message));
    }});
  const w=dom.window;
  await new Promise(r=>setTimeout(r,400));
  await w.eval('doLogin("admin@mssp.local","ChangeMe!2026")');
  await new Promise(r=>setTimeout(r,700));

  await w.eval('go("settings")'); await new Promise(r=>setTimeout(r,400));
  const hasToggle=!!w.document.getElementById('simToggle');
  const hasBrand=!!w.document.getElementById('brApp')&&!!w.document.getElementById('brFile')&&!!w.document.getElementById('brSave');
  const toggleLabel=w.document.getElementById('simToggle')?.textContent.trim();
  console.log('Settings admin cards · simToggle:',hasToggle,'('+toggleLabel+') · branding inputs:',hasBrand);

  // toggle simulator OFF
  w.document.getElementById('simToggle').click(); await new Promise(r=>setTimeout(r,500));
  const cfg1=await w.eval('api("/system/config")');
  console.log('after toggle -> running:',cfg1.simulator.running,'persisted:',cfg1.simulator.persisted);

  // save branding (app name + tagline)
  await w.eval('go("settings")'); await new Promise(r=>setTimeout(r,300));
  w.document.getElementById('brApp').value='Jarvis SOC';
  w.document.getElementById('brTag').value='Integrasi Solusi Keamanan';
  w.document.getElementById('brSave').click(); await new Promise(r=>setTimeout(r,500));
  const sideName=w.document.querySelector('#sidebar .js-appname')?.textContent;
  const loginName=w.document.querySelector('#login .js-appname')?.textContent;
  const title=w.document.title;
  console.log('branding applied · sidebar:',JSON.stringify(sideName),'· login:',JSON.stringify(loginName),'· title:',JSON.stringify(title));

  // verify persistence via public endpoint
  const pub=await w.eval('fetch("/api/system/branding").then(r=>r.json())');
  console.log('public branding persisted · appName:',pub.appName,'· tagline:',pub.tagline);

  console.log('\nRUNTIME ERRORS:',errors.length); errors.slice(0,5).forEach(e=>console.log('  •',e));
  server.close();
  const pass = hasToggle && hasBrand && cfg1.simulator.running===false && cfg1.simulator.persisted===false
    && sideName==='Jarvis SOC' && loginName==='Jarvis SOC' && /Jarvis SOC/.test(title) && pub.appName==='Jarvis SOC' && errors.length===0;
  console.log(pass?'\n✅ SIMULATOR TOGGLE + BRANDING WORK':'\n❌ FAIL');
  process.exit(pass?0:1);
})();
