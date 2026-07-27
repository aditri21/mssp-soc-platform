const { JSDOM } = require('jsdom');
const fs = require('fs'), path = require('path');
(async () => {
  process.env.PORT='8951'; process.env.SIMULATOR_ENABLED='false';
  const { server } = require(path.resolve(__dirname,'..','server.js'));
  await new Promise(r=>setTimeout(r,2800));
  const html=fs.readFileSync(path.resolve(__dirname,'..','public','index.html'),'utf8');
  const errors=[];
  const dom=new JSDOM(html,{runScripts:'dangerously',pretendToBeVisual:true,url:'http://localhost:8951/',
    beforeParse(w){ w.Chart=class{constructor(){this.data={labels:[],datasets:[{data:[0]}]};}update(){}destroy(){}resize(){}};w.Chart.defaults={color:'',font:{}};
      w.WebSocket=class{constructor(){this.readyState=1;setTimeout(()=>this.onopen&&this.onopen(),0);}send(){}close(){}};w.WebSocket.OPEN=1;
      w.HTMLCanvasElement.prototype.getContext=()=>({}); w.matchMedia=()=>({matches:false});
      w.fetch=(u,o)=>fetch('http://localhost:8951'+u,o).then(r=>({status:r.status,ok:r.ok,text:()=>r.text(),json:()=>r.json()}));
      w.addEventListener('error',e=>errors.push((e.error&&e.error.message)||e.message));
    }});
  const w=dom.window;
  await new Promise(r=>setTimeout(r,400));
  await w.eval('doLogin("admin@mssp.local","ChangeMe!2026")');
  await new Promise(r=>setTimeout(r,700));
  const tid=await w.eval('api("/tenants").then(r=>r.tenants[0].id)');
  await w.eval(`configTenant(${JSON.stringify(tid)})`); await new Promise(r=>setTimeout(r,400));

  const types=[...w.document.querySelectorAll('#connType button')].map(b=>b.dataset.t);
  const utmVisible=w.document.getElementById('cardUtm').style.display!=='none';
  // switch to Wazuh
  w.eval('document.querySelector(\'#connType button[data-t="wazuh"]\').click()'); await new Promise(r=>setTimeout(r,80));
  const wzShown=w.document.getElementById('cardWazuh').style.display!=='none' && w.document.getElementById('cardUtm').style.display==='none';
  const wzFields=['wzIdxUrl','wzIdxUser','wzIdxPass','wzApiUrl','wzApiUser','wzApiPass','wzApiToken','wzIndex','wzTls'].every(i=>!!w.document.getElementById(i));
  // switch to ELK
  w.eval('document.querySelector(\'#connType button[data-t="elk"]\').click()'); await new Promise(r=>setTimeout(r,80));
  const elkShown=w.document.getElementById('cardElk').style.display!=='none';
  const elkFields=['elkUrl','elkUser','elkPass','elkIndex','elkTime','elkTls'].every(i=>!!w.document.getElementById(i));
  // ELK auth switch to apikey
  w.eval('document.querySelector(\'#elkAuthSeg button[data-a="apikey"]\').click()'); await new Promise(r=>setTimeout(r,60));
  const apikeyShown=w.document.getElementById('elkApikey').style.display!=='none' && !!w.document.getElementById('elkKey');

  console.log('connector types:',JSON.stringify(types));
  console.log('utm default visible:',utmVisible,'| wazuh switch+fields:',wzShown&&wzFields,'| elk switch+fields:',elkShown&&elkFields,'| elk apikey:',apikeyShown);
  console.log('RUNTIME ERRORS:',errors.length); errors.slice(0,5).forEach(e=>console.log('  •',e));
  server.close();
  const pass = types.join()==='utmstack,wazuh,elk' && utmVisible && wzShown && wzFields && elkShown && elkFields && apikeyShown && errors.length===0;
  console.log(pass?'\n✅ CONNECTOR SELECTOR + WAZUH/ELK FIELDS OK':'\n❌ FAIL');
  process.exit(pass?0:1);
})();
