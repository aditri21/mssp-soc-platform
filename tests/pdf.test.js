const { JSDOM } = require('jsdom');
const fs = require('fs'), path = require('path');
(async () => {
  process.env.PORT = '8912';
  const { server } = require(path.resolve(__dirname,'..','server.js'));
  await new Promise(r => setTimeout(r, 3500));
  const html = fs.readFileSync(path.resolve(__dirname,'..','public','index.html'), 'utf8');
  const errors = [];
  let lastPdfBytes = 0;
  const dom = new JSDOM(html, { runScripts:'dangerously', pretendToBeVisual:true, url:'http://localhost:8912/',
    beforeParse(w){
      w.Chart=class{constructor(){this.data={labels:[],datasets:[{data:[0,0,0]},{data:[0,0,0]}]};}update(){}destroy(){}};
      w.Chart.defaults={color:'',font:{}};
      w.WebSocket=class{constructor(){this.readyState=1;setTimeout(()=>this.onopen&&this.onopen(),0);}send(){}close(){}};
      w.WebSocket.OPEN=1; w.HTMLCanvasElement.prototype.getContext=()=>({});
      w.URL.createObjectURL=()=>'blob:x'; w.URL.revokeObjectURL=()=>{};
      w.fetch=(url,opts)=>fetch('http://localhost:8912'+url,opts).then(async r=>{
        const isPdf=(r.headers.get('content-type')||'').includes('pdf');
        if(isPdf){const ab=await r.arrayBuffer(); lastPdfBytes=ab.byteLength; return {ok:r.ok,status:r.status,blob:()=>Promise.resolve({size:ab.byteLength}),headers:r.headers};}
        const t=await r.text(); return {ok:r.ok,status:r.status,text:()=>Promise.resolve(t),json:()=>Promise.resolve(JSON.parse(t))};
      });
      w.addEventListener('error',e=>errors.push((e.error&&e.error.message)||e.message));
    }});
  const w=dom.window;
  await new Promise(r=>setTimeout(r,400));
  await w.eval('doLogin("manager@mssp.local","Manager!2026")');
  await new Promise(r=>setTimeout(r,700));
  const incId = await w.eval('api("/tenants/"+S.tenant.id+"/incidents").then(r=>r.incidents[0]&&r.incidents[0].id)');
  console.log('incident:', incId);
  // generate report modal
  await w.eval(`generateReport(${JSON.stringify(incId)})`);
  await new Promise(r=>setTimeout(r,600));
  const hasPdfBtn = !!w.document.getElementById('repPdf');
  const hasAttach = !!w.document.getElementById('repAttach');
  const hasFrame  = !!w.document.getElementById('repFrame');
  console.log('report modal · Download PDF btn:', hasPdfBtn, '· attach checkbox:', hasAttach, '· preview iframe:', hasFrame);
  // trigger PDF download path
  await w.eval(`downloadPdf(${JSON.stringify(incId)},'x')`);
  await new Promise(r=>setTimeout(r,500));
  console.log('PDF fetched via UI · bytes:', lastPdfBytes, '· valid size:', lastPdfBytes>1000);
  console.log('RUNTIME ERRORS:', errors.length); errors.slice(0,6).forEach(e=>console.log('  •',e));
  server.close();
  process.exit((hasPdfBtn && hasAttach && hasFrame && lastPdfBytes>1000 && errors.length===0)?0:2);
})();
