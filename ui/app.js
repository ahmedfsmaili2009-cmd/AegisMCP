'use strict';
const data=JSON.parse(document.getElementById('data').textContent);
const $=id=>document.getElementById(id);
const meta=data.meta||{};
const workflow=meta.workflow||'reference';
const isRef=workflow==='reference',isDemo=workflow==='demo',isCustom=workflow==='custom_labelled';
let tab=0,eid=null,v='original',m='RF';
const names=['LR','RF','MLP'],views=['original','masked'];
const caps=[...new Set((data.rows||[]).map(r=>r.capture))].sort((a,b)=>b-a);
if(!caps.length)caps.push(44);
let c=caps.includes(44)?44:caps[0];
const rawBudgets=(meta.settings&&Array.isArray(meta.settings.budgets))?meta.settings.budgets:[...new Set((data.rows||[]).map(r=>r.budget))];
const budgets=rawBudgets.filter(b=>(data.rows||[]).some(r=>r.budget===b));
if(!budgets.length&&rawBudgets.length)budgets.push(...rawBudgets);
let k=budgets.includes(20)?20:(budgets[0]||20);
const decisions=new Map();
const title=id=>({LR:'Logistic regression',RF:'Random forest',MLP:'Neural network'})[id];
const mode=id=>id==='original'?'Original':'Bytes masked';
const numeric=(n,p=1)=>n==null||Number.isNaN(Number(n))?'--':Number(n).toFixed(p);
const pct=n=>n==null||Number.isNaN(Number(n))?'--':numeric(n*100)+'%';
const sign=n=>n==null?'--':(n>0?'+':'')+n;
const safe=v=>String(v??'').replace(/[&<>"']/g,x=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[x]));
const bdi=x=>'<span>'+x+'</span>';
function button(action,value,label,chosen,cls=''){
 return '<button type="button" data-action="'+action+'" data-value="'+value+'" '+(chosen===null?'':'aria-pressed="'+chosen+'"')+' class="'+cls+'">'+label+'</button>';
}
function group(label,id,opts,cur,show=x=>x){
 if(opts.length<=1&&id==='c')return '';
 return '<div class="group"><span>'+label+'</span><div class="seg" role="group" aria-label="'+label+'">'+opts.map(x=>button(id,x,show(x),cur===x)).join('')+'</div></div>';
}
function card(x){return '<section class="card">'+x+'</section>'}
function note(x){return '<div class="note">'+x+'</div>'}
function table(head,rows,idx=-1){return '<table><thead><tr>'+head.map(x=>'<th scope="col">'+x+'</th>').join('')+'</tr></thead><tbody>'+rows.map((r,i)=>'<tr class="'+(i===idx?'current':'')+'">'+r.map(x=>'<td>'+x+'</td>').join('')+'</tr>').join('')+'</tbody></table>'}
const row=(model=m,variant=v,budget=k)=>((data.rows||[]).find(r=>r.capture===c&&r.model===model&&r.budget===budget&&r.variant===variant))||{capture:c,model,variant,budget,N:0,P:0,K:0,H:0,tp:0,fp:0,tn:0,fn:0,capacity:0,ranking:0,tie_low:0,tie_high:0,precision:null,recall:null,f1:null,auc:null,expected:null,delta_hits:null};
function kpis(arr){return '<div class="kpis">'+arr.map(([a,b,d])=>'<div class="kpi"><span class="label">'+a+'</span><b>'+bdi(b)+'</b><small>'+d+'</small></div>').join('')+'</div>'}
function renderUnitsBar(parts){
 const total=parts.reduce((s,[n])=>s+Math.max(0,Number(n)||0),0);
 if(total===0)return '<div class="units" aria-hidden="true"></div>';
 if(total<=200){
  return '<div class="units" aria-hidden="true">'+parts.map(([n,cls])=>('<span class="unit '+cls+'"></span>').repeat(Math.max(0,Number(n)||0))).join('')+'</div>';
 }
 const summaryLabel=parts.map(([n,,lbl])=>lbl+' '+n).join(', ');
 return '<div class="units" role="img" aria-label="'+safe(summaryLabel)+'" style="display:flex;gap:3px;height:18px">'+
  parts.filter(([n])=>n>0).map(([n,cls,lbl])=>'<span class="unit '+cls+'" title="'+safe(lbl+': '+n)+'" style="flex:'+n+' 0 2px;height:18px;width:auto"></span>').join('')+'</div>';
}
function isSingleFileSplit(modeKey){
 return modeKey==='stratified_70_30_single_file'||modeKey==='stratified_single_file';
}
function summary(){
 const r=row(),found='Detected',cap='Capacity',loss='Ranking';
 const hVal=r.H??0,pVal=r.P??0,kVal=r.K??0;
 const capVal=r.capacity??Math.max(pVal-kVal,0),rankVal=r.ranking??Math.max(Math.min(pVal,kVal)-hVal,0);
 const parts=[[hVal,'found',found],[capVal,'limit',cap],[rankVal,'loss',loss]];
 const labels=parts.map(([n,cls,label])=>'<span><i class="dot '+cls+'"></i>'+label+' <b>'+n+'</b></span>').join('');
 const strips=renderUnitsBar(parts);
 const hero='<section class="hero"><div class="row"><h2>Malicious flows in your queue</h2><span class="tag">'+m+' - '+title(m)+'</span></div>'+
 '<div class="row"><div class="numeral">'+(r.H==null?'--':r.H)+' <em>/ '+(r.P==null?'--':r.P)+'</em></div><div><span class="muted">Recall</span><b class="big">'+bdi(pct(r.recall))+'</b></div></div>'+
 strips+'<div class="legend">'+labels+'</div><p>'+
 'Each segment represents a malicious flow (proportional bars above 200). With '+kVal+' effective review seats (requested K='+k+'), even perfect ranking can catch at most '+Math.min(pVal,kVal)+'.</p></section>';
 const choice=card('<div class="row"><h2>Compare models</h2><small>Select for details</small></div>'+
 names.map(id=>{const q=row(id);return button('m',id,'<span class="row"><span>'+title(id)+' <small>'+id+'</small></span><strong>'+bdi((q.H==null?'--':q.H)+' / '+(q.P==null?'--':q.P))+'</strong></span><span class="bar"><i style="width:'+(q.recall==null?'0%':pct(q.recall))+'"></i></span>',m===id,'choice')}).join('')+
 '<p class="muted">Uniform selection expectation = '+numeric(r.expected,2)+' | Tie range '+bdi((r.tie_low??'--')+' - '+(r.tie_high??'--'))+'</p>');
 const detail=table(['Budget K','Effective K','Hits',cap,loss,'Precision','Recall'],budgets.map(b=>{const q=row(m,v,b);return [b,q.K??'--',q.H??'--',q.capacity??'--',q.ranking??'--',pct(q.precision),pct(q.recall)]}),budgets.indexOf(k));
 const curIdx=budgets.indexOf(k);
 const nextK=(curIdx>=0&&curIdx+1<budgets.length)?budgets[curIdx+1]:null;
 const nextRow=nextK!=null?row(m,v,nextK):null;
 const dH=(nextRow&&r.H!=null&&nextRow.H!=null)?(nextRow.H-r.H):null;
 const dFP=(nextRow&&r.fp!=null&&nextRow.fp!=null)?(nextRow.fp-r.fp):null;
 const marginalTxt=(nextK!=null&&dH!=null&&dFP!=null)?
  'Increasing budget K from '+k+' to '+nextK+' adds '+dH+' positives and '+dFP+' benign reviews (FP).':'';
 const takeaway='Takeaway: At review budget K='+kVal+(kVal!==k?' (requested '+k+')':'')+' (seat count, not elapsed time), '+m+' caught '+hVal+' of '+pVal+' positives ('+capVal+' capacity misses, '+rankVal+' ranking misses). '+marginalTxt;
 const ovObj=(meta.overlap&&meta.overlap[c])?meta.overlap[c]:null;
 const ov=ovObj?ovObj.rate:null;
 const ovDenom=(ovObj&&ovObj.exact_rows!=null&&r.N)?(ovObj.exact_rows+' / '+r.N):null;
 const splitMode=meta.split_mode||(isCustom?'custom_split':'capture_split');
 const detCols=(meta.detected_group_cols&&meta.detected_group_cols.length)?meta.detected_group_cols.join(', '):'none';
 const appCol=meta.applied_group_col||'none';
 const gov=meta.group_overlap||null;
 const grpTxt=(isCustom&&(detCols!=='none'||appCol!=='none'||gov))?
  ' Detected group cols: '+safe(detCols)+'. Applied group col: '+safe(appCol)+'. Group overlap: '+safe(gov?(gov.status+(gov.shared_groups!=null?' ('+gov.shared_groups+'/'+gov.total_groups+')':'')):'unknown')+'.':'';
 const splitSize=(meta.train_n!=null||meta.test_n!=null)?
  ' Train N='+safe(meta.train_n??'--')+(meta.train_p!=null?' (P='+safe(meta.train_p)+')':'')+' | Test N='+safe(meta.test_n??'--')+(meta.test_p!=null?' (P='+safe(meta.test_p)+')':''):'';
 const splitNote=(isCustom&&isSingleFileSplit(splitMode))?
  'Split note: '+safe(splitMode)+' (single-file stratified row split) does not establish session or family independence.'+splitSize+grpTxt+' Exact 8-feature pattern overlap: '+pct(ov)+(ovDenom?' ('+ovDenom+')':'')+'. Zero exact matches alone cannot establish independence. Flows are not incidents.':
  (isCustom?'Split note: '+safe(splitMode)+'.'+splitSize+grpTxt+(ov==null?'':' Exact 8-feature pattern overlap: '+pct(ov)+(ovDenom?' ('+ovDenom+')':'')+'.')+' Zero exact matches alone cannot establish independence. Flows are not incidents.':
  (ov==null?'':'Exact 8-feature pattern overlap vs. training: '+pct(ov)+(ovDenom?' ('+ovDenom+' test rows)':'')+'. Zero exact matches alone cannot establish independence. Splitting by capture does not establish family independence. Flows are not incidents.'));
 return '<div class="grid">'+hero+choice+'</div>'+note(takeaway)+kpis([
 ['Precision',pct(r.precision),'Positives per reviewed flow'],
 ['Misses',r.fn??'--','Capacity + ranking'],
 ['False positives',r.fp??'--','Benign flows selected'],
 ['F1',numeric(r.f1,3),'Harmonic mean']])+
 '<div class="actions">'+button('tab',1,'Open guided practice review',null,'primary')+button('tab',2,'Test missing bytes',null)+'</div>'+
 card('<h2>What if review budget K changes?</h2>'+detail+'<details><summary>How to read these numbers</summary><p>Review budget K is the number of reviewed seats, not elapsed time. Recall is the detected share of all positives. Capacity misses are unavoidable even with perfect ordering. Ranking misses measure the gap to that ceiling. Tie bounds show possible hits when equal scores at the cutoff are reordered. Random selection is a uniform arithmetic expectation.</p></details>')+
 (splitNote?note(splitNote):'');
}
const demo=[
 {id:'DEMO-A',fields:{proto:'tcp',service:'http',duration:0.24,orig_bytes:330,resp_bytes:null,orig_pkts:6,resp_pkts:2,conn_state:'S0'},ranks:{LR:1,RF:2,MLP:1}},
 {id:'DEMO-B',fields:{proto:'udp',service:'dns',duration:0.08,orig_bytes:45,resp_bytes:92,orig_pkts:1,resp_pkts:1,conn_state:'SF'},ranks:{LR:2,RF:1,MLP:2}}];
const answerKey=()=>data.public?eid:c+'/'+v+'/'+eid;
const options=()=>['Review','Low priority','Insufficient evidence'];
function queue(){
 if(data.public)return demo;
 const pool=(data.evidence&&data.evidence[c+'/'+v])||[];
 if(!pool.length)return demo;
 const list=pool.filter(x=>x.ranks[m]<=k+10).sort((a,b)=>a.ranks[m]-b.ranks[m]);
 const ex=(data.examples&&data.examples[c+'/'+v]&&data.examples[c+'/'+v][k])||{};
 for(const id of [ex.disagreement])if(id&&!list.some(i=>i.id===id)){const found=pool.find(e=>e.id===id);if(found)list.push(found)}
 return list.length?list:pool.slice(0,10);
}
function investigation(){
 const list=queue();
 let e=list.find(x=>x.id===eid)||list[0]; eid=e.id;
 const answer=decisions.get(answerKey());
 const help='Guided practice (distinct from strict desktop Blind Review): rank previews and single-decision reveal are shown here for learning only. Client-side hiding is NOT access control. '+
  (data.public?'Two synthetic examples, independent of the dataset. Run the desktop app for strict Blind Review.':'Queue ordered by '+m+' plus ten adjacent ranks and the rank-disagreement example. Ranks refer to the full capture.');
 let a='<h2>Read the evidence (Guided practice)</h2><div class="entry"><label for="pick">Flow ID</label><select id="pick">'+list.map(x=>'<option value="'+safe(x.id)+'" '+(x.id===e.id?'selected':'')+'>'+safe(x.id)+' - '+(data.public?'Sample':'#'+x.ranks[m])+'</option>').join('')+'</select></div>'+
 table(names,[names.map(id=>bdi('#'+(e.ranks[id]??'--')))])+table(['Field','Value'],Object.entries(e.fields||{}).map(([key,value])=>['<code>'+safe(key)+'</code>',value==null?'Missing':bdi(safe(value))]));
 let b='<h2>Decide before revealing</h2><p>Choose an action and justify it. Omit personal information.</p>';
 if(answer){
   const truth=data.public?Number(eid==='DEMO-A'):(data.truth?data.truth[eid]:0);
   b+='<div class="answer" id="revealed"><b>Label - '+(truth?'Malicious':'Benign')+'</b><p>'+options()[answer.choice]+' -- '+safe(answer.reason)+'</p></div>'+
   '<p>This is the sample label. Diverging ranks or missing fields warrant context checks, not causal claims.</p>';
   if(!data.public&&data.examples&&data.examples[c+'/'+v]&&data.examples[c+'/'+v][k]){
     const q=data.examples[c+'/'+v][k];
     if(eid===q.disagreement)b+=note('Largest rank spread in the union of the three queues.');
     if(q.first_missed&&eid===q.first_missed[m])b+=note('First positive outside the selected queue.');
   }
 }else{
  b+='<form class="entry" id="review"><label for="decision">Priority</label><select id="decision" required><option value="">Choose</option>'+options().map((x,i)=>'<option value="'+i+'">'+x+'</option>').join('')+'</select><label for="why">Reason</label><textarea required id="why" maxlength="220"></textarea><button class="primary" type="submit">Commit and reveal label</button></form>';
 }
 b+='<div class="actions">'+button('next','','Next flow',null)+button('clear','','Clear decisions',null)+'</div><small>Page memory only. Decisions never train the model. Answers are hidden in the DOM for guided practice only (not access control).</small>';
 return note(help)+'<div class="grid">'+card(a)+card(b)+'</div>';
}
function robustness(){
 const r=row();
 const impObj=(data.importance&&data.importance[c+'/'+m])?data.importance[c+'/'+m].values:{};
 const miss=(meta.missing&&meta.missing[c+'/'+v])||{};
 const rocPts=(data.roc&&data.roc[c+'/'+v+'/'+m])||[];
 const plot=rocPts.map(([x,y])=>(40+300*x).toFixed(2)+','+(216-200*y).toFixed(2)).join(' ');
 const svg='<svg class="roc" viewBox="0 0 365 257" aria-label="ROC AUC '+numeric(r.auc,4)+'" role="img"><g stroke="#c8d7d4" fill="none"><path d="M40 16V216H340 M40 116H340 M190 16V216 M340 216V16H40"/><path stroke="#64777a" stroke-dasharray="4 4" d="M40 216L340 16"/></g>'+(plot?'<polyline points="'+plot+'" stroke="#007562" stroke-width="3" fill="none"/>':'')+'<g fill="#304b50" font-family="Arial" font-size="12"><text x="25" y="231">0</text><text x="336" y="231">1</text><text x="24" y="20">1</text><text x="178" y="249">FPR</text><text transform="rotate(-90 15 123)" x="15" y="123">TPR</text></g></svg>';
 return card('<h2>Effect of masking both byte fields</h2>'+
 table(['Model','Original','Masked','Change'],names.map(id=>[id,row(id,'original').H??'--',row(id,'masked').H??'--',bdi(sign(row(id,'masked').delta_hits))]),names.indexOf(m))+
 '<p class="muted">Counts are hits. Test values alone were masked and imputed with training medians. A gain here does not justify removing these features everywhere.</p>')+
 '<div class="grid">'+card('<div class="row"><h2>ROC - '+m+'</h2><strong>AUC '+numeric(r.auc,4)+'</strong></div>'+svg+
 '<h3>Confusion matrix</h3>'+table(['Truth','Selected','Outside'],[['Malicious',r.tp??'--',r.fn??'--'],['Benign',r.fp??'--',r.tn??'--']])+
 '<small>Curve uses the whole capture. Matrix uses the current budget.</small>')+
 card('<h2>Permutation importance (Original data only)</h2><p class="muted">Mean AUC decrease across three shuffles on original data. Global, not per-alert. Missing counts use the selected view.</p>'+
 table(['Feature','dAUC','SD','Missing'],Object.entries(impObj).sort((a,b)=>b[1].mean-a[1].mean).map(([key,q])=>['<code>'+safe(key)+'</code>',bdi(numeric(q.mean,4)),numeric(q.std,4),miss[key]??'--']))+
 '<p class="muted">Missing numbers use the training median. Missing categories use a separate token.</p>')+'</div>';
}
function facts(){
 const report=data.report||{snapshot:{},calls:[],mode:'local',ref:'--',delta:0},r=report.snapshot||{};
 const rowCount=(data.rows||[]).length;
 const h='<h2>Fixed investigation snapshot</h2><p class="mono" id="ref">'+safe(report.ref)+'</p>'+
 note('This snapshot is fixed and independent of comparison filters.')+
 '<p>'+(r.model||'--')+' found '+(r.H??'--')+' of '+(r.P??'--')+' in '+(r.K??'--')+' seats. Masking changed hits by '+bdi(sign(report.delta))+'.</p>'+
 '<p>Review the flow context manually. MITRE ATT&CK mapping is unconfirmed.</p>'+
 '<div class="actions">'+button('csv','','Export '+rowCount+' rows (CSV)',null,'primary')+button('copy','','Copy summary',null)+button('print','','Print',null)+'</div><div id="feedback"></div>';
 const parts='<div class="row"><h2>Tool record</h2><span class="tag">'+safe(report.mode)+'</span></div>'+
 (report.reason?'<small>'+safe(report.reason)+'</small>':'')+
 (report.calls||[]).map(x=>'<div class="row log"><code>'+safe((x.ref||'').split('/').pop())+'</code><small>'+safe((x.time||'').slice(11,19))+' UTC - '+(x.ok?'PASS':'FAIL')+'</small></div>').join('')+
 '<p class="muted">Recorded local calls. This page does not invoke a server.</p>';
 const train=table(['Model','Fit seconds','Warnings'],names.map(n=>{const info=(meta.models&&meta.models[n])||{};return [n,info.fit_seconds??'--',(info.warnings||[]).map(safe).join(' ')||'--']}));
 const splitInfo=meta.split_mode?('Split: '+safe(meta.split_mode)):'';
 const countInfo=(meta.train_n!=null)?('Train N='+safe(meta.train_n)+(meta.train_p!=null?' (P='+safe(meta.train_p)+')':'')+(meta.test_n!=null?' | Test N='+safe(meta.test_n)+(meta.test_p!=null?' (P='+safe(meta.test_p)+')':''):'')):'';
 const protoText=isCustom?
  'Private local report on user-provided files. Preprocessing and models were fit strictly on the training split ('+safe(meta.split_mode||'disjoint')+'). '+safe(countInfo)+' AegisMCP does not export this report publicly; manual copies remain outside app control.':
  isDemo?
  'Offline bundled synthetic demo evaluation. Data is generated locally and independent of IoT-23 and any private logs.':
  'Training used only captures 8 and 20. Tests use 21 and 44 separately. 20 and 21 share a family. The neural pipeline includes log scaling and PCA. Compare whole pipelines. Ranking scores are not calibrated.';
 const shaTitle=isCustom?'SHA-256 - Private Files':(isDemo?'Synthetic Demo':'SHA-256 - IoT-23');
 const shaBody=meta.sha256?Object.entries(meta.sha256).map(([id,hv])=>'<p class="mono">'+safe(id)+' - '+safe(typeof hv==='object'?JSON.stringify(hv):hv)+'</p>').join(''):'<p class="mono">--</p>';
 return '<div class="grid">'+card(h)+card(parts)+'</div>'+card('<h2>Study protocol</h2><p>'+protoText+(splitInfo&&!isCustom?' ('+splitInfo+')':'')+'</p>'+
 train+'<p class="mono">'+Object.entries(meta.packages||{}).map(([p,ver])=>safe(p)+' '+safe(ver)).join(' | ')+'</p><details><summary>'+shaTitle+'</summary>'+shaBody+'</details>');
}
function render(){
 document.documentElement.lang='en';document.documentElement.dir='ltr';
 const tabs=['Compare','Guided practice','Resilience','Evidence'];
 $('nav').innerHTML=tabs.map((x,i)=>button('tab',i,x,i===tab)).join('');
 const question=['With '+k+' reviews, how many malicious flows would you catch?','Would you review this flow? (Guided practice)','Does the ranking survive missing data?','From results to evidence'][tab];
 document.title='AegisMCP - '+tabs[tab];
 const syntheticPublic=tab===1&&data.public;
 const prefix=isCustom?'CUSTOM PRIVATE':(isDemo?'DEMO':'IoT-23');
 const badge=isCustom?'Private local dataset':(isDemo?'Synthetic demo':(syntheticPublic?'Synthetic examples':'Labelled historical data'));
 const scopeView=isCustom?'Private local report':(data.public?'Public view':'Private local report');
 const capTag=isCustom?'Custom Test Split':('Capture '+c);
 const curRow=row();
 $('heading').innerHTML='<div class="kicker">'+prefix+' - '+badge+' - '+scopeView+'</div><div class="row"><h1>'+question+'</h1>'+
 (tab===3||syntheticPublic?'':'<span class="tag">'+capTag+' - '+(curRow.N??0)+' flows</span>')+'</div>';
 $('filters').innerHTML=tab===3||syntheticPublic?'':group(isCustom?'Split':'Capture','c',caps,c,x=>isCustom?'Test':x)+group('Budget','k',budgets,k)+group('Data','v',views,v,mode)+(tab?group('Model','m',names,m):'');
 $('content').innerHTML=[summary,investigation,robustness,facts][tab]();
 const footLine=isCustom?
  'Derived metrics | Private local user dataset | Not exported publicly by AegisMCP':
  isDemo?
  'Derived metrics | Bundled synthetic demo dataset | Zero external downloads':
  'Derived metrics | IoT-23 v1.0.0 | Garcia, Parmisano &amp; Erquiaga (2020) | DOI 10.5281/zenodo.4743746 | CC BY 4.0 | creativecommons.org/licenses/by/4.0/';
 $('foot').innerHTML='<div class="row"><span>Independent educational project | Offline</span><span>AegisMCP / 1.3.2</span></div><p>'+footLine+'</p>';
}
function download(){
 if(!data.rows||!data.rows.length)return;
 const keys=Object.keys(data.rows[0]);
 const lines=[keys.join(','),...data.rows.map(r=>keys.map(x=>'"'+String(r[x]??'').replaceAll('"','""')+'"').join(','))];
 const url=URL.createObjectURL(new Blob(['\uFEFF'+lines.join('\r\n')],{type:'text/csv;charset=utf-8'}));
 const a=document.createElement('a');a.href=url;a.download='metrics.csv';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
}
function copy(){
 const r=(data.report&&data.report.snapshot)||{};
 const prefix=isCustom?'Private Custom':(isDemo?'Synthetic Demo':'IoT-23');
 const text=prefix+' | '+(data.report?data.report.ref:'--')+' | H='+(r.H??0)+' P='+(r.P??0)+' K='+(r.K??0)+' | capacity='+(r.capacity??0)+' ranking='+(r.ranking??0)+' | dH='+sign(data.report?data.report.delta:0)+' | Local report only.';
 const box=$('feedback');box.innerHTML='<textarea readonly aria-label="Summary"></textarea>';box.firstChild.value=text;box.firstChild.select();
 if(navigator.clipboard)navigator.clipboard.writeText(text).catch(()=>{});
}
document.addEventListener('click',ev=>{
 const btn=ev.target.closest('[data-action]');if(!btn)return;
 const a=btn.dataset.action,x=btn.dataset.value;
 if(a==='csv')return download();if(a==='copy')return copy();if(a==='print')return window.print();
 if(a==='tab')tab=Number(x);
 if(a==='k')k=Number(x);
 if(a==='c')c=Number(x);
 if(a==='m')m=x;
 if(a==='v')v=x;
 if(a==='clear')decisions.clear();
 if(a==='next'){const list=queue();eid=list[(list.findIndex(e=>e.id===eid)+1)%list.length].id}
 if(['k','c','m','v'].includes(a))eid=null;
 render();
 const focus=document.querySelector('[data-action="'+a+'"][data-value="'+x+'"]');
 if(focus)focus.focus({preventScroll:true});
 if(a==='tab')window.scrollTo(0,0);
});
document.addEventListener('change',ev=>{if(ev.target.id==='pick'){eid=ev.target.value;render();$('pick').focus()}});
document.addEventListener('submit',ev=>{
 ev.preventDefault();const reason=$('why').value.trim(),choice=$('decision').value;
 if(!reason||choice===''){$('why').focus();return}
 decisions.set(answerKey(),{choice:Number(choice),reason});render();
});
render();
