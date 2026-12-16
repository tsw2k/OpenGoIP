'use strict';
const $=s=>document.querySelector(s), esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let me=null, csrf='', cache={}, offset=0, search='', requestSerial=0;
let softsimTemplates=[], softsimRows=[];
let simSummaryFilters={};
let summaryEnabled=false, summaryAssets, closeSummary, closeRecords;
const oldSummaryTitle='Platform overview';
const statusNames={unknown:'Unknown',present:'Present',absent:'Empty',on:'On',off:'Off',online:'Online',offline:'Offline',waiting_adapter:'Waiting for adapter',issued:'Grant issued',ready:'Ready',active:'Active',expired:'Expired',revoked:'Closed',queued:'Queued',claimed:'Claimed',dispatching:'Executing',succeeded:'Completed',simulated:'Simulation complete',bound:'Confirmed',registered:'Registered',not_registered:'Not registered',unbound:'Unbound',assignment_requested:'Assign SIM',awaiting_confirmation:'Awaiting gateway confirmation',different_sim:'Different SIM on line',observation_stale:'Gateway report expired',card_unavailable:'Card unavailable',release_requested:'Release requested',released:'Released',sent:'Sent',delivered:'Delivered',failed:'Failed',cancelled:'Cancelled',running:'Running',incoming:'Incoming',outgoing:'Outgoing'};
const labels={name:'Name',kind:'Type',model:'Model',firmware:'Firmware',host:'Address',serial:'Serial number',reported_serial:'Reported serial number',reported_model:'Reported model',reported_firmware:'Reported firmware',reported_imei:'Modem IMEI',imei_report_source:'IMEI source',imei_reported_at:'IMEI observed at',hardware_reported_at:'Last equipment report',gateway_iccid:'ICCID reported by gateway',gateway_imsi:'IMSI reported by gateway',remote_sim_path:'Remote SIM path',gateway_sim_wire_id:'Remote SIM line ID',bank_sim_wire_id:'Remote SIM slot ID',gateway_sim_seen_at:'Line Remote SIM registration',bank_sim_seen_at:'Slot Remote SIM registration',capacity:'Lines / slots',group_id:'Group',secret_ref:'Secret reference',label:'Label SIM',iccid:'ICCID',imsi:'IMSI',phone:'MSISDN',operator:'Operator override',home_country:'Home country',home_operator:'Home operator',serving_operator:'Serving operator',slot_id:'Slot',sim_id:'SIM',line_id:'GoIP line',device_id:'Device',recipient:'Recipient',text:'Text',command:'Command USSD',timezone:'Time zone',interval_minutes:'Interval, minutes',username:'User',password:'Password',role:'Role',description:'Description',url:'HTTPS URL',wire_id:'Wire ID'};
const specs={
 dashboard:{title:'Platform overview',desc:'Infrastructure status and recent activity.',icon:'grid'},
 gateways:{title:'GoIP gateways',desc:'Gateway inventory, physical lines, and connection status.',table:'devices',filter:'kind=gateway',create:'Add gateway',icon:'device',cols:['name','serial','firmware','model','capacity','transport_state','peer_ip']},
 banks:{title:'SIM Bank',desc:'Remote SIM banks and physical slots.',table:'devices',filter:'kind=simbank',create:'Add SIM Bank',icon:'device',cols:['name','serial','firmware','model','capacity','transport_state','peer_ip']},
 connections:{title:'Device connections',desc:'Registration results and source IP addresses observed by the listeners.',icon:'lines'},
 'node-legs':{title:'Node Link legs',desc:'Card legs that this node held as owner end or card device end, newest first, and whether the Node Link authority has answered their latest state.',icon:'lines'},
 'node-routes':{title:'Node Link routes',desc:'Cross-site routes at the Node Link authority, each generation joined with the leg records of both ends.',icon:'link'},
 lines:{title:'GoIP lines',desc:'GSM status, SIM assignments, and Remote SIM registration for each gateway line.',table:'lines',icon:'lines',cols:['device_id','ordinal','wire_id','gsm_state','signal']},
 slots:{title:'SIM Bank slots',desc:'Cards marked available for assignment appear in the Assign SIM list.',table:'slots',icon:'grid',cols:['device_id','ordinal','presence']},
 sims:{title:'SIM cards',desc:'SIM identifiers, operators, phone numbers, and history.',table:'sims',create:'Add SIM',icon:'sim',cols:['label','iccid','imsi','home_country','home_operator','phone','slot_id','line_id','binding_state','registration_state','enabled']},
 'sim-summary':{title:'SIM summary',desc:'Registration, balances, and scheduled activity.',icon:'sim'},
 softsim:{title:'SoftSIM',desc:'Virtual SIM and USIM profiles.',icon:'sim'},
 bindings:{title:'SIM bindings',desc:'Requested assignment, observed binding, and binding version.',table:'bindings',create:'Assign SIM',icon:'link',cols:['sim_id','line_id','desired_state','binding_state','remote_sim_path','registration_state','gateway_observed_at']},
 groups:{title:'Groups',desc:'Shared groups for devices, SIM and contacts.',table:'groups',create:'Create group',icon:'grid',cols:['name','description']},
 messages:{title:'SMS',desc:'Incoming messages, outgoing requests, and delivery results.',table:'messages',create:'Compose SMS',icon:'message',cols:['created_at','direction','line_id','sender','recipient','text','status','delivery_state']},
 ussd:{title:'USSD',desc:'Network requests, balance, and session status.',table:'ussd',create:'New request',icon:'terminal',cols:['created_at','line_id','command','response','status']},
 calls:{title:'Calls',desc:'GoIP dial tests and scheduled call activity.',icon:'clock'},
 remotes:{title:'Remote access',desc:'Open the device web interface through Remote Control.',table:'remotes',create:'Request access',icon:'link',cols:['device_id','status','created_at','expires_at']},
 configs:{title:'Configurations',desc:'Configuration versions and redacted previews.',table:'configs',create:'Import preview',icon:'file',cols:['name','device_id','source','created_at']},
 schedules:{title:'Schedules',desc:'Assignment schedules for SIM. New rules are saved as disabled.',table:'schedules',create:'Create rule',icon:'clock',cols:['name','group_id','timezone','interval_minutes','enabled']},
 contacts:{title:'Contacts',desc:'Address book for messages.',table:'contacts',create:'Add contact',icon:'user',cols:['name','phone','group_id']},
 templates:{title:'SMS templates',desc:'Reusable message templates.',table:'templates',create:'Create template',icon:'file',cols:['name','text','created_at']},
 jobs:{title:'Jobs',desc:'Each action has a separate result and a reason if it is pending.',table:'jobs',icon:'clock',cols:['kind','status','reason','created_at']},
 webhooks:{title:'Integrations',desc:'Event recipients. Outgoing delivery is not implemented yet.',table:'webhooks',create:'Add webhook',icon:'link',cols:['name','url','enabled']},
 server:{title:'Platform server',desc:'Settings, components, and inventory export.',icon:'server'},
 pptp:{title:'Device VPN',desc:'Manage PPTP connections for GoIP gateways and SIM Banks.',icon:'link'},
 users:{title:'Users',desc:'User accounts and access roles.',table:'users',create:'Add user',icon:'user',cols:['username','role','enabled','created_at']},
 audit:{title:'Audit log',desc:'User operation history that cannot be changed through the API.',table:'audit',icon:'file',cols:['created_at','actor','action','entity_id']}
};
const captions={gateway_report_phase:'Gateway report timing',bank_iccid:'ICCID reported by SIM Bank',bank_imsi:'IMSI reported by SIM Bank',bank_card_reported_at:'Last SIM Bank card report',transport_state:'Connection',peer_ip:'Last source IP',gsm_state:'GSM',ordinal:'№',presence:'Card presence',power:'Power',observed_at:'Last read',identified:'Card identifiers read',enabled:'Enabled',created_at:'Created',expires_at:'Expires',desired_state:'Requested',observed_state:'Observed',binding_state:'Binding status',registration_state:'Cellular registration',gateway_observed_at:'Last gateway report',registration:'Service registrations',last_seen:'Last seen',generation:'Version',direction:'Direction',status:'Result',delivery_state:'Delivery',source:'Source',response:'Response',reason:'Reason',actor:'User',action:'Action',entity_id:'Object'};
Object.assign(captions,{observed_at:'Card data updated',remote_sim_status:'Remote SIM connection',remote_sim_seen_at:'Last Remote SIM check-in',observation_source:'Report source'});
Object.assign(captions,{assignment_available:'Can queue assignment',bank_sim_status:'SIM Bank slot connection',
  bank_sim_seen_at:'Last SIM Bank slot check-in',bank_card_updated_at:'Card data updated',bank_card_source:'Card report source',
  bank_card_reported_at:'Identity reported on the current slot connection'});
Object.assign(captions,{signal:'RSSI',cell_info:'Cell ID and LAC',packet_attached:'GPRS attached',ussd_ready:'USSD ready',
  gateway_sim_state:'Remote SIM'});
Object.assign(statusNames,{not_configured:'Not configured',waiting_registration:'Awaiting registration',
  recent_registration:'Recent registration',registration_expired:'Registration expired',disabled:'Disabled',
  starting:'Starting',stopping:'Stopping'});
Object.assign(captions,{smsc:'Service centre',sender_timestamp:'Reported send time'});
Object.assign(statusNames,{submitted:'Submitted',received:'Received',responded:'Responded',waiting:'Awaiting reply',
  notification:'Network notification',gateway_reported:'Delivery report received',awaiting_sim_report:'Waiting for SIM report'});
const smsBenchProfile='ghsfvt-68-2-sms-bench';
const dialBenchProfile='ghsfvt-68-2-dial-bench';
const lineColumns=['device_id','ordinal','gsm_state','signal','serving_operator','sim_alias','binding_state','gateway_sim_state','last_seen'];
const lineFields=['device_id','ordinal','gsm_state','signal','serving_operator','last_seen','cell_info','packet_attached',
  'sim_id','binding_state','remote_sim_path','gateway_sim_state','gateway_sim_wire_id','gateway_sim_seen_at',
  'bank_sim_status','bank_sim_seen_at','bank_card_updated_at','bank_card_source',
  'reported_imei','imei_report_source','imei_reported_at','ussd_ready','wire_id','id'];
const lineLabels={gsm_state:'Cellular registration',last_seen:'Last GSM report',sim_alias:'Assigned SIM',sim_id:'Assigned SIM'};
const fields={
 devices:[['name','text',true],['kind','kind',true],['model'],['firmware'],['host'],['serial'],['capacity','number',true,16],['group_id','groups'],['secret_ref']],
 sims:[['label','text',true],['iccid'],['imsi'],['phone'],['operator'],['group_id','groups'],['slot_id','slots']],
 bindings:[['sim_id','sims',true],['line_id','lines',true]],messages:[['line_id','lines',true],['recipient','text',true],['text','textarea',true]],
 ussd:[['line_id','lines',true],['command','text',true]],remotes:[['device_id','devices',true]],configs:[['device_id','devices',true],['name','text',true],['text','textarea',true]],
 groups:[['name','text',true],['description','textarea']],schedules:[['name','text',true],['group_id','groups'],['timezone','text',true,'Europe/Moscow'],['interval_minutes','number',true,60]],
 contacts:[['name','text',true],['phone','text',true],['group_id','groups']],templates:[['name','text',true],['text','textarea',true]],
 webhooks:[['name','text',true],['url','url',true]],users:[['username','text',true],['password','password',true],['role','role',true,'viewer']]
};
function icon(type='grid'){const paths={grid:'M3 3h6v6H3zM15 3h6v6h-6zM3 15h6v6H3zM15 15h6v6h-6z',device:'M4 4h16v16H4zM8 8h8M8 12h8M8 16h3',sim:'M7 3h7l4 4v14H6V3zM9 11h6v6H9z',lines:'M4 6h16M4 12h16M4 18h16M7 3v18',message:'M3 4h18v13H8l-5 4V4z',link:'M10 13a5 5 0 0 0 7 0l3-3a5 5 0 0 0-7-7l-2 2M14 11a5 5 0 0 0-7 0l-3 3a5 5 0 0 0 7 7l2-2',terminal:'M4 5h16v14H4zM7 9l3 3-3 3M13 15h4',file:'M6 3h9l4 4v14H6zM14 3v5h5M9 12h7M9 16h7',clock:'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18M12 7v5l4 2',user:'M8 7a4 4 0 1 0 8 0 4 4 0 0 0-8 0M4 21v-3a8 8 0 0 1 16 0v3',server:'M3 3h18v7H3zM3 14h18v7H3zM7 6h1M7 17h1'};return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${paths[type]||paths.grid}"/></svg>`;}
function requestKey(){return [...crypto.getRandomValues(new Uint8Array(16))].map(x=>x.toString(16).padStart(2,'0')).join('');}
async function api(path,options={}){const res=await fetch('/api/v1/'+path,{...options,headers:{'Content-Type':'application/json',...(csrf?{'X-CSRF-Token':csrf}:{}),...(['POST','PATCH','DELETE'].includes(options.method)?{'Idempotency-Key':requestKey()}:{}),...(options.headers||{})}});const body=await res.json();if(!res.ok){if(res.status===401&&path!=='login')showLogin();throw Object.assign(Error(body.error||'Server error'),{status:res.status});}return body;}
function toast(text){$('#toast').textContent=text;$('#toast').hidden=false;clearTimeout(toast.timer);toast.timer=setTimeout(()=>$('#toast').hidden=true,6500);}
function date(value){if(!value)return '—';try{return new Intl.DateTimeFormat('en-GB',{day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit',timeZone:'Europe/Moscow'}).format(new Date(value));}catch{return value;}}
function badge(value){let cls=['online','sent','delivered','running','active','present','registered','bound','recent_registration'].includes(value)?'good':['starting','stopping','waiting_adapter','queued','claimed','dispatching','release_requested','observation_stale','registration_expired','awaiting_confirmation','awaiting_sim_report'].includes(value)?'warn':['failed','offline','not_registered','different_sim','card_unavailable'].includes(value)?'bad':'';return `<span class="badge ${cls}">${esc(statusNames[value]||value||'—')}</span>`;}
function route(){const key=location.hash.slice(1).split('?')[0];return ['softsim','sim-summary'].includes(key)&&!softsimTemplates.length?'dashboard':key||'dashboard';}
function editable(collection){return me&&me.role!=='viewer'&&(!['devices','sims','groups','configs','schedules','contacts','templates','webhooks','users'].includes(collection)||me.role==='admin');}
function stopSummary(){closeSummary?.();closeSummary=null;closeRecords?.();closeRecords=null;$('#workspace').classList.remove('noc-mode','noc-wallboard-mode');}
function showLogin(){stopSummary();document.body.classList.remove('ops-active');requestSerial++;$('#content').replaceChildren();if($('#modal').open)$('#modal').close();$('#workspace').hidden=true;$('#login').hidden=false;me=null;csrf='';cache={};softsimTemplates=[];softsimRows=[];currentRows=[];summaryEnabled=false;specs.dashboard.title=oldSummaryTitle;}
function startPage(){if(!location.hash&&summaryEnabled){const saved=localStorage.getItem('goip.start.'+me.id);if(saved&&specs[saved]&&(saved!=='users'||me.role==='admin'))history.replaceState(null,'','#'+saved);}}
function loadSummaryAssets(){
  if(summaryAssets)return summaryAssets;
  const css=document.createElement('link');css.rel='stylesheet';css.href='/summary.css';document.head.append(css);
  summaryAssets=new Promise((resolve,reject)=>{
    const script=document.createElement('script');script.src='/summary.js';
    script.onload=resolve;
    script.onerror=()=>{summaryAssets=null;script.remove();css.remove();reject(Error('The Summary frontend is unavailable'));};
    document.head.append(script);
  });
  return summaryAssets;
}
function navigation(){const groups=[['',['dashboard']],['DEVICES',['gateways','banks','lines','slots','sims','sim-summary','softsim','bindings','groups','connections']],['OPERATIONS',['messages','ussd','calls','remotes','configs','schedules','contacts','templates','jobs']],['PLATFORM',['server','pptp','node-routes','node-legs','webhooks','users','audit']]];$('#nav').innerHTML=groups.map(([label,items])=>(label?`<div class="nav-section">${label}</div>`:'')+items.filter(k=>(!['users','pptp'].includes(k)||me.role==='admin')&&(k!=='pptp'||summaryEnabled)&&(!['connections','node-routes','node-legs'].includes(k)||(summaryEnabled&&me.role==='admin'))&&(k!=='calls'||summaryEnabled)&&(!['softsim','sim-summary'].includes(k)||softsimTemplates.length)).map(k=>`<a href="#${k}" class="${route()===k?'active':''}">${icon(specs[k].icon)}${specs[k].title}</a>`).join('')).join('');$('#current-user').textContent=me.username+' · '+({admin:'Administrator',operator:'Operator',viewer:'Viewer'}[me.role]);}
async function loadFeatures(){
  try { softsimTemplates=(await api('virtual-card-templates')).items;summaryEnabled=true;specs.dashboard.title='Summary'; }
  catch(error){ if(error.status===401)throw error; softsimTemplates=[];summaryEnabled=false; }
  document.body.classList.toggle('ops-active',summaryEnabled);
  $('#sidebar-state').textContent=summaryEnabled?'Running':'Running · Development';
  startPage();
}
async function lookups(){const names=['devices','lines','slots','sims','groups'];const data=await Promise.all(names.map(n=>api(n+'?limit=500')));names.forEach((n,i)=>cache[n]=Object.fromEntries(data[i].items.map(x=>[x.id,x])));}
function entityName(kind,id){
  if(!id)return '—';
  const x=cache[kind]?.[id];
  if(!x)return String(id).slice(0,10);
  if(kind==='lines'||kind==='slots')return entityName('devices',x.device_id)+' · '+(kind==='lines'?'line ':'slot ')+x.ordinal;
  if(kind==='sims')return [x.home_operator||x.label,x.iccid&&'ICCID '+x.iccid,x.imsi&&'IMSI '+x.imsi,x.phone].filter(Boolean).join(' · ');
  return x.name||x.label||x.id.slice(0,10);
}
const simPaths={assigned_card_reported:'Gateway reported the assigned SIM',
    remote_sim_setup_required:'Configure Remote SIM for the line and bank',
    gateway_sim_registration_missing:'No live Remote SIM connection from the GoIP line',
    bank_sim_registration_missing:'No live SIM Bank slot on TCP',
    bank_sim_selected_slot_offline:'SIM Bank connected. Selected slot offline.',
    bank_sim_card_unavailable:'Slot connected. Card unavailable.',
    bank_sim_card_identity_pending:'Slot connected. Waiting for ICCID or IMSI.',
    bank_sim_card_identity_mismatch:'Slot reports a different card.',
    relay_unavailable:'Waiting for the TCP sessions and the assigned card in the selected slot.',
    softsim_disabled:'The SoftSIM is disabled.',
    softsim_group_mismatch:'The SoftSIM and the gateway must be in the same group.',
    softsim_profile_required:'The gateway needs a tested SoftSIM T=0 profile for this model and firmware.',
    softsim_route_wait:'Waiting for the SoftSIM worker and the authenticated GoIP line.',
    softsim_atr_sent:'The SoftSIM answered reset. Waiting for the gateway to read the SIM identifiers.',
    relay_transport_unsupported:'The current Remote SIM settings do not support TCP card transfer.',
    relay_wait_reset:'SIM path open. Waiting for a gateway reset request.',
    relay_reset:'Reset sent to SIM Bank. Waiting for its reset response.',
    relay_atr_received:'Reset response forwarded to GoIP. Waiting for the card exchange.',
    relay_confirming:'SIM data passed. Waiting for the gateway to report the assigned card.',
    relay_reconnecting:'Waiting to reopen the SIM path after reconnection.',
    relay_closed:'SIM path closed before gateway confirmation.'};
const slotConnectionNames={not_configured:'Not configured',waiting_registration:'Waiting for registration',online:'Online',recent_udp:'Recent UDP registration',offline:'Offline'};
const slotReportSources={remote_sim:'Remote SIM',radmin:'RADMIN status read'};
function cell(key,value){
  if(key==='imei_report_source')return ({sim:'Remote SIM',sms:'SMS Server'})[value]||'—';
  if(key==='registration')return Object.entries(value||{}).map(([service,time])=>esc(({radmin:'RADMIN',sms:'SMS Server',sim:'Remote SIM'})[service]||service)+' · '+(time?date(time):'Awaiting registration')).join('<br>')||'—';
  if(key==='desired_state'&&value==='bound')return 'Assign SIM';
  if(key==='gateway_report_phase')return ({before_exchange:'Before the current card exchange',current_exchange:'After the current card exchange'})[value]||'—';
  if(key==='remote_sim_path')return esc(simPaths[value]||'—');
  if(key==='remote_sim_status'||key==='bank_sim_status')return esc(slotConnectionNames[value]||'—');
  if(key==='observation_source'||key==='bank_card_source')return esc(slotReportSources[value]||'—');
  if(['packet_attached','ussd_ready','assignment_available'].includes(key))return value==null?'—':value?'Yes':'No';
if(key.endsWith('_at')||key==='last_seen')return date(value);if(key==='enabled')return `<span class="badge ${value?'good':''}">${value?'Yes':'No'}</span>`;if(['status','transport_state','gsm_state','gateway_sim_state','presence','desired_state','observed_state','binding_state','registration_state','delivery_state','direction'].includes(key))return badge(value);const ref={device_id:'devices',sim_id:'sims',line_id:'lines',slot_id:'slots',group_id:'groups'}[key];if(ref)return esc(entityName(ref,value));return esc(value==null||value===''?'—':value);}
const notice=()=>summaryEnabled?'':`<div class="notice"><span>◉</span><div><strong>Development mode.</strong> Inventory and jobs are stored on this server. Device adapters are not connected. No commands are sent to gateways. Device status is not simulated.</div></div>`;
function pageHead(s){return `<div class="page-head"><div><span class="eyebrow teal">GOIP CONTROL</span><h1>${s.title}</h1><p>${s.desc}</p></div><div class="head-actions"><button data-action="refresh">Refresh</button>${s.create&&editable(s.table)?`<button class="primary" data-action="create">＋ ${s.create}</button>`:''}</div></div>`;}
async function load(){
  if(!me)return;
  const ticket=++requestSerial,key=route(),s=specs[key]||specs.dashboard;
  stopSummary();navigation();$('#breadcrumb').textContent=s.title;
  $('#content').innerHTML='<div class="loading">Loading data...</div>';
  try{
    if(key==='dashboard'&&summaryEnabled){
      $('#workspace').classList.add('noc-mode');
      await loadSummaryAssets();
      if(ticket!==requestSerial||!me)return;
      $('#content').replaceChildren();
      closeSummary=window.GoIPSummary.mount($('#content'),{user:me,api,
        onWallboard:active=>$('#workspace').classList.toggle('noc-wallboard-mode',active),
        onExpired:()=>void api('logout',{method:'POST',body:'{}'}).catch(()=>{}).finally(showLogin)});
      return;
    }
    if(key==='remotes'&&summaryEnabled){
      await radminPage(s,ticket);
      if(ticket===requestSerial)$('#refresh-time').textContent='Updated '+date(new Date().toISOString())+' · MSK';
      return;
    }
    if(key==='pptp'){
      await pptpPage(s,ticket);
      if(ticket===requestSerial)$('#refresh-time').textContent='Updated '+date(new Date().toISOString())+' · MSK';
      return;
    }
    await lookups();
    if(ticket!==requestSerial)return;
    if(key==='dashboard')await dashboard(s);
    else if(key==='server')await serverPage(s);
    else if(key==='connections')await connectionPage(s,ticket);
    else if(key==='node-routes')await nodeRoutesPage(s,ticket);
    else if(key==='node-legs')await nodeLegsPage(s,ticket);
    else if(key==='calls')await callsPage(s,ticket);
    else if(key==='softsim')await softsimPage(s,ticket);
    else if(key==='sim-summary')await subscriptionPage(s,ticket);
    else if(key==='webhooks'&&summaryEnabled)await integrationsPage(s,ticket);
    else await listPage(s,ticket);
    $('#refresh-time').textContent='Updated '+date(new Date().toISOString())+' · MSK';
  }catch(e){if(ticket===requestSerial)$('#content').innerHTML=pageHead(s)+`<div class="notice">${esc(e.message)}</div>`;}
}
async function dashboard(s){const d=await api('dashboard');const cards=[['Devices',d.counts.devices,'Online: '+d.counts.online,'device'],['GoIP lines',d.counts.lines,'Physical lines in the inventory','lines'],['SIM cards',d.counts.sims,'SIM cards are counted separately from slots','sim'],['Jobs',d.counts.jobs,'Operations with a complete history','clock']];$('#content').innerHTML=pageHead(s)+notice()+`<div class="kpis">${cards.map(([label,value,note,i])=>`<div class="kpi"><span class="kpi-label">${label}</span><div class="kpi-icon">${icon(i)}</div><div class="kpi-value">${value}</div><span class="kpi-note">${note}</span></div>`).join('')}</div><div class="grid-two"><section class="panel"><div class="panel-title"><h2>Recent activity</h2><a href="#audit">View all activity →</a></div>${d.recent_audit.length?`<div class="timeline">${d.recent_audit.map(e=>`<div class="event"><span class="dot"></span><div><p>${esc(e.action)} <span class="muted">· ${esc(e.actor)}</span></p><small>${date(e.created_at)} · ${esc(e.entity_id.slice(0,12))}</small></div></div>`).join('')}</div>`:'<div class="empty"><h3>Activity will appear here</h3><p>Add devices to start platform setup.</p></div>'}</section><section class="panel"><div class="panel-title"><h2>Platform components</h2></div><div class="module-row"><div>Portal and API<small>Accounts, inventory, and audit log</small></div>${badge('running')}</div>${['SIM / Remote SIM','SMS / USSD','Remote web-access'].map(x=>`<div class="module-row"><div>${x}<small>Waiting for adapter connection</small></div>${badge('waiting_adapter')}</div>`).join('')}<div class="module-row"><div>Voice / Relay<small>Next phase</small></div><span class="badge">Phase 2</span></div></section></div><section class="panel"><div class="panel-title"><h2>Getting started</h2><small>Recommended order</small></div><div class="module-row"><div>01 · Add gateways and SIM Bank<small>Physical lines and slots are created automatically.</small></div><a href="#gateways">Devices →</a></div><div class="module-row"><div>02 · Specify cards and Wire ID lines<small>Use actual identifiers from a verified profile.</small></div><a href="#sims">SIM cards →</a></div><div class="module-row"><div>03 · Connect verified adapters<small>Jobs remain queued until a device worker is available.</small></div><a href="#jobs">Job queue →</a></div></section>`;}
async function pptpPage(spec,ticket){
  const [state,devices]=await Promise.all([api('server/pptp'),api('devices?limit=500').catch(()=>null)]);
  if(ticket!==requestSerial)return;
  if(devices)cache.devices=Object.fromEntries(devices.items.map(device=>[device.id,device]));
  const content=$('#content');
  if(!state.available){
    content.innerHTML=pageHead(spec)+'<div class="notice">PPTP is unavailable. Run the native installer with <code>--with-pptp</code> on this VPS to add the service.</div>';
    return;
  }
  let live=state;
  let switching=false;
  let listenerChange=0;
  const ruleLabel=value=>({
    present:'Rule present',missing:'Rule missing',not_required:'No separate input chain',unknown:'Unavailable',
  })[value]||'Unavailable';
  const waitingLabels={serial_missing:'Use the serial number as the RADMIN ID or set it in Device setup.',
    serial_invalid:'Unsupported serial number',serial_duplicate:'Duplicate serial number',
    radmin_missing:'Configure RADMIN in Device setup.',radmin_pending:'Waiting for an accepted RADMIN registration.',
    radmin_unavailable:'The RADMIN credential is unavailable.',pending:'Waiting for account synchronization'};
  content.innerHTML=pageHead(spec)+notice()+`
    <section class="panel">
      <div class="panel-title"><h2>PPTP server</h2><div class="row-actions">
        <button id="pptp-start" type="button" hidden>Start</button>
        <button id="pptp-toggle" type="button"></button>
      </div></div>
      <div class="module-row"><span>Listener</span><span id="pptp-listener" role="status"></span></div>
      <div class="module-row"><span>PPTP server address</span><code>${esc(state.server||'—')}</code></div>
      <div class="module-row">Traffic is limited to Remote SIM, SMS Server and RADMIN on this VPS.</div>
      <p class="notice" id="pptp-diagnostic" role="status" hidden></p>
      <p class="notice" id="pptp-result" role="status" hidden></p>
    </section>
    <section class="panel" id="pptp-sim-server" hidden>
      <div class="panel-title"><h2>SIM Server over VPN</h2><a href="#connections">Device connections</a></div>
      <p class="notice" id="pptp-sim-diagnostic" role="status" hidden></p>
      <div id="pptp-sim-settings" hidden>
        <div class="module-row"><span>SIM Server address in the tunnel</span><code id="pptp-sim-address"></code></div>
        <div class="module-row"><span>Available transports</span><span id="pptp-sim-ports"></span></div>
        <div class="module-row" id="pptp-sim-device-row">
          <label>Device <select id="pptp-sim-device"></select></label>
          <button type="button" id="pptp-sim-device-setup">Open device setup</button>
        </div>
        <div id="pptp-sim-details"></div>
        <div class="module-row"><small>On GoIP, open Preferences → Remote SIM. On a SIM Bank, select Use External SIM Server → SIM Server.</small></div>
      </div>
    </section>
    <section class="panel" id="pptp-firewall">
      <div class="panel-title"><h2>VPS firewall</h2>
        <button id="pptp-firewall-apply" type="button">Apply firewall rules</button>
      </div>
      <div class="module-row"><span>Firewall backend</span><span id="pptp-firewall-backend"></span></div>
      <div class="module-row"><span>TCP 1723</span><span id="pptp-firewall-tcp"></span></div>
      <div class="module-row"><span>GRE (IP protocol 47)</span><span id="pptp-firewall-gre"></span></div>
      <div class="module-row"><small>OpenGoIP manages these rules on the VPS. Configure the provider firewall separately.</small></div>
      <p class="notice" id="pptp-firewall-result" role="status" hidden></p>
    </section>
    <section class="panel">
      <div class="panel-title"><h2>Device accounts</h2></div>
      <div class="module-row"><small>OpenGoIP creates each account from the device serial number and its RADMIN password.</small></div>
      <div id="pptp-accounts"></div>
      <p class="notice" id="pptp-accounts-result" role="status" hidden></p>
    </section>`;
  let renderedAccounts;
  function renderAccounts(){
    const peers=live.peers||[];
    const revoked=new Set(live.revoked||[]);
    const waiting=(state.waiting||[]).filter(device=>!revoked.has(device.device_id)&&
      !peers.some(peer=>peer.device_id===device.device_id));
    const rows=peers.map(peer=>`<tr><td>${esc(entityName('devices',peer.device_id))}</td>
      <td><code>${esc(peer.username)}</code></td><td>${esc(peer.address)}</td>
      <td>${badge(peer.connected==null?'unknown':peer.connected?'online':'offline')}</td>
      <td class="row-actions"><button type="button" data-pptp-revoke="${esc(peer.device_id)}">Revoke</button></td></tr>`).join('');
    const markup=(rows?`<div class="table-wrap"><table><thead><tr><th>Device</th><th>PPTP username</th><th>Tunnel IP</th>
      <th>Connection</th><th>Actions</th></tr></thead><tbody>${rows}</tbody></table></div>`:
      '<div class="module-row">No active device accounts.</div>')+
      waiting.map(device=>`<div class="module-row"><span>${esc(entityName('devices',device.device_id))}</span>
        <span>${esc(waitingLabels[device.reason])}</span></div>`).join('')+
      [...revoked].map(id=>`<div class="module-row"><span>${esc(entityName('devices',id))} · Revoked</span>
        <button type="button" data-pptp-restore="${esc(id)}">Restore access</button></div>`).join('');
    if(renderedAccounts!==markup)$('#pptp-accounts').innerHTML=renderedAccounts=markup;
  }
  const simDevice=$('#pptp-sim-device');
  const inventory=Object.values(cache.devices||{}).filter(device=>device.enabled&&['gateway','simbank'].includes(device.kind));
  for(const device of inventory)simDevice.add(new Option(device.name,device.id));
  $('#pptp-sim-device-row').hidden=!simDevice.options.length;
  simDevice.onchange=()=>renderSimSettings();
  const transportName=mode=>deviceTransports[mode]?.split(' · ')[0]||mode;
  const simSettings=state.sim_settings||{ports:{},devices:{}};
  function writeText(selector,value){
    const node=$(selector);
    if(node.textContent!==value)node.textContent=value;
  }
  function writeNotice(selector,value){
    writeText(selector,value||'');
    $(selector).hidden=!value;
  }
  function renderSimSettings(){
    const sim=live.sim_listener||{};
    const listening=sim.listening||[];
    $('#pptp-sim-server').hidden=!live.active;
    $('#pptp-sim-settings').hidden=!listening.length;
    writeNotice('#pptp-sim-diagnostic',sim.error);
    writeText('#pptp-sim-address',live.sim_server||'—');
    writeText('#pptp-sim-ports',listening.filter(mode=>simSettings.ports[mode]).map(mode=>
      `${transportName(mode)} ${simSettings.ports[mode].port}`).join(' · '));
    const id=simDevice.value;
    $('#pptp-sim-device-setup').dataset.openDeviceSetup=id;
    const config=simSettings.devices[id];
    const target=$('#pptp-sim-details');
    if(!config){
      const message=id?'Set the Remote SIM base ID, password and transport in Device setup.':'';
      writeText('#pptp-sim-details',message);
      target.className=message?'module-row':'';
      return;
    }
    target.className='';
    const port=simSettings.ports[config.transport];
    const peer=live.peers?.find(item=>item.device_id===id);
    const settings=[
      ['SIM ID',config.base_id],['Net protocol',config.transport.startsWith('udp')?'UDP':'TCP'],
      ['Firmware base port',port.base_port],['Listener port',port.port],
      ...(peer?.address?[['Device tunnel IP',peer.address]]:[]),
      ...(config.kind==='gateway'?[['SIM Data Format',config.data_format==='long'?'Long Command':'Short Command']]:[]),
      ['SIM password','Use the password in Device setup'],
      ['Encryption Key',config.transport.endsWith('_rc4')?'Use the RC4 key in Device setup':'Leave empty'],
    ];
    const content=settings.map(([label,value])=>`<div class="module-row"><span>${esc(label)}</span><code>${esc(value)}</code></div>`).join('')+
      (!listening.includes(config.transport)?'<p class="notice">The configured transport is offline. Check the Remote SIM listener for this port.</p>':'')+
      (config.source_ip&&peer?.address&&config.source_ip!==peer.address?`<p class="notice">The Remote SIM source restriction is ${esc(config.source_ip)}. Set it to the device tunnel IP ${esc(peer.address)} in Device setup.</p>`:'');
    if(target.innerHTML!==content)target.innerHTML=content;
  }
  function renderLive(){
    const phase=live.listener_state||'unknown';
    const busy=switching||['starting','stopping'].includes(phase);
    const listener=$('#pptp-listener');
    if(listener.dataset.state!==phase){
      listener.dataset.state=phase;
      listener.innerHTML=badge(phase);
    }
    writeNotice('#pptp-diagnostic',live.startup_error);
    $('#pptp-start').hidden=!live.enabled||live.active||phase==='unknown'||busy;
    $('#pptp-toggle').textContent=live.enabled?'Disable':'Enable';
    $('#pptp-toggle').disabled=busy||phase==='unknown';
    $('#pptp-firewall-apply').disabled=busy||!live.enabled||!live.active||firewallApplying;
    const firewall=live.firewall||{};
    writeText('#pptp-firewall-backend',({nftables:'nftables',ufw:'UFW',firewalld:'firewalld'})[firewall.backend]||'Unavailable');
    writeText('#pptp-firewall-tcp',ruleLabel(firewall.tcp_1723));
    writeText('#pptp-firewall-gre',ruleLabel(firewall.gre));
    renderAccounts();
    renderSimSettings();
  }
  let firewallApplying=false;
  async function refreshLive(version=listenerChange){
    let updated;
    try{
      updated=await api('server/pptp/status');
      if(!updated.available)throw new Error('The PPTP management service is unavailable.');
    }catch(error){
      updated={...live,active:false,listener_state:'unknown',startup_error:error.message,sim_listener:{},firewall:{},
        peers:(live.peers||[]).map(peer=>({...peer,connected:null}))};
    }
    if(ticket!==requestSerial||version!==listenerChange)return;
    live=updated;
    renderLive();
  }
  async function poll(){
    if(ticket!==requestSerial)return;
    if(!switching)await refreshLive();
    if(ticket===requestSerial)setTimeout(poll,3000);
  }
  renderLive();
  setTimeout(poll,3000);
  const change=async(button,path,method,body,feedback)=>{
    button.disabled=true;
    feedback.hidden=true;
    try{
      await api(path,{method,body:JSON.stringify(body)});
      if(ticket===requestSerial)await load();
    }catch(error){
      feedback.hidden=false;
      feedback.textContent=error.message;
      button.disabled=false;
    }
  };
  async function switchListener(enabled){
    listenerChange++;
    switching=true;
    live={...live,active:false,listener_state:enabled?'starting':'stopping',startup_error:null};
    writeNotice('#pptp-result',null);
    renderLive();
    try{
      await api('server/pptp',{method:'PATCH',body:JSON.stringify({enabled})});
    }catch(error){
      if(ticket===requestSerial)writeNotice('#pptp-result',error.message);
    }
    switching=false;
    if(ticket===requestSerial)await refreshLive();
  }
  $('#pptp-toggle').onclick=()=>{
    if(live.enabled&&!confirm('Disable PPTP and disconnect its devices?'))return;
    void switchListener(!live.enabled);
  };
  $('#pptp-start').onclick=()=>void switchListener(true);
  $('#pptp-firewall-apply').onclick=async ()=>{
    firewallApplying=true;
    renderLive();
    writeNotice('#pptp-firewall-result',null);
    try{
      await api('server/pptp/firewall',{method:'POST',body:'{}'});
    }catch(error){
      if(ticket===requestSerial)writeNotice('#pptp-firewall-result',error.message);
    }
    firewallApplying=false;
    if(ticket===requestSerial)await refreshLive();
  };
  $('#pptp-accounts').onclick=event=>{
    const button=event.target.closest('button');
    const id=button?.dataset.pptpRestore||button?.dataset.pptpRevoke;
    if(!id)return;
    const revoke=Boolean(button.dataset.pptpRevoke);
    if(!revoke||confirm('Revoke this PPTP account? This disconnects active PPTP tunnels.')){
      void change(button,`server/pptp/peers/${encodeURIComponent(id)}`,revoke?'DELETE':'POST',{},$('#pptp-accounts-result'));
    }
  };
}

const networkFilters={domain:'CS',roaming:'',site_id:'',home_plmn:'',serving_plmn:''};
async function connectionPage(spec,ticket){
  const query=new URLSearchParams(location.hash.split('?')[1]||'');
  const {items}=await api('device-connections?'+query);
  if(ticket!==requestSerial)return;
  const option=(value,label,key)=>`<option value="${value}" ${query.get(key)===value?'selected':''}>${label}</option>`;
  const services={radmin:'RADMIN',sms:'SMS Server',sim:'Remote SIM',provision:'Auto-provision'};
  const results={accepted:'Accepted',rejected:'Rejected',closed:'Closed',pending:'Awaiting SIM path',observed:'Observed'};
  const reasons={invalid_frame:'Invalid packet format',incomplete_frame:'Incomplete packet',
    tcp_frame_timeout:'Timed out while reading a TCP frame',
    tcp_header_timeout:'Timed out while reading the TCP header',
    tcp_transport_timeout:'TCP connection timed out',
    tcp_peer_reset:'Peer reset the TCP connection',
    unsupported_message:'Unsupported message',unknown_endpoint:'Wire ID not configured',
    transport_mismatch:'Transport mismatch',source_mismatch:'Source address mismatch',
    credential_unavailable:'Credential unavailable',signature_mismatch:'SIM password or signature mismatch',
    encrypted_frame:'Encrypted packet could not be read',endpoint_mismatch:'Endpoint changed on this connection',
    stale_connection:'Newer connection is active',registration_required:'Register before sending a SIM command',
    card_reset_pending:'SIM reset requested. The card path is unavailable.',peer_type_pending:'Peer type requested. The card path is unavailable.',
    gateway_diagnostic:'Gateway diagnostic report',gateway_sms_id:'Gateway reported its SMS Client ID',
    module_login:'Gateway reported GSM login',module_logout:'Gateway reported GSM logout',
    module_call_state:'Gateway reported call state',
    peer_type_relay:'Peer type message forwarded',card_reset_relay:'SIM reset forwarded to bank',
    card_reset_in_progress:'Waiting for the SIM Bank response to the first reset',
    card_reset_repeat_relay:'Repeated reset from GoIP forwarded to SIM Bank',
    card_data_relay:'First SIM data forwarded to gateway',
    bank_slot_response_timeout:'Selected SIM Bank slot stopped responding',
    bank_slot_reset_timeout:'SIM Bank reset response timed out',
    bank_registration_timeout:'SIM Bank sent startup reports and the slot registration timed out',
    bank_reset_tcp_acked:'SIM Bank TCP acknowledged the complete reset request',
    bank_reset_tcp_unacked:'TCP acknowledgment of the complete reset was pending at timeout',
    bank_card_tcp_acked:'SIM Bank TCP acknowledged the card request',
    bank_card_tcp_unacked:'TCP acknowledgment of the card request was pending at timeout',
    bank_card_repeat_tcp_acked:'SIM Bank TCP acknowledged the latest repeated card request',
    bank_card_repeat_tcp_unacked:'TCP acknowledgment of the latest repeated card request was pending at timeout',
    bank_sim_change_report:'SIM Bank reported a card change',
    bank_sim_unavailable_report:'SIM Bank reported the card unavailable',
    bank_enable_report:'SIM Bank reported its slot enabled',
    bank_slot_enable_sent:'Sent C92 to enable the registered SIM Bank slot',
    bank_imsi_report:'SIM Bank sent an IMSI report',
    bank_iccid_report:'SIM Bank sent an ICCID report',
    bank_card_unavailable_relay:'Card unavailable report forwarded to GoIP',
    bank_binding_lost_sent:'Sent binding loss to GoIP',
    bank_unbound_sent:'Sent unbound state to GoIP after SIM Bank path loss',
    bank_slot_disconnected:'SIM Bank slot TCP session closed',
    bank_slot_idle_timeout:'SIM Bank slot stopped sending Remote SIM traffic',
    bank_slot_frame_rejected:'SIM Bank slot TCP session closed after a rejected frame',
    bank_reset_response_relay:'SIM Bank reset response forwarded to gateway',
    bank_identity_refresh:'SIM Bank is reporting its card identifiers again',
    card_request_relay:'First card command forwarded to SIM Bank',card_response_relay:'First card command response forwarded to gateway',
    card_get_response_pending:'Repeated GET RESPONSE received while the SIM Bank reply is pending',
    card_get_response_tcp_pending:'Repeat held while TCP delivery of the first GET RESPONSE is pending',
    card_get_response_repeat_relay:'Repeated file GET RESPONSE from GoIP forwarded to SIM Bank',
    card_get_response_cached_relay:'Saved file GET RESPONSE reply sent again to GoIP',
    relay_database_unavailable:'Database check timed out for a Remote SIM frame',
    softsim_peer_type:'SoftSIM answered the peer type request',
    binding_ready_sent:'Sent binding state to GoIP',
    modem_restart_for_binding:'Modem restart sent for the assignment',
    modem_restart_after_peer_type:'Modem restart sent after the peer type reply',
    gateway_sim_disconnected:'GoIP line TCP session closed',
    sim_assignment_reconnect:'The server closed this TCP session to start the new SIM assignment',
    gateway_sim_idle_timeout:'GoIP line stopped sending Remote SIM traffic',
    gateway_sim_frame_rejected:'GoIP line TCP session closed after a rejected frame',
    softsim_atr:'SoftSIM answered the reset request',softsim_data:'SoftSIM sent a SIM identifier',
    softsim_exchange_closed:'The SoftSIM exchange closed. Check the gateway transport profile.',
    bank_slot_idle_timeout:'The server closed the idle SIM Bank TCP session',
    bank_startup_data_ignored:'SIM Bank sent card data before slot registration',
    bank_startup_data_observed:'SIM Bank sent card data before slot registration',
    radmin_registration_invalid:'RADMIN credentials or registration format did not match',
    sms_registration_invalid:'SMS Server credentials or registration format did not match',
    sms_event_invalid:'SMS Server credentials or inbound event format did not match',
    sms_received:'Incoming SMS saved',ussd_notification:'USSD notification saved'};
  const reportedRoles={1:'SIM Bank slot',2:'GoIP line'};
  $('#content').innerHTML=pageHead(spec)+`<section class="panel">
    <form class="toolbar" id="connection-filters">
      <label>Device<select name="device_id" aria-label="Device"><option value="">All devices</option>${Object.values(cache.devices||{}).map(device=>
        option(esc(device.id),esc(device.name),'device_id')).join('')}</select></label>
      <label>Service<select name="service" aria-label="Service"><option value="">All services</option>${Object.entries(services).map(([value,label])=>
        option(value,label,'service')).join('')}</select></label>
      <label>Result<select name="result" aria-label="Result"><option value="">All results</option>${Object.entries(results).map(([value,label])=>
        option(value,label,'result')).join('')}</select></label>
      <button class="primary" type="submit">Apply filters</button>
    </form>
    ${items.length?`<div class="table-wrap"><table class="connection-log">
      <thead><tr>${['Last event','Device','Service','Result','Details','Source IPv4','Source port','Events'].map(name=>`<th scope="col">${name}</th>`).join('')}</tr></thead>
      <tbody>${items.map(item=>`<tr>
        <td>${date(item.last_at)}</td><td>${esc(item.device_name||'Unknown device')}${item.endpoint?' · '+item.endpoint:''}</td>
        <td>${services[item.service]}<small>${esc(item.transport.toUpperCase().replace('_',' + '))}</small></td>
        <td><span class="badge ${item.result==='accepted'?'good':item.result==='rejected'?'bad':item.result==='pending'?'warn':''}">${results[item.result]}</span></td>
        <td>${esc(reasons[item.reason]||item.reason||'—')}${Number.isInteger(item.wire_id)?
          `<small>Reported ${reportedRoles[item.native_role]||'endpoint'} ${item.wire_id}${Number.isInteger(item.native_command)?' · Message '+item.native_command:''}${item.native_payload_bytes>0?' · '+item.native_payload_bytes+' bytes':''}</small>`:''}</td>
        <td><code>${esc(item.peer_ip)}</code></td><td>${esc(item.peer_port??'—')}</td><td>${item.count}</td>
      </tr>`).join('')}</tbody></table></div>`:'<div class="empty"><h3>No connection events</h3><p>Events appear after a listener receives a registration.</p></div>'}
  </section>`;
}
const legFindings={owner_not_reported:['Owner end not reported','warn'],card_not_reported:['Card device end not reported','warn'],
  open:['Open',''],outcome_unknown:['Outcome unknown','bad']};
const legClosers={local:'This end',remote:'The other end',channel:'Channel lost',restart:'Node restarted'};
const legReasons={normal:'Normal close',card_lost:'Card lost',line_lost:'Line lost',path_degraded:'Path degraded',
  grant_expired:'Grant expired',grant_revoked:'Grant revoked',superseded:'Newer generation',unsent:'OPEN not sent',
  open_ack_invalid:'Invalid OPEN_ACK',channel_lost:'Channel lost',node_restarted:'Node restarted',
  bank_slot_reset_timeout:'SIM Bank reset response timed out',bank_slot_response_timeout:'SIM Bank slot stopped responding'};
function when(value){return esc(date(value));}
function nodeId(value){return value?`<code title="${esc(value)}">${esc(value.slice(0,8))}</code>`:'—';}
function legFindingBadges(found){return found.length?found.map(name=>{const [label,cls]=legFindings[name]||[name,''];
  return `<span class="badge ${cls}">${esc(label)}</span>`;}).join(' '):'<span class="badge good">Ended</span>';}
function legFacts(end){
  const path=end.path?`RTT ${Math.round(end.path.rtt_us/1000)} ms · ${end.path.samples} samples · ${end.path.lost} lost`:'';
  return esc(['Epoch '+end.epoch,end.delivery&&('Delivery mode '+end.delivery),end.bank_lost===true&&'Bank lost',
    end.exchange_open===true&&'Card exchange open',path].filter(Boolean).join(' · '));
}
function legState(end){return end.closed_at?`${esc(legClosers[end.closed_by]||end.closed_by)} · ${esc(legReasons[end.close_reason]||end.close_reason)}`:
  end.live_at?'Live':'Opening';}
function legTime(end){return end.closed_at?'Closed '+when(end.closed_at):end.live_at?'Live since '+when(end.live_at):'Opened '+when(end.opened_at);}
function legEnd(end){
  if(!end)return '<span class="muted">Not reported</span>';
  return `${legState(end)}<small>${legTime(end)} · node ${nodeId(end.node)}</small><small>${legFacts(end)}</small>`;
}
async function nodeRoutesPage(spec,ticket){
  const query=new URLSearchParams(location.hash.split('?')[1]||'');
  const route=query.get('route');
  if(route){
    const data=await api('node-link-routes/'+encodeURIComponent(route)+'?limit=100');
    if(ticket!==requestSerial)return;
    $('#content').innerHTML=pageHead({...spec,title:'Node Link route '+esc(data.name),desc:'Route '+esc(data.route_id)+'. Newest generations first.'})+`<section class="panel">
      <div class="panel-title"><h2>Binding</h2><a href="#node-routes">All routes</a></div>
      <div class="detail-grid node-route-binding"><div><small>Gateway node</small><p>${nodeId(data.gateway_node)}</p></div>
        <div><small>SIM node</small><p>${nodeId(data.sim_node)}</p></div><div><small>Current generation</small><p>${esc(data.generation)}</p></div>
        <div><small>State</small><p>${data.released_at?'Released '+when(data.released_at):'Active'}</p></div></div></section>
      <section class="panel"><div class="panel-title"><h2>Generations</h2><small>Owner end at the gateway node, card device end at the SIM node</small></div>
      ${data.generations.length?`<div class="table-wrap"><table class="connection-log" id="route-generations">
        <thead><tr>${['Generation','Issued','Owner end','Card device end','Findings'].map(name=>`<th scope="col">${name}</th>`).join('')}</tr></thead>
        <tbody>${data.generations.map(item=>`<tr><td>${esc(item.generation)}</td>
          <td>${item.issued?`${when(item.issued.issued_at)}<small>Gateway epoch ${esc(item.issued.gateway_epoch)} · ${esc(item.issued.renewals)} renewals</small><small>${item.issued.transit_node?'Transit '+nodeId(item.issued.transit_node):'Direct'}</small>`:'<span class="muted">Not issued here</span>'}</td>
          <td>${legEnd(item.owner)}</td><td>${legEnd(item.card)}</td><td>${legFindingBadges(item.findings)}</td></tr>`).join('')}</tbody></table></div>`:
        '<div class="empty"><h3>No generations</h3><p>The gateway node has not opened this route, or its generations ended long ago. The records of a generation are kept for 30 days after its last grant ends and both ends report it closed.</p></div>'}</section>`;
    return;
  }
  query.set('offset',offset);
  const data=await api('node-link-routes?'+query);
  if(ticket!==requestSerial)return;
  const states={active:'Active',released:'Released'};
  const end=item=>`${nodeId(item.node)} · ${esc(item.wire_id)}<small>${item.heartbeat_at?'Heartbeat '+when(item.heartbeat_at):'No heartbeat'}${item.epoch?' · epoch '+esc(item.epoch):''}</small>`;
  $('#content').innerHTML=pageHead(spec)+`<section class="panel">
    <form class="toolbar" id="node-route-filters">
      <label>State<select name="state" aria-label="State"><option value="">All routes</option>${Object.entries(states).map(([value,label])=>
        `<option value="${value}" ${query.get('state')===value?'selected':''}>${label}</option>`).join('')}</select></label>
      <button class="primary" type="submit">Apply filters</button><span class="count">${esc(data.total)} ${data.total===1?'route':'routes'}</span>
    </form>
    ${data.items.length?`<div class="table-wrap"><table class="connection-log" id="node-routes">
      <thead><tr>${['Route','Gateway node · line','SIM node · slot','Transit','Generation','Newest generation','State'].map(name=>`<th scope="col">${name}</th>`).join('')}</tr></thead>
      <tbody>${data.items.map(item=>`<tr>
        <td><a href="#node-routes?route=${encodeURIComponent(item.route_id)}">${esc(item.name)}</a><small>Route ${esc(item.route_id)}</small></td>
        <td>${end(item.gateway)}</td><td>${end(item.sim)}</td><td>${item.transit_node?nodeId(item.transit_node):'Direct'}</td>
        <td>${esc(item.generation)}</td>
        <td>${item.latest?`${legFindingBadges(item.latest.findings)}<small>Generation ${esc(item.latest.generation)}${item.latest.owner?.closed_at?' · '+esc(legReasons[item.latest.owner.close_reason]||item.latest.owner.close_reason):''}</small>`:'<span class="muted">No generation records</span>'}</td>
        <td>${item.released_at?`<span class="badge">Released</span><small>${when(item.released_at)}</small>`:'<span class="badge good">Active</span>'}</td>
      </tr>`).join('')}</tbody></table></div>
    <div class="pager"><button data-page="prev" ${offset===0?'disabled':''}>Previous</button><button data-page="next" ${offset+50>=data.total?'disabled':''}>Next</button></div>`:
    '<div class="empty"><h3>No Node Link routes</h3><p>Routes are bindings at the Node Link authority. Add one with <code>opengoip-admin node-binding-add</code> on the authority host.</p></div>'}
  </section>`;
}
async function nodeLegsPage(spec,ticket){
  const query=new URLSearchParams(location.hash.split('?')[1]||'');
  query.set('limit',50);query.set('offset',offset);
  const data=await api('node-link-legs?'+query);
  if(ticket!==requestSerial)return;
  const roles={owner:'Owner end',card:'Card device end'};
  const select=(name,label,all,choices)=>`<label>${label}<select name="${name}" aria-label="${label}"><option value="">${all}</option>${Object.entries(choices).map(([value,text])=>
    `<option value="${value}" ${query.get(name)===value?'selected':''}>${esc(text)}</option>`).join('')}</select></label>`;
  const record=item=>({...item,path:item.path_samples?{rtt_us:item.path_rtt_us,samples:item.path_samples,lost:item.path_lost}:null});
  $('#content').innerHTML=pageHead(spec)+`<section class="panel">
    <form class="toolbar" id="node-leg-filters">
      ${select('role','Role','Both ends',roles)}${select('closed_by','Ended by','Any end',legClosers)}
      <label>Route<input name="route_id" inputmode="numeric" pattern="[0-9]{1,19}" value="${esc(query.get('route_id')||'')}" aria-label="Route"></label>
      <label><input type="checkbox" name="open" value="1" ${query.get('open')?'checked':''}> Open legs only</label>
      <button class="primary" type="submit">Apply filters</button><span class="count">${esc(data.total)} ${data.total===1?'record':'records'}</span>
    </form>
    ${data.items.length?`<div class="table-wrap"><table class="connection-log" id="node-legs">
      <thead><tr>${['Opened','Route','End','Local device','Peer node','State','Details','Authority'].map(name=>`<th scope="col">${name}</th>`).join('')}</tr></thead>
      <tbody>${data.items.map(item=>`<tr>
        <td>${when(item.opened_at)}</td>
        <td>${esc(item.binding||'Route '+item.route_id)}<small>${item.binding?'Route '+esc(item.route_id)+' · ':''}Generation ${esc(item.generation)}</small></td>
        <td>${roles[item.role]}<small>Epoch ${esc(item.epoch)}</small></td>
        <td>${esc(item.device_name||'Unknown device')}<small>${item.role==='owner'?'Line':'Slot'} ${esc(item.endpoint)} · wire ${esc(item.role==='owner'?item.gateway_wire_id:item.sim_wire_id)}</small></td>
        <td>${nodeId(item.peer_node)}<small>${item.transit_node?'Through a transit node':'Direct'}</small></td>
        <td>${legState(item)}<small>${legTime(item)}</small></td>
        <td><small>${legFacts(record(item))}</small>${item.observed?`<small>Observed ${esc(item.observed)}</small>`:''}</td>
        <td>${item.reported?'<span class="badge good">Reported</span>':'<span class="badge warn">Not reported yet</span>'}</td>
      </tr>`).join('')}</tbody></table></div>
    <div class="pager"><button data-page="prev" ${offset===0?'disabled':''}>Previous</button><button data-page="next" ${offset+50>=data.total?'disabled':''}>Next</button></div>`:
    '<div class="empty"><h3>No leg records</h3><p>This node records each card leg it holds as owner end or card device end, and keeps a record for 30 days after the leg ends.</p></div>'}
  </section>`;
}
let networkRequest=0;
const networkDomains={CS:'Voice (CS)',PS:'Mobile data (PS)',EPS:'LTE (EPS)',unspecified:'Other reports'};

function networkMark(state,domain,serving,homeOperator,asOf,gateway){
    const titles={registered_home:'Registered home',registered_roaming:'Registered roaming',registered:'Registered',searching:'Searching',
        denied:'Registration denied',not_registered:'Unregistered',conflict:'Conflicting sources',unknown:'No registration report'};
    const showGateway=domain==='CS'&&state.registration_state==='unknown'&&
        ['registered','not_registered','awaiting_sim_report'].includes(gateway?.gsm_state);
    const report=state.report;
    const stamp=report&&(report.observed_at||report.received_at);
    const stale=state.roaming_badge==='stale';
    const age=stamp?Math.max(0,Math.round((new Date(asOf)-new Date(stamp))/1000)):null;
    const name=stale?'Last observed roaming':'Roaming';
    const tooltip=[name,'Serving PLMN '+(serving||'unknown'),'Home operator '+(homeOperator||'unknown'),
        networkDomains[domain],stamp||'Unknown time',report?.source||'Unknown source',stale&&age!==null?age+' seconds old':'']
        .filter(Boolean).join(' · ');
    const tone={registered_home:'good',registered_roaming:'good',registered:'good',searching:'warn',denied:'bad'}[state.registration_state]||'';
    const policy=state.policy?.alert?'<span class="badge bad">Roaming policy blocked</span>':'';
    const mark=state.roaming_badge?'<span class="badge network-r '+(stale?'network-stale':'')+
        '" aria-label="'+esc(name)+'" title="'+esc(tooltip)+'">R</span>':'';
    const registration=showGateway?badge(gateway.gsm_state):
        '<span class="badge '+tone+'">'+esc(titles[state.registration_state])+'</span>';
    const roaming=state.registration_state==='registered'?'<span class="badge">Roaming unknown</span>':'';
    const gatewayTime=state.registration_observed_at||(showGateway?gateway.observed_at:null);
    return '<div class="network-marks">'+registration+roaming+mark+policy+'</div>'+
        (gatewayTime?'<small>Gateway report · '+esc(date(gatewayTime))+'</small>':'');
}

async function networkPanel(ticket){
    const attempt=++networkRequest;
    const params = new URLSearchParams(Object.entries(networkFilters).filter(([,value])=>value));
    try{
        const [data,sites]=await Promise.all([api('network/summary?limit=100&'+params),api('sites?limit=500')]);
        if(ticket!==requestSerial||attempt!==networkRequest||route()!=='lines')return;
        const choices=(name,label,options)=>'<label>'+esc(label)+'<select name="'+name+'">'+
            options.map(([id,text])=>'<option value="'+esc(id)+'" '+(networkFilters[name]===id?'selected':'')+'>'+
                esc(text)+'</option>').join('')+'</select></label>';
        const plmn=(name,label)=>'<label>'+label+'<input name="'+name+'" value="'+esc(networkFilters[name])+
            '" inputmode="numeric" pattern="[0-9]{5,6}"></label>';
        const form='<form id="network-filters" class="network-filters">'+
            choices('domain','Network service',Object.entries(networkDomains))+
            choices('roaming','Roaming state',[['','All'],['home','Home'],['roaming','Roaming'],['unknown','Unknown'],['conflict','Conflict']])+
            choices('site_id','Site',[['','All sites'],...sites.items.map(site=>[site.id,site.name])])+
            plmn('home_plmn','Home network code')+plmn('serving_plmn','Serving network code')+'<button>Apply filters</button></form>';
        const rows=data.items.map(item=>'<tr><td>'+esc(item.gateway)+' · '+esc(item.ordinal)+'</td><td>'+
            esc(item.site||'Unknown')+'</td><td>'+esc(item.sim_alias||'—')+'</td><td>'+esc(item.home_plmn||'—')+
            '</td><td>'+esc(item.serving_plmn||'—')+'</td><td>'+
            networkMark(item,data.domain,item.serving_plmn,item.home_operator,data.as_of,item.gateway_report)+'</td></tr>').join('');
        const section=document.createElement('section');
        section.id='network-panel';
        section.className='panel';
        section.innerHTML='<div class="panel-title"><div><h2>Network observations</h2><small>'+
            esc(networkDomains[data.domain]+' · '+data.total+' lines · '+date(data.as_of))+'</small></div>'+
            '<a href="/api/v1/network/export?'+esc(params.toString())+'">Download CSV</a></div>'+form+
            (rows?'<div class="table-wrap"><table><thead><tr><th>Gateway and line</th><th>Site</th><th>SIM</th>'+
                '<th>Home network code</th><th>Serving network code</th><th>Registration</th></tr></thead><tbody>'+rows+
                '</tbody></table></div>':'<div class="empty">No matching lines.</div>');
        const previous=$('#network-panel');
        if(previous)previous.replaceWith(section);else $('#content').append(section);
    }catch(error){
        if(error.status!==404&&ticket===requestSerial&&attempt===networkRequest)toast(error.message);
    }
}

function networkRadio(report){
    if(!report)return '';
    const value=report.values, items=[];
    if(value.rat)items.push(value.rat);
    for(const [field,label] of [['lac','LAC'],['tac','TAC']])
        if(value[field])items.push(label+' '+value[field].hex+' ('+value[field].bits+' bits)');
    if(value.cell)items.push('Cell '+value.cell.value_hex+' ('+value.cell.bits+' bits)');
    if(value.signal?.value!==undefined&&value.signal.value!==null)
        items.push('Signal '+({le:'≤ ',ge:'≥ '}[value.signal.bound]||'')+value.signal.value+' '+value.signal.unit);
    if(!items.length)return '';
    return '<p class="muted">'+esc(items.join(' · ')+' · '+report.source+
        (report.freshness?' · '+report.freshness:''))+'</p>';
}

const cardExchangeTime=new Intl.DateTimeFormat('en-GB',{day:'2-digit',month:'2-digit',hour:'2-digit',
    minute:'2-digit',second:'2-digit',fractionalSecondDigits:3,timeZone:'Europe/Moscow'});
const cardExchangeNotes={
    fragment:['Data fragment','Unclassified bytes in the card exchange.'],
    procedure:['Procedure byte','Controls the T=0 transfer of command or response data.'],
    reset:['Reset','Restarts communication with the card and requests its Answer to Reset.'],
    atr:['ATR','Answer to Reset. Reports the card convention and supported protocols.'],
    pps:['PPS','Negotiates or confirms the protocol and transmission parameters after reset.'],
    repeat:['GET RESPONSE repeated','The server forwarded a repeat received from GoIP.'],
};
const gsmFileNames={
    '3F00':'MF','7F10':'DF.TELECOM','7F20':'DF.GSM','2FE2':'EF.ICCID','6F07':'EF.IMSI',
    '6F20':'EF.Kc','6F30':'EF.PLMNsel','6F31':'EF.HPPLMN','6F38':'EF.SST','6F3C':'EF.SMS',
    '6F40':'EF.MSISDN','6F42':'EF.SMSP','6F43':'EF.SMSS','6F46':'EF.SPN','6F52':'EF.KcGPRS','6F53':'EF.LOCIGPRS',
    '6F74':'EF.BCCH','6F78':'EF.ACC','6F7B':'EF.FPLMN','6F7E':'EF.LOCI','6FAD':'EF.AD',
    '6FB5':'EF.eMLPP',
};
const cardFilePurposes={
    'EF.ICCID (2FE2)':'the file that stores the card serial number',
    'EF.SMSP (6F42)':'SMS parameters including the service centre address',
    'EF.SMSS (6F43)':'the SMS message reference and memory capacity status',
    'EF.BCCH (6F74)':'the stored GSM broadcast channel list',
    'EF.eMLPP (6FB5)':'the provisioned call priority and fast setup levels',
};
const cardStatusNotes={
    '90 00':'Command completed successfully.',
    '62 82':'The end of the file or record was reached before the requested length.',
    '67 00':'Wrong command length.',
    '69 82':'Security status does not satisfy the command requirements.',
    '69 85':'Conditions of use are not satisfied.',
    '6A 82':'File or application not found.',
    '6A 83':'Record not found.',
    '6A 86':'Incorrect command parameters P1 or P2.',
    '6B 00':'Wrong parameters P1 or P2.',
    '6D 00':'Instruction code is not supported.',
    '6E 00':'Command class is not supported.',
    '93 00':'The SIM Toolkit is busy. The card did not execute this command.',
    '94 00':'No elementary file is selected.',
    '94 02':'Address is out of range.',
    '94 04':'File or search pattern not found.',
    '94 08':'The selected file is incompatible with the command.',
    '98 04':'An access condition was not met, or verification or authentication failed.',
};

function cardStatusMeaning(code){
    if(Object.hasOwn(cardStatusNotes,code))return cardStatusNotes[code];
    const [sw1,sw2]=String(code).split(' ');
    if(!/^[0-9A-F]{2}$/.test(sw2))return '';
    if(sw1==='9F'||sw1==='61'){
        const remaining=parseInt(sw2,16);
        return remaining?`${remaining} response bytes are available for GET RESPONSE.`:
            'Response data is available for GET RESPONSE.';
    }
    if(sw1==='6C')return `Wrong response length. The card requests ${parseInt(sw2,16)||256} bytes.`;
    if(sw1==='91')return 'Command completed successfully. A proactive SIM command is available for FETCH.';
    if(sw1==='62'||sw1==='63')return 'The card completed the command with a warning.';
    return '';
}

function cardSelectFile(item,cla,header){
    if(!/^(?:A0|00|80) A4 00 00 02 [0-9A-F]{2} [0-9A-F]{2}$/.test(item.wire_hex||'')||
        !item.wire_hex.startsWith(header+' '))return '';
    const fid=item.wire_hex.slice(-5).replace(' ','');
    // The GSM names apply to the legacy A0 class. A UICC can reuse a file ID.
    const known=Object.hasOwn(gsmFileNames,fid)&&(cla==='A0'||['3F00','2FE2','6F3C','6F42','6F43'].includes(fid));
    return known?`${gsmFileNames[fid]} (${fid})`:`file ${fid}`;
}

function describeCardExchange(items){
    let selected='',pendingSelection=null;
    return items.map(item=>{
        if(item.kind==='status'){
            if(pendingSelection!==null){
                selected=/^(?:90 00|(?:61|91|9F) [0-9A-F]{2})$/.test(item.code)?pendingSelection:'';
                pendingSelection=null;
            }
            return [item.wire_hex&&item.bytes>2?'APDU response':'Status word',cardStatusMeaning(item.code)];
        }
        if(item.kind==='reset'||item.kind==='atr'||item.kind==='fragment'){
            selected='';
            pendingSelection=null;
        }
        if(item.kind==='procedure'&&item.wire_hex==='60')return ['Procedure byte','The card requests more processing time.'];
        if(item.kind!=='command')return Object.hasOwn(cardExchangeNotes,item.kind)?cardExchangeNotes[item.kind]:['Card exchange',''];

        const previousSelection=pendingSelection;
        pendingSelection=null;
        const header=item.code;
        if(!/^(?:A0|00|80)(?: [0-9A-F]{2}){4}$/.test(header||''))return ['APDU command',''];
        const [cla,ins,p1,p2,p3]=header.split(' ');
        const length=parseInt(p3,16);
        const file=selected||'the selected file';
        switch(ins){
        case 'A4':
            pendingSelection=cardSelectFile(item,cla,header);
            if(!pendingSelection)return ['SELECT','Selects a file, directory, or application.'];
            if(previousSelection===pendingSelection)return ['SELECT',`Repeats selection of ${pendingSelection} before a status word was observed.`];
            const purpose=Object.hasOwn(cardFilePurposes,pendingSelection)?`, ${cardFilePurposes[pendingSelection]}`:'';
            return ['SELECT',`Selects ${pendingSelection}${purpose}.`];
        case 'C0': return ['GET RESPONSE',`Requests up to ${length||256} bytes from the preceding command.`];
        case 'B0':
        case 'D6': {
            const high=parseInt(p1,16),low=parseInt(p2,16);
            const shortId=cla!=='A0'&&(high&0x80);
            const offset=shortId?low:(high<<8)+low;
            const target=shortId?`short file ID ${high&0x1f}`:file;
            return ins==='B0'?['READ BINARY',`Reads up to ${length||256} bytes at offset ${offset} in ${target}.`]:
                ['UPDATE BINARY',`Writes ${length} bytes at offset ${offset} in ${target}.`];
        }
        case 'B2':
        case 'DC': {
            const record=(parseInt(p2,16)&7)===4&&p1!=='00'?`record ${parseInt(p1,16)}`:'a record';
            return ins==='B2'?['READ RECORD',`Reads up to ${length||256} bytes from ${record} in ${file}.`]:
                ['UPDATE RECORD',`Writes ${length} bytes to ${record} in ${file}.`];
        }
        case 'F2': return ['STATUS','Requests status information for the current card application or directory.'];
        case '88': return cla==='A0'?['RUN GSM ALGORITHM','Processes a network challenge for GSM authentication.']:
            ['AUTHENTICATE','Passes a network challenge to the selected card application.'];
        default: return ['APDU command',`Instruction ${ins}. Its action depends on the card application.`];
        }
    });
}

function atrDetails(atr,source,observedAt){
    if(!atr)return '<p class="muted">No ATR has been observed for this card.</p>';
    return '<p><code>'+esc(atr.match(/../g).join(' '))+'</code></p><p class="muted">'+
        esc(({softsim:'SoftSIM template',sim_bank:'SIM Bank',pcsc:'PC/SC'})[source]+
            (observedAt?' · '+date(observedAt):''))+'</p>';
}

function cardDiagnosticsSection(id,{apdu=false,simId=''}={}){
    return `<section class="card-diagnostics${apdu?' apdu-diagnostics':''}" data-card-diagnostics="${esc(id)}" data-assigned-sim="${esc(simId)}">
      <h3>${apdu?'APDU exchange':'ATR'}</h3>
      ${apdu?'<button type="button" class="small" data-card-diagnostics-refresh>Refresh APDU</button>':''}
      <div data-diagnostics-output aria-live="polite"><p class="muted">Loading…</p></div></section>`;
}

async function showCardDiagnostics(pane){
    const output=pane.querySelector('[data-diagnostics-output]');
    const refresh=pane.querySelector('[data-card-diagnostics-refresh]');
    if(refresh)refresh.disabled=true;
    try{
        const path=encodeURIComponent(pane.dataset.cardDiagnostics);
        const simId=pane.dataset.assignedSim;
        const scope=simId?'?'+new URLSearchParams({sim_id:simId}):'';
        const result=await api(refresh?'lines/'+path+'/apdu'+scope:'sims/'+path+'/atr');
        if(!pane.isConnected||!$('#modal').open)return;
        if(!refresh){
            output.innerHTML=atrDetails(result.atr,result.source,result.observed_at);
            return;
        }
        const descriptions=describeCardExchange(result.items);
        const rows=result.items.map((item,index)=>{
            const [label,meaning]=descriptions[index];
            const hex=item.wire_hex||item.code;
            return `<tr role="row"><td role="cell"><time datetime="${esc(item.at)}">${esc(cardExchangeTime.format(new Date(item.at)))}</time>
                <small>${item.direction==='to_card'?'GoIP → SIM':'SIM → GoIP'}</small></td>
                <td role="cell"><strong>${esc(label)}</strong>${meaning?`<span class="card-exchange-meaning">${esc(meaning)}</span>`:''}</td>
                <td role="cell">${hex?`<code>${esc(hex)}</code>`:'—'}<small>${esc(item.bytes)} ${item.bytes===1?'byte':'bytes'}</small></td></tr>`;
        }).reverse().join('');
        const pathState=result.previous_assignment?'Previous assignment':result.connected?'Current SIM path':'Closed SIM path';
        output.innerHTML=rows?'<p class="muted">'+pathState+
            ' · Newest first</p><table class="card-exchange" role="table"><thead role="rowgroup"><tr role="row">'+
            '<th scope="col" role="columnheader">Time / Direction</th><th scope="col" role="columnheader">Operation</th>'+
            '<th scope="col" role="columnheader">Hex</th></tr></thead><tbody role="rowgroup">'+rows+
            '</tbody></table>':'<p class="muted">No APDU exchange has been recorded for this assignment.</p>';
    }catch(error){
        if(pane.isConnected)output.textContent=error.status===404?
            'Card diagnostics are unavailable for this record.':error.message;
    }finally{
        if(refresh)refresh.disabled=false;
    }
}

async function showNetworkDetail(id){
    const table=specs[route()].table;
    if(table!=='lines'&&table!=='sims')return;
    const body=$('#modal-content .modal-body');
    try{
        const result=await api(table+'/'+encodeURIComponent(id)+(table==='lines'?'/network':'/operator-resolution'));
        if(!body?.isConnected||!$('#modal').open)return;
        const network=table==='lines'?result:result.network;
        const subscription=result.subscription;
        const details=['<h3>Network details</h3>'];
        const home=[subscription.home_operator,subscription.home_plmn].filter(Boolean).join(' · ');
        if(home)details.push('<p>SIM home network · '+esc(home)+'</p>');
        if(subscription.brand)details.push('<p>Subscription brand '+esc(subscription.brand.brand)+'</p>');
        if(network){
            if(network.serving.plmn)details.push('<p>Serving network code · '+esc(network.serving.plmn)+'</p>');
            if(network.site)details.push('<p>Gateway site · '+esc(network.site)+'</p>');
            if(network.provider_country)details.push('<p>SIM source country · '+esc(network.provider_country)+'</p>');
            let hasReport=false;
            for(const [domain,state] of Object.entries(network.domains)){
                const gatewayVoice=domain==='CS'&&['registered','not_registered'].includes(network.gateway_report?.gsm_state);
                if(!state.report&&!gatewayVoice)continue;
                hasReport=true;
                details.push('<p>'+esc(networkDomains[domain])+'</p>'+networkMark(state,domain,network.serving.plmn,
                    subscription.home_operator,network.as_of,network.gateway_report)+networkRadio(state.report&&
                        {...state.report,freshness:state.report_freshness||state.freshness}));
            }
            if(!hasReport)details.push('<p class="muted">'+(network.gateway_report?.gsm_state==='awaiting_sim_report'?
                'Waiting for a network report for the assigned SIM.':'No network registration reports.')+'</p>');
            for(const report of network.diagnostics)details.push(networkRadio(report));
        }else details.push('<p>No observed line binding.</p>');
        body.insertAdjacentHTML('beforeend','<section class="network-detail">'+details.join('')+'</section>');
    }catch(error){
        if(error.status!==404&&body?.isConnected)toast(error.message);
    }
}

let currentRows=[];
async function listPage(s,ticket=requestSerial){
  const params=new URLSearchParams({q:search,offset,limit:50});
  if(s.filter){const [key,value]=s.filter.split('=');params.set(key,value);}
  const traffic=summaryEnabled&&['messages','ussd'].includes(s.table);
  const trafficQuery=new URLSearchParams(location.hash.split('?')[1]||'');
  if(s.table==='slots'&&trafficQuery.get('device_id'))params.set('device_id',trafficQuery.get('device_id'));
  const bindingHistory=s.table==='bindings'&&trafficQuery.get('history')==='1';
  if(s.table==='bindings'&&!bindingHistory)params.set('active','1');
  const history=s.table==='bindings'?
    `<a href="#bindings${bindingHistory?'':'?history=1'}">${bindingHistory?'Current assignments':'Show history'}</a>`:'';
  if(traffic){
    for(const name of ['direction','line_id','status']){
      if(trafficQuery.get(name))params.set(name,trafficQuery.get(name));
    }
  }
  const data=await api(s.table+'?'+params);
  if(summaryEnabled)await loadSummaryAssets();
  if(ticket!==requestSerial)return;
  closeRecords?.();closeRecords=null;currentRows=data.items;
  const selection=s.table==='devices', canCreate=s.create&&editable(s.table);
  const slotColumns=['power',...(me.role==='viewer'?[]:['iccid','imsi','phone']),'observed_at','remote_sim_status','assignment_available','remote_sim_seen_at'];
  const names=summaryEnabled&&s.table==='lines'?lineColumns:summaryEnabled&&s.table==='slots'?[...s.cols,...slotColumns]:
    s.cols.filter(name=>(summaryEnabled||!['home_country','home_operator','binding_state','registration_state','gateway_observed_at','reported_imei','remote_sim_path'].includes(name))
      &&(me.role!=='viewer'||!['iccid','imsi','phone','reported_imei'].includes(name)));

  const slotBanks=summaryEnabled&&s.table==='slots'&&me.role!=='viewer'?Object.values(cache.devices).filter(
    device=>canReadBank(device)&&(!params.has('device_id')||device.id===params.get('device_id'))
  ):[];
  const readCards=slotBanks.length===1?
    `<button data-op="read-sim-bank" data-id="${esc(slotBanks[0].id)}">Read SIM cards</button>`:'';
  const columns=names.map(name=>({name,title:(s.table==='lines'&&lineLabels[name])||labels[name]||captions[name]||name}));
  const actions=data.items.map(record=>recordActions(s,record));
  const table=summaryEnabled?'<div id="records-table" class="table-wrap"></div>':
    `<div class="table-wrap"><table><thead><tr>${selection?'<th><input type="checkbox" id="select-all" aria-label="Select all"></th>':''}
    ${columns.map(col=>`<th>${esc(col.title)}</th>`).join('')}<th>Actions</th></tr></thead><tbody>${data.items.map((r,i)=>
    `<tr>${selection?`<td><input class="row-select" type="checkbox" value="${r.id}" aria-label="Select ${esc(r.name)}"></td>`:''}
    ${columns.map(({name},index)=>`<td title="${esc(typeof r[name]==='string'?r[name]:'')}">${index===0?`<a class="name" data-detail="${r.id}">${cell(name,r[name])}</a>`:cell(name,r[name])}</td>`).join('')}
    <td><div class="row-actions"><button data-detail="${r.id}">Open</button>${actions[i].map(action=>action.operation==='wire'?`<button data-wire="${r.id}">${action.label}</button>`:
    `<button data-op="${action.operation}" data-id="${r.id}">${action.label}</button>`).join('')}</div></td></tr>`).join('')}</tbody></table></div>`;
  const empty=`<div class="empty"><h3>${search?'No results':s.table==='sims'&&summaryEnabled?'No SIM cards discovered':'No records in this section'}</h3><p>${search?'Change the search query.':traffic?'Records appear after the server receives a message or saves a request.':s.table==='sims'&&summaryEnabled?'SIM cards appear when a SIM Bank reports their identifiers.':'Add an inventory record to get started.'}</p>
    ${canCreate?`<button class="primary" data-action="create">${s.create}</button>`:''}</div>`;
  $('#content').innerHTML=pageHead(s)+(['jobs','bindings','remotes'].includes(s.table)?notice():'')+
    (traffic?trafficToolbar(s,trafficQuery):'')+
    `<section class="panel"><div class="toolbar"><input id="search" aria-label="Search this section" placeholder="Search by name, ID or value..." value="${esc(search)}">
    ${selection&&me.role!=='viewer'?'<button data-action="bulk">Restart selected devices</button>':''}${readCards}${history}<span class="count">Total: ${data.total}</span></div>
    ${data.items.length?table:empty}<div class="pager"><span>${data.total?offset+1:0}–${Math.min(offset+data.items.length,data.total)} of ${data.total}</span>
    <button data-page="prev" ${offset===0?'disabled':''}>Previous</button><button data-page="next" ${offset+50>=data.total?'disabled':''}>Next</button></div></section>`;
  if(summaryEnabled&&data.items.length){
    const format=(name,value)=>{
      if(name.endsWith('_at')||name==='last_seen')return date(value);
      if(name==='power')return statusNames[value]||'Unknown';
      if(name==='remote_sim_path')return simPaths[value]||'—';
      if(name==='remote_sim_status')return slotConnectionNames[value]||'—';
      if(name==='assignment_available')return value==null?'—':value?'Yes':'No';
      const ref={device_id:'devices',sim_id:'sims',line_id:'lines',slot_id:'slots',group_id:'groups'}[name];
      return ref?entityName(ref,value):value==null||value===''?'—':String(value);
    };
    const rows=data.items.map((record,i)=>({id:record.id,name:record.name,values:columns.map(col=>
      selection&&col.name==='transport_state'?deviceConnection(record):
      selection&&record['reported_'+col.name]?record['reported_'+col.name]:
      col.name==='desired_state'&&record.desired_state==='bound'?'assignment_requested':record[col.name]),actions:actions[i]}));
    closeRecords=window.GoIPSummary.mountRecords($('#records-table'),{columns,rows,selection,format,statuses:statusNames});
  }
  if(s.table==='lines')await networkPanel(ticket);
}
function trafficToolbar(spec,query){
  const direction=query.get('direction');
  const links=spec.table==='messages'?`<nav class="operation-tabs" aria-label="SMS folders">${[
    ['','All messages'],['incoming','Inbox'],['outgoing','Outbox'],
  ].map(([value,label])=>{
    const next=new URLSearchParams(query);
    if(value)next.set('direction',value);else next.delete('direction');
    return `<a href="#messages${next.size?'?'+next:''}" ${(direction||'')===value?'aria-current="page"':''}>${label}</a>`;
  }).join('')}</nav>`:'';
  return `<section class="panel traffic-filters">${links}<form class="toolbar" id="traffic-filters">
    <label>Line<select name="line_id"><option value="">All lines</option>${Object.values(cache.lines||{}).map(line=>
      `<option value="${esc(line.id)}" ${query.get('line_id')===line.id?'selected':''}>${esc(entityName('lines',line.id))}</option>`).join('')}</select></label>
    <button type="submit">Apply filters</button>
  </form></section>`;
}

async function callsPage(spec,ticket){
  const [manual,{items,total}]=await Promise.all([
    api('calls?limit=20'),api('sim-activity-runs?kind=call&limit=50&offset='+offset)
  ]);
  if(ticket!==requestSerial)return;
  const replies={
    queued:['Queued','warn'],checking:['Checking line state','warn'],waiting:['Awaiting gateway reply','warn'],
    accepted:['Accepted by gateway','good'],rejected:['Rejected','bad'],unknown:['Outcome unknown',''],
    cancelled:['Cancelled','']
  };
  $('#content').innerHTML=pageHead(spec)+`<section class="panel">
    <div class="panel-title"><h2>Dial tests</h2>
      ${me.role!=='viewer'?'<button class="primary" data-dial-test>New call</button>':''}</div>
    ${manual.items.length?`<div class="table-wrap"><table><thead><tr>
      ${['Created','GoIP line','Destination','Duration','Gateway reply'].map(name=>`<th scope="col">${name}</th>`).join('')}
      </tr></thead><tbody>${manual.items.map(item=>{
        const [label,style]=replies[item.status]||['Unknown',''];
        return `<tr><td>${date(item.created_at)}</td>
        <td>${esc(entityName('lines',item.line_id))}</td><td>${esc(item.destination||'—')}</td><td>${item.duration_seconds} s</td>
        <td><span class="badge ${style}">${label}</span>${item.reason&&item.status!=='accepted'?`<small class="muted"> ${esc(item.reason)}</small>`:''}</td></tr>`;
      }).join('')}
      </tbody></table></div>`:'<div class="empty"><p>No dial requests</p></div>'}
  </section><section class="panel">
    <div class="toolbar">${me.role==='admin'?'<button class="primary" data-subscription="policies">Activity policies</button><button data-subscription="free-numbers">Free call numbers</button>':''}
      <span class="count">Total ${total}</span></div>
    <p class="operation-note">Scheduled call policies use the laboratory adapter.</p>
    ${items.length?`<div class="table-wrap"><table><thead><tr>${['Scheduled','SIM','Line','State','Action'].map(name=>`<th scope="col">${name}</th>`).join('')}</tr></thead>
      <tbody>${items.map(item=>`<tr><td>${date(item.occurrence)}</td><td>${esc(entityName('sims',item.sim_id))}</td>
        <td>${esc(entityName('lines',item.line_id))}</td><td>${subscriptionBadge(item.state)}</td>
        <td><button data-call-detail="${esc(item.id)}">Open call</button></td></tr>`).join('')}</tbody></table></div>`:
        '<div class="empty"><h3>No call activity</h3></div>'}
    <div class="pager"><button data-page="prev" ${offset===0?'disabled':''}>Previous</button>
      <button data-page="next" ${offset+50>=total?'disabled':''}>Next</button></div>
  </section>`;
}

function showDialTest(){
  const lines=Object.values(cache.lines||{});
  const selected=lines.find(line=>line.dial_ready)?.id||(lines.length===1?lines[0].id:'');
  modal('New call',`<form id="entity-form" data-dial-form>
    <div class="entity-form-fields">
      <label>Gateway line<select name="line_id" required>${selectOptions('lines',selected)}</select></label>
      <label>Destination<input name="destination" type="tel" inputmode="tel" pattern="[+]?[0-9]{3,20}" required></label>
      <label>Call duration in seconds<input name="duration_seconds" type="number" min="1" max="60" value="5" required></label>
      <p class="field-hint" data-dial-hint></p><div data-dial-setup></div>
    </div>
    <p id="form-error" class="error" role="alert"></p>
    <div class="modal-actions"><button type="button" data-close>Cancel</button><button class="primary" type="submit">Queue call</button></div>
  </form>`);
  const form=$('#entity-form');
  const update=()=>{
    const line=cache.lines?.[form.elements.line_id.value];
    const registered=line?.binding_state==='bound'&&line.registration_state==='registered';
    form.querySelector('[data-dial-hint]').textContent=!line?'Select a gateway line.':
      !registered?'The line needs a confirmed SIM and current cellular registration.':
      !line.dial_ready?'Select the GoIP-1 dial test profile in Hardware profile.':
      'The gateway applies the duration. Its reply confirms that it accepted the dial request.';
    form.querySelector('[data-dial-setup]').innerHTML=registered&&!line.dial_ready&&me.role==='admin'?
      `<button type="button" data-hardware-settings="${esc(line.device_id)}">Hardware profile</button>`:'';
    form.querySelector('[type=submit]').disabled=!line?.dial_ready;
  };
  form.elements.line_id.addEventListener('change',update);
  update();
}

async function showCall(id){
  const item=await api('sim-activity-runs/'+encodeURIComponent(id));
  const call=item.call;
  modal('Call activity',`<p>${esc(entityName('sims',item.sim_id))} · ${esc(entityName('lines',item.line_id))} · ${subscriptionBadge(item.state)}</p>
    <dl class="operation-details">
      <dt>Scheduled</dt><dd>${date(item.occurrence)}</dd><dt>Destination</dt><dd>${esc(item.destination||'—')}</dd>
      <dt>Call phase</dt><dd>${esc(call?subscriptionLabel(call.phase):'Waiting for a call attempt')}</dd>
      <dt>Rang</dt><dd>${date(call?.rang_at)}</dd><dt>Connected</dt><dd>${date(call?.connected_at)}</dd>
      <dt>Closed</dt><dd>${date(call?.closed_at)}</dd><dt>Reason</dt><dd>${esc(subscriptionLabel(item.reason))}</dd>
    </dl>
    ${call&&!call.closed_at&&!call.cancel_requested&&me.role==='admin'?`<div class="modal-actions">
      <button data-call-cancel="${esc(id)}">Request hangup</button></div>`:''}`);
}

async function showUssd(id){
  const {request,job,steps,can_act:canAct}=await api('ussd/'+encodeURIComponent(id)+'/transcript');
  if(request.status==='notification'){
    modal('USSD notification',`<p>${esc(entityName('lines',request.line_id))} · ${date(request.created_at)}</p>
      <pre class="detail-text">${esc(request.response||'')}</pre>`);
    return;
  }
  const current=steps.at(-1);
  const state=request.status==='interactive'?'Reply window open':null;
  modal('USSD session',`<p>${esc(entityName('lines',request.line_id))} · ${date(request.created_at)} · ${state||badge(job?.status||request.status)}</p>
    <dl class="operation-details"><dt>Command</dt><dd><code>${esc(request.command)}</code></dd>
      <dt>Worker status</dt><dd>${esc(job?.reason||'—')}</dd></dl>
    ${steps.length?`<ol class="session-transcript">${steps.map(step=>`<li>
      <span>${step.operation==='close'?'Close session':step.command?`<code>${esc(step.command)}</code>`:'Request'} ·
      ${esc(step.phase==='interactive'?'Reply received':subscriptionLabel(step.phase))}</span>
      ${step.replied_at?`<small> · ${date(step.replied_at)}</small>`:''}
      ${step.response!==null?`<pre class="detail-text">${esc(step.response)}</pre>`:''}
      ${step.reply_detail?`<p>${esc(step.reply_detail)}</p>`:''}</li>`).join('')}</ol>`:
      '<p class="field-hint">No session response has been recorded.</p>'}
    ${canAct?`<form id="ussd-menu-form" data-id="${esc(id)}" data-step="${current.native_id}">
      <label>Menu response<input name="command" maxlength="182" placeholder="1" autocomplete="off" required></label>
      <p class="field-hint">Send a response if the network asks for one. The gateway supplies the reply text.</p>
      <p id="form-error" class="error" role="alert"></p>
      <div class="modal-actions"><button type="button" data-ussd-refresh="${esc(id)}">Refresh</button>
        <button type="submit" value="close" formnovalidate>End session</button>
        <button type="submit" class="primary" value="reply">Send reply</button></div></form>`:
      `<div class="modal-actions"><button type="button" data-ussd-refresh="${esc(id)}">Refresh</button></div>`}`);
  if(['waiting_adapter','waiting'].includes(request.status)||(request.status==='interactive'&&current?.queued_action)){
    const head=$('#modal-content').firstElementChild;
    setTimeout(()=>{
      if($('#modal').open&&$('#modal-content').firstElementChild===head)void showUssd(id).catch(error=>toast(error.message));
    },1500);
  }
}
function deviceConnection(record){
  if(!record.enabled)return 'Disabled';
  const registrations=Object.values(record.registration||{});
  if(record.transport_state!=='unknown')return record.transport_state;
  if(registrations.some(Boolean))return 'Registration received';
  return registrations.length?'Waiting for registration':'Setup needed';
}
function recordActions(s,r){
  if(me.role==='viewer')return [];
  const list=[];
  const add=(operation,label)=>list.push({operation,label});
  if(s.table==='bindings'){
    if(r.can_manage_assignment){
      add('replace','Edit');
      add('retry','Retry');
      add('discard','Remove');
    }else if(r.desired_state==='bound'){
      if(r.can_restart_assignment)add('retry','Retry');
      add('release','Release');
    }
  }
  if(s.table==='jobs'&&['waiting_adapter','queued','claimed'].includes(r.status)&&!['sim.bind','sim.unbind'].includes(r.kind))add('cancel','Cancel');
  if(s.table==='lines'&&me.role==='admin')add('wire','Wire ID');
  if(['devices','sims','users'].includes(s.table)&&me.role==='admin')add(r.enabled?'disable':'enable',r.enabled?'Disable':'Enable');
  if(s.table==='devices')add('config_backup','Backup');
  if(summaryEnabled&&s.table==='devices'&&canReadBank(r)){
    add('read-sim-bank','Read SIM cards');
  }
  if(summaryEnabled&&s.table==='devices'&&r.enabled){
    add('remote-web','Web interface');
    if(Object.hasOwn(r.registration||{},'radmin'))add('read-device-info','Read device details');
  }
  if(s.table==='devices'&&summaryEnabled&&me.role==='admin')add('delete','Delete');
  return list;
}
function canReadBank(device){
  return device.enabled&&device.kind==='simbank'&&device.capacity===32;
}
async function radminPage(spec,ticket){
  const params=new URLSearchParams({q:search,offset,limit:50});
  const {items,total}=await api('radmin-devices?'+params);
  if(ticket!==requestSerial)return;
  const actions=r=>{
    if(me.role==='viewer')return '—';
    return `<div class="row-actions"><button type="button" data-op="remote-web" data-id="${esc(r.id)}"
      ${['disabled','waiting_registration'].includes(r.status)?'disabled':''}>Open web interface</button>
      ${r.session_id?`<button type="button" data-op="remote-revoke" data-id="${esc(r.session_id)}">Close session</button>`:''}</div>`;
  };
  const table=items.length?`<div class="table-wrap"><table><thead><tr>
    <th>Device</th><th>RADMIN ID</th><th>Connection</th><th>Last source IP</th><th>Last registration</th><th>Actions</th>
    </tr></thead><tbody>${items.map(r=>`<tr><td><strong>${esc(r.name)}</strong><br><small>${r.kind==='gateway'?'GoIP gateway':'SIM Bank'}</small></td>
    <td>${esc(r.wire_id)}</td><td>${badge({waiting_registration:'Waiting for registration',disabled:'Disabled'}[r.status]||r.status)}</td>
    <td>${r.peer_ip?`<code>${esc(r.peer_ip)}</code>`:'—'}</td><td>${date(r.last_seen)}</td><td>${actions(r)}</td></tr>`).join('')}
    </tbody></table></div>`:`<div class="empty"><h3>${search?'No devices found':'No devices with RADMIN enabled'}</h3>
    <p>${search?'Change the search query.':'Enable RADMIN in Device setup for a gateway or SIM Bank.'}</p></div>`;
  $('#content').innerHTML=pageHead({...spec,create:null})+`<section class="panel">
    <div class="toolbar"><input id="search" aria-label="Search this section" placeholder="Search by device, RADMIN ID or IP..." value="${esc(search)}">
    <span class="count">Total: ${total}</span></div>${table}<div class="pager">
    <span>${total?offset+1:0}–${Math.min(offset+items.length,total)} of ${total}</span>
    <button data-page="prev" ${offset===0?'disabled':''}>Previous</button><button data-page="next" ${offset+50>=total?'disabled':''}>Next</button>
    </div></section>`;
}
async function openRemoteWeb(deviceId, view='web'){
  const target='goip-web-'+requestKey();
  const tab=window.open('about:blank',target);
  if(!tab)throw Error('Allow the portal to open a new tab for the device interface');
  try{
    const {id}=await api('remotes',{method:'POST',body:JSON.stringify({device_id:deviceId})});
    const lease=await api('remotes/'+encodeURIComponent(id)+'/lease',
      {method:'POST',body:JSON.stringify({ttl_seconds:300})});
    if(!lease.bootstrap_url||!lease.bootstrap_code)throw Error('The native web grant is unavailable');
    const bootstrap=new URL(lease.bootstrap_url);
    if(bootstrap.protocol!=='https:'||bootstrap.hostname!==location.hostname){
      throw Error('The native web grant is unavailable');
    }
    const form=document.createElement('form');
    Object.assign(form,{action:bootstrap.href,method:'POST',target,hidden:true});
    for(const [name,value] of [['id',id],['code',lease.bootstrap_code],['view',view]]){
      const input=document.createElement('input');
      Object.assign(input,{name,value,type:'hidden'});
      form.append(input);
    }
    document.body.append(form);
    form.submit();
    form.remove();
  }catch(error){
    tab.close();
    throw error;
  }
}
function selectOptions(kind,current,filter=()=>true){
  if(kind==='kind')return [['gateway','GoIP gateway'],['simbank','SIM Bank']].map(([id,n])=>`<option value="${id}" ${current===id?'selected':''}>${n}</option>`).join('');
  if(kind==='role')return [['viewer','Viewer'],['operator','Operator'],['admin','Administrator']].map(([id,n])=>`<option value="${id}" ${current===id?'selected':''}>${n}</option>`).join('');
  const showSlot=kind==='sims'&&route()==='bindings';
  return '<option value="">Select...</option>'+Object.values(cache[kind]||{}).filter(
    item=>filter(item)&&(!showSlot||item.assignment_available!==false)
  ).map(item=>{
    const simName=entityName(kind,item.id);
    const label=showSlot&&cache.slots?.[item.slot_id]?`${entityName('slots',item.slot_id)} · ${simName}`:simName;
    return `<option value="${esc(item.id)}" ${current===item.id?'selected':''}>${esc(label)}</option>`;
  }).join('');
}
function field([name,type='text',required=false,value='']){if(name==='kind')value=route()==='banks'?'simbank':'gateway';const isSelect=['kind','role','groups','sims','lines','slots','devices'].includes(type);return `<label>${esc(labels[name]||name)}${required?' *':''}${isSelect?`<select name="${name}" ${required?'required':''}>${selectOptions(type,value)}</select>`:type==='textarea'?`<textarea name="${name}" ${required?'required':''}>${esc(value)}</textarea>`:`<input name="${name}" type="${type}" value="${esc(value)}" ${required?'required':''} ${type==='number'?'min="1" max="525600"':''} ${type==='password'?'autocomplete="new-password" minlength="12"':''}>`}</label>${name==='secret_ref'?'<div class="field-hint">Optional inventory reference. Keep the device password in your secret store.</div>':''}${name==='capacity'?'<div class="field-hint">Physical lines or slots will be created. This count does not change device capabilities.</div>':''}`;}
function modal(title,body){$('#modal-content').innerHTML=`<div class="modal-head"><h2>${esc(title)}</h2><button class="quiet" data-close aria-label="Close">✕</button></div><div class="modal-body">${body}</div>`;$('#modal').showModal();}

async function integrationsPage(spec,ticket){
  const head=pageHead({...spec,create:null,desc:'Service connections, notification delivery, and SMS reply drafts.'});
  if(location.protocol!=='https:'){
    $('#content').innerHTML=head+'<div class="notice">Open the portal over HTTPS to use integrations.</div>';
    return;
  }
  const administrative=me.role==='admin';
  const [channels,drafts,deliveries]=await Promise.all([
    api('integrations'),api('integration-commands'),administrative?api('integration-deliveries'):null,
  ]);
  if(ticket!==requestSerial)return;
  const action=(kind,id,label)=>`<button data-integration="${kind}" data-id="${esc(id)}">${label}</button>`;
  function section(title,rows,empty){
    return `<section class="panel"><div class="panel-title"><h2>${title}</h2></div>${rows.join('')||`<div class="empty">${empty}</div>`}</section>`;
  }
  const connections=channels.items.map(channel=>{
    const adminControl=administrative&&channel.enabled?action('test',channel.id,'Queue test'):'';
    const pair=(!administrative||channel.inbound_enabled)?action('pair',channel.id,'Pair account'):'';
    const state=administrative?` · ${channel.enabled?'Delivery enabled':'Delivery paused'}`:'';
    return `<div class="module-row"><div>${esc(channel.name)}<small>${esc(channel.provider)}${state}</small></div><div class="head-actions" data-provider="${esc(channel.provider)}">${pair}${adminControl}</div></div>`;
  });
  const replyDrafts=drafts.items.map(draft=>{
    const name=channels.items.find(channel=>channel.id===draft.channel_id)?.name||'SMS reply';
    const expired=new Date(draft.expires_at)<=new Date();
    const control=draft.job_id?`<a href="#jobs">View jobs</a>`:expired?'Expired':action('preview',draft.id,'Preview');
    return `<div class="module-row"><div>${esc(name)}<small>${draft.job_id?'Job '+esc(draft.job_id):'Valid until '+date(draft.expires_at)+' MSK'}</small></div><div>${control}</div></div>`;
  });
  const notifications=deliveries?.items.map(delivery=>{
    const destination=channels.items.find(channel=>channel.id===delivery.channel_id)?.name||'Connection';
    return `<div class="module-row"><div>${esc(destination)}<small>${esc(delivery.status)} · ${delivery.attempts} attempts · ${date(delivery.created_at)} MSK</small></div>${action('delivery',delivery.id,'Details')}</div>`;
  });
  $('#content').innerHTML=head+section('SMS replies',replyDrafts,'No reply drafts.')+
    section('Connections',connections,'No connections available.')+
    (administrative?section('Delivery history',notifications,'No deliveries.'):'');
}

document.addEventListener('click',async event=>{
  const button=event.target.closest('[data-integration]');
  if(!button||!me)return;
  const {integration:action,id}=button.dataset;
  const post=(path,body={})=>api(path,{method:'POST',body:JSON.stringify(body)});
  button.disabled=true;
  try{
    if(action==='preview'){
      const draft=await api('integration-commands/'+id);
      if(draft.job_id){toast('SMS job '+draft.job_id);await load();return;}
      modal('Confirm SMS reply',`<p>Recipient <strong>${esc(draft.recipient)}</strong></p>
        <p>SIM ${esc(entityName('sims',draft.sim_id))} · ${esc(entityName('lines',draft.line_id))}</p>
        <pre class="detail-text" data-integration-sensitive>${esc(draft.text)}</pre><p>SMS parts ${esc(draft.parts??'unknown')}</p>
        <div class="modal-actions"><button data-close>Cancel</button><button class="primary" data-integration="confirm"
        data-id="${esc(id)}" data-confirmation="${esc(draft.confirmation)}">Create SMS job</button></div>`);
    }else if(action==='confirm'){
      const job=await post('integration-commands/'+id+'/confirm',{confirmation:button.dataset.confirmation});
      $('#modal').close();$('#modal-content').replaceChildren();await load();toast('SMS job '+job.job_id+' is waiting for an adapter.');
    }else if(action==='pair'){
      const telegram=button.parentElement.dataset.provider==='telegram';
      if(telegram){
        modal('Pair Telegram account',`<label>Telegram user ID<input id="integration-actor" type="text" inputmode="numeric" maxlength="19"></label>
          <div class="modal-actions"><button data-close>Cancel</button><button class="primary" data-integration="pair-code" data-id="${esc(id)}">Get pairing code</button></div>`);
      }else{
        const pair=await post('integrations/'+id+'/pair');
        modal('Pair email account',`<p>Send this command as plain text from the configured mailbox within five minutes.</p><pre class="detail-text" data-integration-sensitive>${esc('/pair '+pair.pairing_code)}</pre>`);
      }
    }else if(action==='pair-code'){
      const pair=await post('integrations/'+id+'/pair',{provider_actor:$('#integration-actor').value.trim()});
      $('#modal').close();
      modal('Telegram pairing code',`<p>Send this command from your Telegram account in the configured chat within five minutes.</p><pre class="detail-text" data-integration-sensitive>${esc('/pair '+pair.pairing_code)}</pre>`);
    }else if(action==='delivery'){
      const delivery=await api('integration-deliveries/'+id);
      const attempts=delivery.history.map(attempt=>`<li>Attempt ${attempt.number} · ${esc(attempt.result_code??'pending')} · ${date(attempt.started_at)} MSK</li>`);
      const replay=['acknowledged','unknown','expired','failed_terminal','suspended'].includes(delivery.status);
      modal('Delivery history',`<p>Event ${esc(delivery.event_id)}</p><p>${esc(delivery.status)} · ${esc(delivery.last_code??'pending')}</p>
        ${attempts.length?`<ul>${attempts.join('')}</ul>`:''}${replay?`<div class="modal-actions"><button class="primary" data-integration="replay" data-id="${esc(id)}">Replay notification</button></div>`:''}`);
    }else if(action==='test'||action==='replay'){
      await post(action==='test'?'integrations/'+id+'/test':'integration-deliveries/'+id+'/replay');
      if($('#modal').open)$('#modal').close();await load();toast('Notification queued.');
    }
  }catch(error){toast(error.message);}
  finally{button.disabled=false;}
});

$('#modal').addEventListener('close',()=>{
  if(!$('#modal').open&&$('#modal-content [data-integration-sensitive]'))$('#modal-content').replaceChildren();
});
function subscriptionLabel(value){const text=String(value||'unknown').replaceAll('_',' ');return text.charAt(0).toUpperCase()+text.slice(1);}
function subscriptionBadge(value){
  const kind=['registered','registered_home','registered_roaming','healthy','succeeded','skipped_covered'].includes(value)?'good':
    ['denied','critical','failed','overdue','blocked'].includes(value)?'bad':
    ['low','searching','due','queued','awaiting_result','deferred_busy','deferred_capacity','deferred_free_call_number','waiting_registration','pending_review'].includes(value)?'warn':'';
  return `<span class="badge ${kind}">${esc(subscriptionLabel(value))}</span>`;
}
function summarySearch(params){return new URLSearchParams(Object.entries(params).filter(([,value])=>value));}
async function subscriptionPage(spec,ticket){
  const search=summarySearch(simSummaryFilters);
  const data=await api(`sims/summary?${search}&offset=${offset}&limit=50`);
  if(ticket!==requestSerial)return;
  const choice=(name,values)=>`<select name="${name}"><option value="">All</option>${values.map(value=>`<option value="${value}" ${simSummaryFilters[name]===value?'selected':''}>${esc(subscriptionLabel(value))}</option>`).join('')}</select>`;
  const rows=data.items.map(sim=>{
    const main=sim.balance.current?.wallets.find(wallet=>wallet.kind==='main');
    const financial=sim.balance.health==='unknown'?sim.balance.state:sim.balance.health;
    const roaming=sim.network.roaming_badge==='current'?'<span class="network-r" title="Current roaming observation">R</span>':'';
    const identity=cache.sims[sim.id]?entityName('sims',sim.id):sim.label;
    return `<tr><td><button data-subscription="sim" data-id="${esc(sim.id)}">${esc(identity)}</button></td>
      <td>${esc(subscriptionLabel(sim.source))}${sim.binding?`<small>${esc(entityName('lines',sim.binding.line_id))} · ${esc(statusNames[sim.binding.state]||sim.binding.state||'Unknown')}</small>`:''}</td>
      <td>${subscriptionBadge(sim.network.registration_state)} ${roaming}<small>${sim.network.observed_at?date(sim.network.observed_at):''}</small></td>
      <td>${subscriptionBadge(financial)} ${main?`<strong>${esc(main.amount)} ${esc(main.unit)}</strong>`:'—'}</td>
      <td>${subscriptionBadge(sim.activity.state)}</td><td>${subscriptionBadge(sim.overall)}</td></tr>`;
  }).join('');
  const counts=[['Total SIM cards',data.counts.total],['Registered',data.counts.registered],['Searching',data.counts.searching],['Denied',data.counts.denied],
    ['Unknown or stale',data.counts.unknown_or_stale],['Unbound',data.counts.unbound],['Low balance',data.counts.low_balance],
    ['Critical balance',data.counts.critical_balance],['Missing balance',data.counts.missing_balance],['Activity due',data.counts.due],
    ['Activity overdue',data.counts.overdue],['Waiting for capacity',data.counts.deferred_capacity],['Activity disabled',data.counts.disabled_activity]];
  $('#content').innerHTML=pageHead(spec)+`<div class="kpis">${counts.map(([label,value])=>`<div class="kpi"><span class="kpi-label">${label}</span><div class="kpi-value">${value}</div></div>`).join('')}</div>
    <section class="panel"><div class="panel-title"><button data-subscription="policies">Activity policies</button>${me.role==='admin'?' <button data-subscription="free-numbers">Free call numbers</button>':''}<a href="/api/v1/sims/summary/export?${esc(search)}" download>Download CSV</a></div>
    <form id="subscription-filters" class="settings-form">
    <label>SIM label<input name="q" value="${esc(simSummaryFilters.q||'')}"></label>
    <label>Source${choice('source',['dbl_sim_bank','pcsc_reader','software_sim','gateway_local'])}</label>
    <label>Roaming${choice('roaming',['home','roaming','unknown','conflict'])}</label>
    <label>Registration${choice('network',['registered','registered_home','registered_roaming','not_registered','searching','denied','unbound','not_observed'])}</label>
    <label>Balance${choice('balance',['recognized','unparsed','no_query','no_response','not_configured','stale','deferred','unsupported'])}</label>
    <label>Balance health${choice('balance_health',['healthy','low','critical','unknown'])}</label>
    <label>Activity${choice('activity',['healthy','unknown','overdue','deferred_capacity','deferred_free_call_number','disabled'])}</label>
    <div><button type="submit">Apply filters</button></div></form>
    ${rows?`<div class="table-wrap"><table><thead><tr><th>SIM</th><th>Source and gateway</th><th>Registration</th><th>Balance</th><th>Activity</th><th>Overall</th></tr></thead><tbody>${rows}</tbody></table></div>`:'<div class="empty"><h3>No SIM records match the filters</h3></div>'}
    <div class="pager"><span>${data.total?offset+1:0}–${Math.min(offset+data.items.length,data.total)} of ${data.total}</span><button data-page="prev" ${offset===0?'disabled':''}>Previous</button><button data-page="next" ${offset+50>=data.total?'disabled':''}>Next</button></div></section>`;
}
async function showSubscription(id){
  const [balances,activity]=await Promise.all([api(`sims/${id}/balances`),api(`sims/${id}/activity`)]);
  const main=balances.current?.wallets.map(wallet=>`<li>${esc(subscriptionLabel(wallet.kind))} · ${esc(wallet.amount)} ${esc(wallet.unit)}</li>`).join('');
  const actionRows=Object.entries(activity.actions).map(([kind,value])=>`<div class="module-row"><div>${esc(subscriptionLabel(kind))}<small>Last confirmed ${date(value.last_success)} · Next due ${date(value.next_due)}</small></div>${subscriptionBadge(value.state)}</div>`).join('');
  const history=activity.history.slice(0,10).map(run=>`<div class="module-row"><div>${date(run.occurrence)} · ${esc(subscriptionLabel(run.kind))}<small>${esc(subscriptionLabel(run.reason))}</small></div>${subscriptionBadge(run.state)}</div>`).join('');
  modal(entityName('sims',id),`<h3>Balance observation</h3>${subscriptionBadge(balances.state)}
    ${main?`<ul>${main}</ul><small>${date(balances.current.observed_at||balances.current.received_at)} · ${esc(subscriptionLabel(balances.current.method))} · ${esc(subscriptionLabel(balances.current.confidence))}</small>`:''}
    ${me.role!=='viewer'?`<form id="subscription-query" data-id="${esc(id)}"><label>Query method<select name="method"><option value="ussd">USSD</option><option value="sms">SMS</option></select></label><button type="submit">Request balance</button><p id="form-error" class="error" role="alert"></p></form>`:''}
    <h3>Activity</h3>${actionRows||'<p>No activity policy</p>'}${history?`<h3>Recent runs</h3>${history}`:''}`);
}
async function showPolicies(){
  const policies=await api('sim-activity-policies?limit=100');
  const rows=policies.items.map(policy=>`<div class="module-row"><div>${esc(policy.name)}<small>${esc(subscriptionLabel(policy.scope))} · Revision ${policy.revision} · ${policy.enabled?'Enabled':'Paused'}</small></div>
    <div class="row-actions"><button data-subscription="preview" data-id="${esc(policy.id)}">Preview</button>
    ${me.role==='admin'?`<button data-subscription="edit" data-id="${esc(policy.id)}">Edit</button>
    <button data-subscription="${policy.enabled?'pause':'enable'}" data-id="${esc(policy.id)}" data-revision="${policy.revision}">${policy.enabled?'Pause':'Enable'}</button>
    ${policy.enabled?`<button data-subscription="run" data-id="${esc(policy.id)}" data-revision="${policy.revision}">Run now</button>`:''}`:''}</div></div>`).join('');
  modal('Activity policies',`${rows||'<p>No activity policies</p>'}${me.role==='admin'?'<div class="modal-actions"><button data-subscription="add" class="primary">Add policy</button></div>':''}`);
}
function subscriptionEditor(record){
  const initial=record?.spec||{actions:{sms:{mode:'interval',seconds:86400,timezone:'Europe/Moscow',destination:'',qualify:'submitted',text:''}}};
  modal(record?'Edit activity policy':'Add activity policy',`<form id="subscription-policy" data-id="${esc(record?.id||'')}" data-revision="${record?.revision||0}">
    <label>Name<input name="name" required value="${esc(record?.name||'')}"></label>
    ${record?'':'<label>Scope<select name="scope"><option value="all">All SIM cards</option><option value="group">Group</option><option value="sim">SIM</option></select></label><label data-scope hidden>Scope member<select name="subject"><option value="">Select scope member</option></select></label>'}
    <label>Policy settings<textarea name="spec" rows="12" required>${esc(JSON.stringify(initial,null,2))}</textarea></label>
    <p class="field-hint">Use an IANA timezone for each action and an E.164 destination for SMS. Calls use the free call directory for the current network. A new or edited policy is paused.</p><p id="form-error" class="error" role="alert"></p>
    <div class="modal-actions"><button type="button" data-close>Cancel</button><button class="primary" type="submit">Save</button></div></form>`);
}
async function showFreeNumbers(offset=0){
  const list=await api(`free-call-destinations?limit=25&offset=${offset}`);
  const rows=list.items.map(item=>`<div class="module-row"><div><strong>${esc(item.dial)}</strong>
    <small>Home ${esc(item.home_plmn)}${item.serving_plmn?` · Roaming on ${esc(item.serving_plmn)}`:''}${item.brand?` · ${esc(item.brand)}`:''}
    ${item.sim_id?` · ${esc(entityName('sims',item.sim_id))}`:''}${item.source==='welcome_sms'?' · Welcome SMS':''}</small></div>
    <div class="row-actions">${subscriptionBadge(item.state)}<button data-subscription="free-detail" data-id="${esc(item.id)}">Review source</button></div></div>`).join('');
  modal('Free call numbers',`<div class="modal-actions"><button data-subscription="free-add">Add home number</button>
    <button data-subscription="free-add-roaming">Add roaming number</button></div>
    ${rows||'<p>No free call numbers are available.</p>'}
    ${list.total>25?`<div class="pager"><span>${offset+1}–${offset+list.items.length} of ${list.total}</span>
      <button data-subscription="free-numbers" data-offset="${Math.max(0,offset-25)}" ${offset===0?'disabled':''}>Previous</button>
      <button data-subscription="free-numbers" data-offset="${offset+25}" ${offset+25>=list.total?'disabled':''}>Next</button></div>`:''}`);
}
function editFreeNumber(roaming){
  modal(roaming?'Add roaming free call number':'Add home free call number',`<form id="subscription-free-${roaming?'roaming':'home'}" class="settings-form">
    <label>Home PLMN<input name="home_plmn" pattern="[0-9]{5,6}" inputmode="numeric" required></label>
    ${roaming?'<label>Serving PLMN<input name="serving_plmn" pattern="[0-9]{5,6}" inputmode="numeric" required></label>':''}
    <label>MVNO operator ID<input name="brand" maxlength="64"></label>
    ${roaming?`<label>SIM (optional)<select name="sim_id">${selectOptions('sims','')}</select><small>Leave empty to apply to all eligible SIMs on these networks.</small></label>`:''}
    <label>${roaming?'International number with +':'Dial number'}<input type="tel" name="dial" maxlength="16" required></label>
    <label>${roaming?'Source page (optional)':'Official operator page'}<input name="source_url" type="url" maxlength="1024" ${roaming?'':'required'}></label>
    <label>Free call conditions for these subscribers<textarea name="source_note" maxlength="500" required></textarea></label>
    <p id="form-error" class="error" role="alert"></p><div class="modal-actions"><button type="button" data-subscription="free-numbers">Back</button>
    <button class="primary" type="submit">Add number</button></div></form>`);
}
async function showFreeNumber(id){
  const item=await api(`free-call-destinations/${id}`);
  const context=[`Home PLMN ${item.home_plmn}`];
  if(item.serving_plmn)context.push(`Roaming on ${item.serving_plmn}`,item.sim_id?`SIM ${entityName('sims',item.sim_id)}`:'All eligible SIMs');
  const evidence=item.welcome_sms?`<p>Welcome SMS sender ${esc(item.welcome_sms.sender)}</p><p class="welcome-sms-text">${esc(item.welcome_sms.text)}</p>`:
    `<p>${esc(item.source_note)}</p>${item.source_url?`<p><a href="${esc(item.source_url)}" target="_blank" rel="noopener noreferrer">Source page</a></p>`:''}`;
  modal(`Free call number ${item.dial}`,`<p>${esc(context.join(' · '))} · ${subscriptionBadge(item.state)}</p>
    ${evidence}<p>Recorded ${date(item.observed_at)} · Valid until ${date(item.expires_at)}</p>
    ${item.state==='pending_review'?'<p>Confirm that the operator offers this call free of charge to this SIM on the recorded network.</p>':''}
    <div class="modal-actions"><button data-subscription="free-numbers">Back</button>
    ${item.state==='pending_review'?`<button class="primary" data-subscription="free-approve" data-id="${esc(id)}">Approve number</button>`:''}
    ${item.state!=='retired'?`<button data-subscription="free-retire" data-id="${esc(id)}">Retire number</button>`:''}</div>`);
}
document.addEventListener('change',event=>{
  const form=event.target.closest('#subscription-policy');
  if(!form||event.target.name!=='scope')return;
  form.querySelector('[data-scope]').hidden=event.target.value==='all';
  form.elements.subject.innerHTML=event.target.value==='all'?'<option value="">All SIM cards</option>':
    selectOptions(event.target.value==='group'?'groups':'sims','');
});
document.addEventListener('click',async event=>{
  const button=event.target.closest('[data-subscription]');
  if(!button)return;
  const {subscription:action,id,revision}=button.dataset;
  try{
    if(action==='sim')return await showSubscription(id);
    if(action==='policies')return await showPolicies();
    if(action==='free-numbers')return await showFreeNumbers(Number(button.dataset.offset||0));
    if(action==='free-add'||action==='free-add-roaming')return editFreeNumber(action==='free-add-roaming');
    if(action==='free-detail')return await showFreeNumber(id);
    if(action==='free-approve'||action==='free-retire'){
      button.disabled=true;
      await api(`free-call-destinations/${id}/${action.slice(5)}`,{method:'POST',body:'{}'});
      return await showFreeNumber(id);
    }
    if(action==='add')return subscriptionEditor();
    if(action==='edit')return subscriptionEditor(await api(`sim-activity-policies/${id}`));
    if(action==='preview'){
      const data=await api(`sim-activity-policies/${id}/preview`);
      modal('Policy coverage',`<p>${data.total} SIM records · ${data.line_pool_size} configured lines</p><ul>${data.items.map(item=>`<li>${esc(item.label)} · ${esc(subscriptionLabel(item.state))}</li>`).join('')}</ul>`);
      return;
    }
    button.disabled=true;
    const result=await api(`sim-activity-policies/${id}/${action}`,{method:'POST',body:JSON.stringify({expected_revision:Number(revision)})});
    if(action==='run')toast(`${result.run_ids.length} activity runs recorded.`);
    await showPolicies();
  }catch(error){toast(error.message);button.disabled=false;}
});
document.addEventListener('submit',async event=>{
  const form=event.target;
  if(!form.id.startsWith('subscription-'))return;
  event.preventDefault();
  const data=Object.fromEntries(new FormData(form));
  if(form.id==='subscription-filters'){
    simSummaryFilters=data;offset=0;await load();return;
  }
  const button=form.querySelector('[type=submit]');
  button.disabled=true;
  try{
    if(form.id==='subscription-query'){
      const result=await api(`sims/${form.dataset.id}/balance-queries`,{method:'POST',body:JSON.stringify(data)});
      toast(subscriptionLabel(result.reason));
      await showSubscription(form.dataset.id);
    }else if(['subscription-free-home','subscription-free-roaming'].includes(form.id)){
      if(form.id==='subscription-free-roaming'){
        if(!data.sim_id)delete data.sim_id;
        if(!data.source_url)delete data.source_url;
      }
      await api('free-call-destinations',{method:'POST',body:JSON.stringify(data)});
      await showFreeNumbers();
    }else{
      const spec=JSON.parse(data.spec);
      const id=form.dataset.id;
      const body=id?{name:data.name,spec,expected_revision:Number(form.dataset.revision)}
        :{name:data.name,spec,scope:data.scope,subject:data.scope==='all'?'':data.subject};
      await api(`sim-activity-policies${id?'/'+id:''}`,{method:id?'PATCH':'POST',body:JSON.stringify(body)});
      await showPolicies();
    }
  }catch(error){form.querySelector('#form-error').textContent=error.message;}
  finally{button.disabled=false;}
});
async function softsimPage(spec,ticket){
  const page=await api(`software-sims?offset=${offset}&limit=50`);
  if(ticket!==requestSerial)return;
  softsimRows=page.items;
  const admin=me.role==='admin';
  const rows=softsimRows.map(card=>{
    const action=card.enabled?'Disable':'Enable';
    const controls=admin?`<button data-softsim="edit" data-id="${esc(card.id)}">Edit</button>
      <button data-softsim="${action.toLowerCase()}" data-id="${esc(card.id)}">${action}</button>
      <button data-softsim="remove" data-id="${esc(card.id)}">Remove</button>`:'';
    return `<tr><td><button data-softsim="detail" data-id="${esc(card.id)}">${esc(card.label)}</button></td><td>${esc(card.iccid||'—')}</td><td>${esc(card.imsi||'—')}</td>
      <td>${esc(card.msisdn||'—')}</td><td>${esc(card.home_country||'—')}</td><td>${esc(card.home_operator||'—')}</td>
      <td>${card.line_id?esc(entityName('lines',card.line_id)):'—'}</td>
      <td>${cell('binding_state',card.binding_state)}</td><td>${cell('registration_state',card.registration_state)}</td>
      <td>${esc(card.template)}</td><td>${cell('enabled',card.enabled)}</td>
      <td>${card.credential_version}</td><td><div class="softsim-actions">${controls}</div></td></tr>`;
  }).join('');
  $('#content').innerHTML=pageHead(spec)+`<section class="panel">
    ${admin?'<div class="panel-title"><button class="primary" data-softsim="create">Add SoftSIM</button></div>':''}
    ${rows?`<div class="table-wrap"><table><thead><tr><th>Label</th><th>ICCID</th><th>IMSI</th><th>MSISDN</th>
      <th>Home country</th><th>Home operator</th><th>GoIP line</th><th>Binding status</th><th>Cellular registration</th>
      <th>Template</th><th>Enabled</th><th>Credential version</th><th>Actions</th></tr></thead><tbody>${rows}</tbody></table></div>`:'<div class="empty"><h3>No virtual cards</h3></div>'}
    <div class="pager"><span>${page.total?offset+1:0}–${Math.min(offset+page.items.length,page.total)} of ${page.total}</span><button data-page="prev" ${offset===0?'disabled':''}>Previous</button><button data-page="next" ${offset+50>=page.total?'disabled':''}>Next</button></div></section>`;
}
function softsimForm(action,card){
  const hex='[0-9a-fA-F]';
  const profileFields=`<label>Label<input name="label" required maxlength="256" value="${esc(card?.label||'')}"></label>
    <label>IMSI<input name="imsi" inputmode="numeric" pattern="[0-9]{5,15}" maxlength="15" required value="${esc(card?.imsi||'')}"></label>
    <label>ICCID<input name="iccid" inputmode="numeric" pattern="[0-9]{18,20}" maxlength="20" required value="${esc(card?.iccid||'')}"></label>
    <label>MSISDN<input type="tel" name="msisdn" maxlength="21" value="${esc(card?.msisdn||'')}"></label>`;
  const fields={
    create:`<label>Template<select name="template">${softsimTemplates.map(t=>`<option value="${esc(t.id)}">${esc(t.id)}</option>`).join('')}</select></label>${profileFields}`,
    edit:profileFields,
    enable:`<p>Enable ${esc(card?.label)} for assignment.</p>`,
    disable:`<p>Disable ${esc(card?.label)} and end its current SoftSIM session.</p>`,
    remove:`<p>Remove ${esc(card?.label)} from the SoftSIM and SIM lists?</p>`
  };
  const credentials=['create','edit'].includes(action)?[
    ['ki','Ki / K'],['opc','OPc'],
  ].map(([field,label])=>credentialInput(field,label,32,{required:action==='create',pattern:hex+'{32}',
    saved:action==='edit'?{protocol:'softsim',line:0,field}:null})).join(''):'';
  const credentialHint=action==='edit'?`<p class="field-hint">Use the eye buttons to show the current keys.
    ${card.line_id?'Release the SIM binding before you save changes.':'Enter a new value for each key you want to replace.'}</p>`:'';
  const advanced=['create','edit'].includes(action)?`<details>
    <summary>Advanced options</summary>
    <label>Group<select name="group_id"><option value="">No group (administrators only)</option>
      ${Object.values(cache.groups||{}).map(group=>`<option value="${esc(group.id)}" ${group.id===card?.group_id?'selected':''}>${esc(group.name)}</option>`).join('')}
    </select></label>
    <label>MNC length<select name="mnc_length">
      <option value="">Automatic from IMSI</option><option value="2" ${card?.mnc_length===2?'selected':''}>2 digits</option><option value="3" ${card?.mnc_length===3?'selected':''}>3 digits</option>
    </select></label>
    <div class="field-hint">Optional. The modem can use this value from EF_AD to read the home network code.</div>
    <label>SMS service centre (SMSC)<input type="tel" name="smsc" pattern="[+][1-9][0-9]{2,14}" maxlength="16"
      value="${esc(card?.smsc||'')}"></label>
    <div class="field-hint">Use the international number supplied by the card provider. This sets the default in EF.SMSP.</div>
    ${action==='create'?`<div data-softsim-sqn>${credentialInput('initial_sqn','Initial SQN',12,{pattern:hex+'{12}'})}
      <div class="field-hint">The default for a new USIM is 0. Enter 12 hexadecimal digits to set a different value.</div>
    </div>`:''}</details>`:'';
  const titles={create:'Add SoftSIM',edit:'Edit SoftSIM',remove:'Remove SoftSIM',enable:'Enable SoftSIM',disable:'Disable SoftSIM'};
  modal(titles[action],`<form id="softsim-form" autocomplete="off" data-mode="${action}" data-id="${esc(card?.id||'')}" data-revision="${card?.revision||0}">
    ${fields[action]}${credentials}${credentialHint}${advanced}<p id="form-error" class="error" role="alert"></p>
    <div class="modal-actions"><button type="button" data-close>Cancel</button><button type="submit" class="primary">${action==='remove'?'Remove':'Save'}</button></div></form>`);
  if(action==='create'){
    const form=$('#softsim-form'), template=form.elements.template;
    const setSqnAvailability=()=>{
      const sqn=form.querySelector('[data-softsim-sqn]');
      sqn.hidden=template.value!=='usim-aka-v1';
      form.elements.initial_sqn.disabled=sqn.hidden;
      if(sqn.hidden){
        form.elements.initial_sqn.value='';
        maskCredential(sqn.querySelector('[data-eye]'));
      }
    };
    template.addEventListener('change',setSqnAvailability);
    setSqnAvailability();
  }
}
function clearSoftsimInputs(form){
  form?.querySelectorAll('[data-eye]').forEach(button=>{
    button.closest('.credential-field').querySelector('[data-credential]').value='';
    maskCredential(button);
  });
}
async function submitSoftsim(form){
  const submit=form.querySelector('[type="submit"]');
  submit.disabled=true;
  const action=form.dataset.mode;
  const method={edit:'PATCH',remove:'DELETE'}[action]||'POST';
  const suffix={enable:'/actions',disable:'/actions'}[action]||'';
  const path='software-sims'+(action==='create'?'':`/${encodeURIComponent(form.dataset.id)}${suffix}`);
  try{
    if(location.protocol!=='https:')throw Error('Use HTTPS to change SoftSIM profiles.');
    const data=Object.fromEntries(new FormData(form));
    clearSoftsimInputs(form);
    if(action==='create'||action==='edit'){
      data.mnc_length=data.mnc_length?Number(data.mnc_length):null;
      if(!data.initial_sqn)delete data.initial_sqn;
    }
    if(action==='create')data.enabled=true;
    if(action==='edit')for(const field of ['ki','opc'])if(!data[field])delete data[field];
    if(action!=='create')data.expected_revision=Number(form.dataset.revision);
    if(action==='enable'||action==='disable')data.action=action;
    await api(path,{method,body:JSON.stringify(data)});
    $('#modal').close();
    await load();
  }catch(error){
    form.querySelector('#form-error').textContent=error.message;
  }finally{
    clearSoftsimInputs(form);
    submit.disabled=false;
  }
}
document.addEventListener('click',event=>{
  if(event.target.closest('[data-close]'))clearSoftsimInputs($('#softsim-form'));
  const button=event.target.closest('[data-softsim]');
  if(!button)return;
  const card=softsimRows.find(row=>row.id===button.dataset.id);
  if(button.dataset.softsim==='detail'&&card){
    modal(card.label,`<div class="detail-grid"><div><small>Template</small><p>${esc(card.template)}</p></div>
      <div><small>IMSI</small><p>${esc(card.imsi||'—')}</p></div>
      <div><small>Default SMS service centre</small><p>${esc(card.smsc||'—')}</p></div></div>
      <section class="card-diagnostics"><h3>ATR</h3>${atrDetails(card.atr,'softsim')}</section>`);
    return;
  }
  if(me?.role!=='admin')return;
  if(button.dataset.softsim==='create'||card)softsimForm(button.dataset.softsim,card);
});
$('#modal').addEventListener('cancel',()=>clearSoftsimInputs($('#softsim-form')));
$('#modal').addEventListener('close',()=>clearSoftsimInputs($('#softsim-form')));
document.addEventListener('submit',event=>{
  if(event.target.id==='softsim-form'){
    event.preventDefault();
    submitSoftsim(event.target);
  }
});
const deviceTransports={tcp:'TCP · 56012',udp:'UDP · 56011',tcp_rc4:'TCP with RC4 · 56212',udp_rc4:'UDP with RC4 · 56211'};
function transportOptions(selected){
  return Object.entries(deviceTransports).map(([value,label])=>
    `<option value="${value}" ${selected===value?'selected':''}>${label}</option>`).join('');
}
function credentialInput(name,label,limit,{required=false,saved,pattern}={}){
  return `<div class="credential-field">
    <label>${label}<input data-credential name="${name}" type="password" maxlength="${limit}"
      autocomplete="new-password" placeholder="${saved?'••••••••':''}" ${required?'required':''}
      ${pattern?`pattern="${esc(pattern)}"`:''}>
      <input data-revealed type="text" aria-label="Saved credential" autocomplete="off" readonly hidden>
    </label>
    <button type="button" class="credential-eye" data-eye ${saved?`data-saved="${saved.protocol}" data-line="${saved.line}" data-field="${saved.field||'password'}"`:''}
      aria-label="Show ${label}" aria-pressed="false">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" aria-hidden="true">
        <path d="M2 12s3.6-6 10-6 10 6 10 6-3.6 6-10 6-10-6-10-6Z"/><circle cx="12" cy="12" r="2.5"/>
        <path class="credential-eye-slash" d="M3 3l18 18"/>
      </svg>
    </button>
  </div>`;
}
function maskCredential(button){
  const field=button.closest('.credential-field');
  const input=field.querySelector('[data-credential]'), revealed=field.querySelector('[data-revealed]');
  revealed.value='';revealed.hidden=true;input.hidden=false;input.type='password';
  button.setAttribute('aria-pressed','false');
  button.setAttribute('aria-label',button.getAttribute('aria-label').replace(/^Hide /,'Show '));
}
async function toggleCredential(button){
  if(button.getAttribute('aria-pressed')==='true'){maskCredential(button);return;}
  const field=button.closest('.credential-field'), form=button.closest('form');
  const input=field.querySelector('[data-credential]'), revealed=field.querySelector('[data-revealed]');
  if(input.disabled)return;
  const protocol=button.dataset.saved;
  const softsim=protocol==='softsim';
  const id=softsim?form.dataset.id:form.dataset.deviceSetup||form.dataset.gatewayId;
  if(!input.value&&protocol&&id){
    button.disabled=true;
    try{
      const line=button.dataset.line==='selected'?Number(form.elements.line.value):Number(button.dataset.line);
      const credential=button.dataset.field;
      const path=softsim?`software-sims/${encodeURIComponent(id)}/credentials/reveal`:
        `devices/${encodeURIComponent(id)}/registration/reveal`;
      const body=softsim?{field:credential,expected_revision:Number(form.dataset.revision)}:{protocol,line,field:credential};
      const {value}=await api(path,{
        method:'POST',cache:'no-store',body:JSON.stringify(body),
      });
      if(!form.isConnected||!$('#modal').open||input.value||
         (softsim&&form.querySelector('[type="submit"]').disabled)||
         (button.dataset.line==='selected'&&line!==Number(form.elements.line.value))||field.closest('fieldset[disabled]'))return;
      revealed.value=value;revealed.hidden=false;input.hidden=true;
    }finally{button.disabled=false;}
  }else{
    input.type='text';
  }
  button.setAttribute('aria-pressed','true');
  button.setAttribute('aria-label',button.getAttribute('aria-label').replace(/^Show /,'Hide '));
}
function setupService(name,label,on,body){
  return `<section class="device-setup-service">
    <label><input type="checkbox" data-setup-service="${name}" ${on?'checked':''}> ${label}</label>
    <fieldset data-setup-fields="${name}" ${on?'':'disabled hidden'}>${body}</fieldset>
  </section>`;
}
function setupSmsRows(count,previous=[]){
  return Array.from({length:count},(_,i)=>{
    const line=i+1,entry=previous[i]||{};
    return `<fieldset class="device-setup-line"><legend>Line ${line}</legend>
      <label>SMS Client ID<input name="setup_sms_id_${line}" required maxlength="64" value="${esc(entry.wire_id||'')}"></label>
      ${credentialInput(`setup_sms_secret_${line}`,'SMS password',64,{required:!entry.saved,
        saved:entry.saved?{protocol:'sms',line}:null})}
    </fieldset>`;
  }).join('');
}
function setupSections(data={}){
  const {items=[],sim:simItems=[],setup,capacity=0,primary,name=''}=data;
  const remote=items.find(item=>item.protocol==='radmin'), sim=simItems[0];
  const smsEntries=Array.from({length:capacity},(_,i)=>{
    const entry=items.find(item=>item.protocol==='sms'&&item.line===i+1);
    return entry?{wire_id:entry.wire_id,saved:true}:undefined;
  });
  const source=setup?setup.source_ip:(remote?.source_ip||sim?.source_ip||items[0]?.source_ip);
  const radminSection=setupService('radmin','RADMIN · TCP 1920',setup?.radmin??(Boolean(remote)||primary==='radmin'),`
      <label>Remote Server ID<input name="setup_radmin_id" required maxlength="128" value="${esc(remote?.wire_id||name)}"></label>
      ${credentialInput('setup_radmin_secret','Remote Server Key',128,{required:!remote,
        saved:remote?{protocol:'radmin',line:0}:null})}`);
  const smsSection=setupService('sms','SMS Server · UDP 44444',setup?.sms??smsEntries.some(Boolean),`
      <div data-setup-sms-rows>${setupSmsRows(capacity,smsEntries)}</div>`);
  const simSection=setupService('sim','Remote SIM',setup?.sim??(Boolean(sim)||primary==='sim'),`
      <label>Remote SIM base ID<input name="setup_base_id" type="number" min="1" max="42949672" required value="${esc(sim?.base_id??'')}"></label>
      ${credentialInput('setup_sim_secret','SIM password',63,{required:!sim,saved:sim?{protocol:'sim',line:0}:null})}
      <details><summary>Remote SIM options</summary>
        <label>Net protocol<select name="setup_transport" data-saved-transport="${esc(sim?.transport||'')}">${transportOptions(sim?.transport)}</select></label>
        ${credentialInput('setup_cipher','Encryption Key',128,{saved:sim?.transport.endsWith('_rc4')?
          {protocol:'sim',line:0,field:'encryption_key'}:null})}
        <label data-setup-format>SIM Data Format<select name="setup_format"><option value="long">Long Command</option>
          <option value="short" ${sim?.data_format==='short'?'selected':''}>Short Command</option></select></label>
      </details>`);
  return `${primary==='sim'?simSection+radminSection+smsSection:radminSection+smsSection+simSection}
    ${setupService('provision','Auto-provision · HTTP 3977',Boolean(setup?.provision_url),`
      <label>Firmware profile<select name="setup_profile" data-profile="${esc(setup?.profile||'')}" required></select></label>
      <label>Refresh interval, seconds<input name="setup_refresh" type="number" min="0" max="86400" required value="${setup?.profile?setup.refresh_seconds:600}"></label>
      <p class="field-hint">Leave the device serial number empty to learn it from the first authorized profile download.</p>
      ${setup?.provision_url?`
        <label>Provision Server URL<input data-provision-url type="password" readonly value="${esc(setup.provision_url)}"></label>
        <div class="modal-actions"><button type="button" data-copy-provision>Copy Provision Server URL</button></div>
        <p class="field-hint">Last profile response: ${setup.last_download?date(setup.last_download):'None'}</p>`:''}`)}
    ${source?`<details><summary>Source address restriction</summary>
      <label>Device source IPv4 address<input name="setup_source" maxlength="15" value="${esc(source)}"></label>
      <p class="field-hint">Clear this address to accept registrations from changing device addresses.</p>
    </details>`:''}`;
}
function syncDeviceSetup(form){
  const outer=form.querySelector('[data-setup-fields-all]');
  if(!outer)return;
  const adding=form.hasAttribute('data-create-setup');
  const inventoryOnly=adding&&!form.querySelector('[data-enable-setup]').checked;
  outer.hidden=outer.disabled=inventoryOnly;
  if(outer.disabled)return;
  const kind=form.elements.kind?.value||form.dataset.kind;
  const count=Number(form.elements.capacity?.value||form.dataset.capacity);
  const bank=kind==='simbank';
  for(const toggle of outer.querySelectorAll('[data-setup-service]')){
    const inputs=outer.querySelector(`[data-setup-fields="${toggle.dataset.setupService}"]`);
    if(toggle.dataset.setupService==='sms')toggle.closest('section').hidden=bank;
    inputs.hidden=inputs.disabled=!toggle.checked||(bank&&toggle.dataset.setupService==='sms');
  }
  outer.querySelector('[data-setup-format]').hidden=bank;
  const transport=form.elements.setup_transport;
  const cipher=form.elements.setup_cipher;
  const cipherField=cipher.closest('.credential-field');
  cipherField.hidden=cipher.disabled=!transport.value.endsWith('_rc4');
  if(cipher.disabled)maskCredential(cipherField.querySelector('[data-eye]'));
  cipher.required=!cipher.disabled&&transport.value!==transport.dataset.savedTransport;
  const rows=outer.querySelector('[data-setup-sms-rows]');
  const rowCount=bank||!Number.isInteger(count)?0:Math.min(256,Math.max(0,count));
  if(rows.childElementCount!==rowCount){
    const previous=[...rows.children].map(row=>{
      const secret=row.querySelector('[data-credential]');
      return {wire_id:row.querySelector('input').value,secret:secret.value,saved:!secret.required};
    });
    rows.innerHTML=setupSmsRows(rowCount,previous);
    previous.slice(0,rowCount).forEach((entry,i)=>{form.elements[`setup_sms_secret_${i+1}`].value=entry.secret;});
  }
  const profile=form.elements.setup_profile;
  const previous=profile.value||profile.dataset.profile;
  const options=bank?[['smbt32','SMBT32 · external SIM Server']]:
    [[count===1?'goip1-ghsfvt':'goip-gst',count===1?'GoIP-1 · GHSFVT':'GoIP · GST multiline']];
  if(!bank&&count<=8)options.push(['goip-gs','GoIP · GS']);
  profile.replaceChildren(...options.map(([value,label])=>new Option(label,value,false,value===previous)));
}
function deviceSetupRequest(form,data){
  const selected=name=>!form.querySelector(`[data-setup-fields="${name}"]`).disabled;
  const kind=data.kind||form.dataset.kind;
  const count=Number(data.capacity||form.dataset.capacity);
  return {
    source_ip:data.setup_source?.trim()||null,
    serial:data.setup_serial?.trim(),
    radmin:selected('radmin')?{wire_id:data.setup_radmin_id,secret:data.setup_radmin_secret}:null,
    sms:selected('sms')?Array.from({length:count},(_,i)=>({line:i+1,wire_id:data[`setup_sms_id_${i+1}`],
      secret:data[`setup_sms_secret_${i+1}`]})):null,
    sim:selected('sim')?{base_id:Number(data.setup_base_id),transport:data.setup_transport,
      secret:data.setup_sim_secret,encryption_key:data.setup_cipher||'',data_format:kind==='simbank'?'':data.setup_format}:null,
    provision:selected('provision')?{profile:data.setup_profile,refresh_seconds:Number(data.setup_refresh)}:null,
  };
}
async function showDeviceSetup(id){
  const data=await api('devices/'+encodeURIComponent(id)+'/setup');
  const primary=!data.setup&&!data.items.length&&!data.sim.length?(data.kind==='simbank'?'sim':'radmin'):null;
  const name=currentRows.find(device=>device.id===id)?.name||'';
  const services=[['RADMIN',data.items.filter(item=>item.protocol==='radmin')],
    ['SMS Server',data.items.filter(item=>item.protocol==='sms')],['Remote SIM',data.sim]];
  const status=services.filter(([,entries])=>entries.length).map(([label,entries])=>{
    const last=entries.map(entry=>entry.last_seen).filter(Boolean).sort().at(-1);
    return `<li>${label} · ${last?'Last registration '+date(last):'Waiting for registration'}</li>`;
  }).join('');
  modal('Device setup',`<form id="entity-form" data-device-setup="${esc(id)}" data-kind="${esc(data.kind)}" data-capacity="${data.capacity}" autocomplete="off">
    <div class="entity-form-fields">
      ${data.server_address?`<p class="field-hint">Server address for the device <code>${esc(data.server_address)}</code></p>`:''}
      ${status?`<ul class="device-registration-status">${status}</ul>`:'<p class="field-hint">No device credentials saved.</p>'}
      ${data.credential_store_ready?`<label>Serial number<input name="setup_serial" maxlength="64" value="${esc(data.serial)}"></label>
        <fieldset data-setup-fields-all>${setupSections({...data,name,primary})}</fieldset>`:
        '<p>Configure the gateway credential store on the server first.</p>'}
    </div>
    <p id="form-error" class="error" role="alert"></p>
    <div class="modal-actions"><button type="button" data-close>Close</button>${data.credential_store_ready?'<button type="submit" class="primary">Save setup</button>':''}</div>
  </form>`);
  syncDeviceSetup($('#entity-form'));
}

async function showHardwareProfile(id){
  const [device,profiles]=await Promise.all([api('devices/'+encodeURIComponent(id)),api('device-profiles?limit=500')]);
  const builtInProfiles=[smsBenchProfile,dialBenchProfile,'enrolled-remote-sim-tcp','ghsfvt-68-2-softsim-bench'];
  const options=profiles.items.filter(item=>item.device_kind===device.kind&&
    !builtInProfiles.includes(item.id)).map(item=>
    `<option value="${esc(item.id)}" ${item.id===device.profile_id?'selected':''}>${esc(item.model)} · ${esc(item.firmware)} · ${esc(item.evidence_kind)}</option>`
  ).join('');
  modal('Hardware profile',`<form id="entity-form" data-hardware-profile="${esc(id)}">
    <div class="entity-form-fields">
      <label>Model<input name="model" value="${esc(device.model)}" maxlength="256"></label>
      <label>Firmware<input name="firmware" value="${esc(device.firmware)}" maxlength="256"></label>
      <label>Profile<select name="profile_id"><option value="">Automatic</option>${options}</select></label>
      ${device.kind==='gateway'?'<p class="field-hint">OpenGoIP selects supported commands for known firmware. Select a tested profile for other firmware.</p>':''}
      ${[smsBenchProfile,dialBenchProfile].includes(device.profile_id)?'<p>Available on this firmware: SMS, USSD menus, and dial tests.</p>':''}
    </div>
    <p id="form-error" class="error" role="alert"></p>
    <div class="modal-actions"><button type="button" data-close>Close</button>
      ${device.kind==='gateway'?`<button type="button" data-native-profile="${esc(id)}">Add tested profile</button>`:''}
      <button type="submit" class="primary">Save profile</button></div>
  </form>`);
}

function newNativeProfile(id){
  const device=cache.devices[id];
  modal('Add tested gateway profile',`<form id="entity-form" data-new-native-profile="${esc(id)}">
    <div class="entity-form-fields">
      <label>Model<input name="model" value="${esc(device?.model||'')}" maxlength="256" required></label>
      <label>Firmware<input name="firmware" value="${esc(device?.firmware||'')}" maxlength="256" required></label>
      <label>Hardware test evidence<input name="evidence_ref" maxlength="256" required></label>
      <fieldset class="device-setup-line"><legend>Operations tested on this firmware</legend>
        <label><input type="checkbox" name="capability" value="sms.send"> Send SMS</label>
        <label><input type="checkbox" name="capability" value="ussd.start"> Send USSD</label>
        <label><input type="checkbox" name="capability" value="softsim.t0"> Use SoftSIM with direct T=0</label>
      </fieldset>
      <p class="field-hint">Use a test report for the installed firmware. The profile uses native UTF-8 datagrams and supports one SMS segment per request.</p>
    </div>
    <p id="form-error" class="error" role="alert"></p>
    <div class="modal-actions"><button type="button" data-hardware-settings="${esc(id)}">Back</button>
      <button class="primary" type="submit">Create and assign profile</button></div>
  </form>`);
}
function createForm(){
  const {create,table}=specs[route()];
  const createsJob=['messages','ussd','remotes','bindings'].includes(table);
  const communications=summaryEnabled&&['messages','ussd'].includes(table);
  const managed=summaryEnabled&&table==='devices';
  const bank=route()==='banks';
  const inventory=managed?`
    <input type="hidden" name="kind" value="${bank?'simbank':'gateway'}">
    <label>Serial number<input name="serial" maxlength="64"></label>
    <p class="field-hint">OpenGoIP uses this serial number as the PPTP username.</p>
    <fieldset data-setup-fields-all>${setupSections({capacity:bank?32:1,primary:bank?'sim':'radmin'})}</fieldset>
    <details data-inventory-details><summary>Inventory options</summary>
      <label><input type="checkbox" data-enable-setup checked> Set up device connections</label>
      <label>Name<input name="name" maxlength="256"></label>
      <label>${bank?'Slots':'Physical lines'}<input name="capacity" type="number" min="1" max="256" required value="${bank?32:1}"></label>
    </details>`:communications?communicationFields(table):fields[table].map(field).join('');
  const jobHint=table==='bindings'?'<p class="field-hint">You can assign a SIM from an offline slot. The job waits for the slot and the GoIP line to connect.</p>':
    createsJob&&!communications?'<p class="field-hint">A job will be created with the status "Waiting for adapter". No command will be sent to a device.</p>':'';
  const configHint=table==='configs'?'<p class="field-hint">Only a redacted preview is saved. It cannot be used to restore the configuration.</p>':'';
  modal(create,`<form id="entity-form" ${managed?'data-create-setup':''} autocomplete="off">
    <div class="entity-form-fields">${inventory}${jobHint}${configHint}</div>
    <p id="form-error" class="error" role="alert"></p>
    <div class="modal-actions"><button type="button" data-close>Cancel</button><button type="submit" class="primary">${communications?'Queue request':createsJob?'Create job':'Save'}</button></div>
  </form>`);
  if(communications&&table==='ussd'){
    const form=$('#entity-form');
    form.elements.line_id.addEventListener('change',()=>updateUssdForm(form));
    updateUssdForm(form);
  }
  if(managed)syncDeviceSetup($('#entity-form'));
}

function communicationFields(table){
  const line=new URLSearchParams(location.hash.split('?')[1]||'').get('line_id')||'';
  const lines=Object.values(cache.lines||{});
  const selected=line||(table==='ussd'?(lines.find(item=>item.ussd_ready)?.id||(lines.length===1?lines[0].id:'')):'');
  const selector=`<label>Gateway line<select name="line_id" required>${selectOptions('lines',selected)}</select></label>`;
  const service=table==='messages'?`<label>Recipient<input type="tel" name="recipient" pattern="[+]?[0-9]{3,20}" inputmode="tel" required></label>
    <label>Message<textarea name="text" rows="8" maxlength="3000" required></textarea></label>
    <output class="field-hint" data-message-length>0 / 3000 bytes</output>`:
    '<label>USSD command<input name="command" maxlength="512" placeholder="*123#" required></label>'+
    '<label data-ussd-menu hidden><input type="checkbox" name="interactive"> Keep session open for menu replies</label>';
  return selector+service+(table==='ussd'?'<p class="field-hint" data-ussd-hint></p><div data-ussd-setup></div>':
    '<p class="field-hint">The request stays in the queue until a compatible adapter accepts it.</p>');
}

function updateUssdForm(form){
  const line=cache.lines?.[form.elements.line_id.value];
  const needsProfile=line?.binding_state==='bound'&&line.registration_state==='registered'&&!line.ussd_ready;
  form.querySelector('[data-ussd-menu]').hidden=!line?.ussd_menu_supported;
  form.elements.interactive.disabled=!line?.ussd_menu_supported;
  let hint='';
  if(!line)hint=form.elements.line_id.options.length>1?'Select a gateway line.':'No gateway lines are available.';
  else if(line.binding_state!=='bound')hint='Waiting for the gateway to confirm the assigned SIM.';
  else if(line.registration_state!=='registered')hint='Waiting for cellular registration for this SIM.';
  else if(!line.ussd_ready)hint='Check the gateway firmware and SMS Server settings.';
  form.querySelector('[data-ussd-hint]').textContent=hint;
  form.querySelector('[data-ussd-setup]').innerHTML=needsProfile&&me.role==='admin'?
    `<button type="button" data-hardware-settings="${esc(line.device_id)}">Hardware profile</button>`:'';
  form.querySelector('[type=submit]').disabled=!line?.ussd_ready;
}

async function showGatewayRegistration(id,protocol){
  const path='devices/'+encodeURIComponent(id)+'/registration';
  const {items,sim:simItems,kind,credential_store_ready:ready}=await api(path);
  const bank=kind==='simbank';
  const choices=bank?{sim:'Remote SIM',radmin:'Remote Control'}:
    {sms:'SMS Server',radmin:'Remote Control',sim:'Remote SIM'};
  protocol=Object.hasOwn(choices,protocol)?protocol:Object.keys(choices)[0];
  const sms=protocol==='sms', sim=protocol==='sim';
  const registrations=sim?simItems:items.filter(item=>item.protocol===protocol);
  const simSettings=sim?registrations[0]:undefined;
  const selected=sms?registrations.find(item=>item.line===1):registrations[0];
  const cipherSaved=simSettings?.transport.endsWith('_rc4');
  const configured=registrations.map(item=>`<li>
    <strong>${esc(item.wire_id)}</strong> · ${esc(item.source_ip??'Any source IPv4')}
    ${sim?' · '+(bank?'Slot ':'Line ')+item.ordinal:sms?' · Line '+item.line:''}
    <small>Last accepted registration: ${item.last_seen?date(item.last_seen):'None'}</small>
    ${sim?'':`<button type="button" data-revoke-registration="${esc(id)}" data-protocol="${protocol}" data-line="${item.line}">Revoke</button>`}
  </li>`).join('');
  const tabs=Object.entries(choices).map(([value,label])=>`<button type="button" data-gateway-registration="${esc(id)}" data-protocol="${value}" aria-pressed="${protocol===value}">${label}</button>`).join('');
  const format=bank?'<input name="data_format" type="hidden" value="">':
    `<label>SIM Data Format<select name="data_format"><option value="long">Long Command</option>
      <option value="short" ${simSettings?.data_format==='short'?'selected':''}>Short Command</option></select></label>`;
  const simFields=`<label>Remote SIM base ID<input name="base_id" type="number" min="1" max="42949672" value="${esc(simSettings?.base_id??'')}" required></label>
    <details><summary>Remote SIM options</summary>
      <label>Net protocol<select name="transport">${transportOptions(simSettings?.transport)}</select></label>
      ${credentialInput('encryption_key','Encryption Key',128,{saved:cipherSaved?{protocol,line:0,field:'encryption_key'}:null})}
      ${format}
    </details>`;
  const registrationFields=sms?'<label>Physical line<input name="line" type="number" min="1" max="256" value="1" required></label>':'';
  const idField=sim?simFields:registrationFields+
    `<label>${sms?'SMS Client ID':'Remote Server ID'}<input name="wire_id" required maxlength="128" value="${esc(selected?.wire_id||'')}"></label>`;
  modal(bank?'SIMbank registration':'Gateway registration',`<form id="entity-form" data-gateway-id="${esc(id)}" data-protocol="${protocol}" autocomplete="off">
    <div class="entity-form-fields">
      <div class="modal-actions">${tabs}</div>
      ${configured?`<details><summary>${registrations.length} configured endpoint(s)</summary><ul>${configured}</ul></details>`:'<p>No credentials configured for this transport.</p>'}
      ${sim&&configured?`<button type="button" data-revoke-registration="${esc(id)}" data-protocol="sim" data-line="0">Revoke SIM credentials</button>`:''}
      <p class="field-hint">${sim?'The Remote SIM listener records authenticated registrations.':sms?'UDP port 44444. Use the settings from the SMS page.':'TCP port 1920. Use the settings from Preferences → Remote Control.'}</p>
      ${ready?`${idField}
        ${credentialInput('secret',sim?'SIM password':sms?'SMS password':'Remote Server Key',sim?63:128,{
          required:!selected,saved:selected?{protocol,line:sms?'selected':0}:null})}
        <label>Source IPv4 address (optional)<input name="source_ip" value="${esc(selected?.source_ip??'')}" maxlength="15"></label>
        <p class="field-hint">Leave empty to accept valid registrations from any source address allowed by the listener.</p>`:
        '<p class="error">Configure the gateway credential store on the server first.</p>'}
    </div>
    <p id="form-error" class="error" role="alert"></p>
    <div class="modal-actions"><button type="button" data-close>Close</button>${ready?'<button type="submit" class="primary">Save credentials</button>':''}</div>
  </form>`);
  const form=$('#entity-form');
  if(ready&&sms){
    form.elements.line.addEventListener('change',()=>{
      const entry=registrations.find(item=>item.line===Number(form.elements.line.value));
      const secret=form.elements.secret,eye=secret.closest('.credential-field').querySelector('[data-eye]');
      maskCredential(eye);secret.value='';
      secret.required=!entry;secret.placeholder=entry?'••••••••':'';
      Object.assign(eye.dataset,{saved:entry?protocol:'',line:'selected',field:'password'});
      form.elements.wire_id.value=entry?.wire_id||'';
      form.elements.source_ip.value=entry?.source_ip||'';
    });
  }
}

$('#modal').addEventListener('close',()=>{
  for(const input of document.querySelectorAll('#entity-form [data-credential],#entity-form [data-revealed],#entity-form [data-provision-url]'))input.value='';
  for(const button of document.querySelectorAll('#entity-form [data-eye]'))maskCredential(button);
});
function bindingDialog(record,operation){
  const name=entityName('sims',record.sim_id);
  const line=entityName('lines',record.line_id);
  const labels={replace:'Edit assignment',retry:'Retry assignment',discard:'Remove assignment'};
  const fields=operation==='replace'?
    `<label>SIM<select name="sim_id" required>${selectOptions('sims',record.sim_id,item=>item.enabled)}</select></label>
      <label>GoIP line<select name="line_id" required>${selectOptions('lines',record.line_id)}</select></label>`:
    `<p><strong>${esc(name)}</strong> · ${esc(line)}</p>`;
  const unavailable=operation==='retry'&&cache.sims[record.sim_id]?.assignment_available===false;
  const retryHint=record.can_restart_assignment?
    'This starts a new exchange with the same SIM and GoIP line. The closed exchange stays in history.':
    'A new assignment request replaces the previous pending request.';
  const hint={replace:'The current assignment moves to history. The selected SIM and line receive a new assignment.',
    retry:unavailable?'The selected SIM is unavailable for assignment.':retryHint,
    discard:'This frees the SIM and line on the server and keeps the assignment in history.'}[operation];
  modal(labels[operation],`<form id="binding-form" data-id="${esc(record.id)}" data-op="${operation}" data-generation="${record.generation}">
    ${fields}<p class="field-hint">${hint}</p><p id="form-error" class="error" role="alert"></p>
    <div class="modal-actions"><button type="button" data-close>Cancel</button><button class="primary" ${unavailable?'disabled':''}>${labels[operation]}</button></div>
    </form>`);
}

async function refreshAssignmentSims(){
  const ticket=requestSerial;
  const items=[];
  while(true){
    const page=await api(`sims?limit=500&offset=${items.length}`,{cache:'no-store'});
    if(ticket!==requestSerial||route()!=='bindings')return false;
    items.push(...page.items);
    if(!page.items.length||items.length>=page.total)break;
  }
  cache.sims=Object.fromEntries(items.map(sim=>[sim.id,sim]));
  return true;
}

function detail(id){
  const s=specs[route()],r=currentRows.find(x=>x.id===id);
  if(!r)return;
  const line=s.table==='lines'&&summaryEnabled;
  const fields=line?lineFields.filter(key=>Object.hasOwn(r,key)&&(r[key]!=null||key==='last_seen')):
    Object.keys(r).filter(key=>!['text','redacted_text','password','can_manage_assignment','can_restart_assignment','saved_identifiers'].includes(key));
  const title=line?entityName('devices',r.device_id)+' · Line '+r.ordinal:r.name||r.label||s.title;
  let diagnostics='';
  if(s.table==='sims')diagnostics=cardDiagnosticsSection(id);
  if(s.table==='lines'){
    if(r.sim_id)diagnostics=cardDiagnosticsSection(r.sim_id);
    if(me.role!=='viewer')diagnostics+=cardDiagnosticsSection(id,{apdu:true,simId:r.sim_id});
  }
  if(s.table==='bindings'){
    diagnostics=cardDiagnosticsSection(r.sim_id);
    if(r.desired_state==='bound'&&me.role!=='viewer'){
      diagnostics+=cardDiagnosticsSection(r.line_id,{apdu:true,simId:r.sim_id});
    }
  }
  modal(title,`${diagnostics}<div class="detail-grid">${fields.map(key=>`<div><small>${esc((line&&lineLabels[key])||labels[key]||captions[key]||key)}</small><p>${cell(key,r[key])}</p></div>`).join('')}</div>${r.text?`<pre class="detail-text">${esc(r.text)}</pre>`:''}${r.redacted_text?`<pre class="detail-text">${esc(r.redacted_text)}</pre>`:''}${s.table==='bindings'?`<div class="modal-actions binding-actions">${recordActions(s,r).map(action=>`<button type="button" data-op="${action.operation}" data-id="${esc(r.id)}">${action.label}</button>`).join('')}</div>`:''}${s.table==='devices'?`<p>${summaryEnabled&&me.role==='admin'?`<button type="button" data-open-device-setup="${esc(r.id)}">Device setup</button> <button type="button" data-gateway-registration="${esc(r.id)}">${r.kind==='simbank'?'SIMbank registration':'Gateway registration'}</button> <button type="button" data-hardware-settings="${esc(r.id)}">Hardware profile</button> <a href="#connections?device_id=${encodeURIComponent(r.id)}" data-close>Connection log</a> `:''}<a href="#${r.kind==='gateway'?'lines':'slots?device_id='+encodeURIComponent(r.id)}" data-close>Open ${r.kind==='gateway'?'lines':'slots'} in the inventory →</a></p>`:''}`);}
async function serverPage(s){const data=await api('server');$('#content').innerHTML=pageHead(s)+notice()+`<div class="settings-layout"><section class="panel"><div class="panel-title"><h2>Platform settings</h2></div><form id="settings-form" class="settings-form"><label>Portal name<input name="portal_name" value="${esc(data.settings.portal_name)}" required ${me.role==='admin'?'':'disabled'}></label><label>Time zone<input name="timezone" value="${esc(data.settings.timezone)}" ${me.role==='admin'?'':'disabled'}></label><label>Retention policy, days<input name="retention_days" type="number" min="1" max="3650" value="${esc(data.settings.retention_days)}" ${me.role==='admin'?'':'disabled'}></label><p class="field-hint">The policy value is saved. Automatic data cleanup is not implemented yet.</p>${me.role==='admin'?'<button class="primary" type="submit">Save settings</button>':''}</form></section><section class="panel"><div class="panel-title"><h2>Component status</h2></div>${[['Portal and API','Running'],['Database',esc(data.database)+' · schema v'+esc(data.schema_version)],['Native devices',summaryEnabled?'See Device connections':'Not connected'],['Worker jobs',data.worker_mode==='simulation'?'Manual simulation':'Not connected'],['Voice / Relay','Phase 2']].map(([name,value])=>`<div class="module-row"><span>${name}</span><span class="badge">${value}</span></div>`).join('')}<div class="module-row"><div>Inventory export<small>Excludes passwords, sessions, and message content from SMS.</small></div>${me.role==='admin'?'<button data-action="export">Download JSON</button>':''}</div></section></div>`;}
document.addEventListener('click',async e=>{const button=e.target.closest('button,a');if(!button)return;try{if(button.hasAttribute('data-close')){$('#modal').close();return;}if(button.dataset.gatewayRegistration){
    await showGatewayRegistration(button.dataset.gatewayRegistration,button.dataset.protocol);return;
  }if(button.dataset.openDeviceSetup){
    await showDeviceSetup(button.dataset.openDeviceSetup);return;
  }if(button.dataset.hardwareSettings){
    await showHardwareProfile(button.dataset.hardwareSettings);return;
  }if(button.dataset.nativeProfile){
    newNativeProfile(button.dataset.nativeProfile);return;
  }if(button.hasAttribute('data-eye')){
    await toggleCredential(button);return;
  }if(button.hasAttribute('data-copy-provision')){
    await navigator.clipboard.writeText($('#entity-form [data-provision-url]').value);
    toast('Provision Server URL copied.');return;
  }if(button.dataset.op==='remote-web'){
    await openRemoteWeb(button.dataset.id);
    if(route()==='remotes')await load();
    return;
  }if(button.dataset.op==='read-device-info'){
    await openRemoteWeb(button.dataset.id,'device-info');return;
  }if(button.dataset.op==='read-sim-bank'){
    await openRemoteWeb(button.dataset.id,'sim-slots');return;
  }if(button.dataset.op==='remote-revoke'){
    await api('remotes/'+encodeURIComponent(button.dataset.id)+'/revoke',{method:'POST',body:'{}'});
    await load();toast('Remote session closed.');return;
  }if(route()==='bindings'&&['replace','retry','discard'].includes(button.dataset.op)){
    if(button.dataset.op!=='discard'&&!await refreshAssignmentSims())return;
    const record=currentRows.find(item=>item.id===button.dataset.id);
    if(record)bindingDialog(record,button.dataset.op);
    return;
  }if(button.dataset.op==='delete'){
    const record=currentRows.find(item=>item.id===button.dataset.id);
    if(!record)return;
    modal(record.kind==='simbank'?'Delete SIM bank':'Delete gateway',
      `<p>Delete <strong>${esc(record.name)}</strong> and its saved connections?</p>
      <form id="action-form" data-id="${esc(record.id)}" data-op="delete">
        <p id="form-error" class="error" role="alert"></p>
        <div class="modal-actions"><button type="button" data-close>Cancel</button><button class="primary">Delete</button></div>
      </form>`);
    return;
  }if(button.dataset.revokeRegistration){
    const {revokeRegistration:id,protocol,line}=button.dataset;
    await api('devices/'+encodeURIComponent(id)+'/registration',{method:'DELETE',body:JSON.stringify({protocol,line:Number(line)})});
    await showGatewayRegistration(id,protocol);toast('Credentials revoked.');return;
  }if(button.dataset.action==='refresh'){await load();return;}if(button.dataset.action==='create'){
    if(route()==='bindings'&&!await refreshAssignmentSims())return;
    if(summaryEnabled&&route()==='ussd'){
      const ticket=requestSerial;
      const {items}=await api('lines?limit=500');
      if(ticket!==requestSerial||route()!=='ussd')return;
      cache.lines=Object.fromEntries(items.map(line=>[line.id,line]));
    }
    createForm();return;
  }if(button.hasAttribute('data-dial-test')){
    const ticket=requestSerial;
    const {items}=await api('lines?limit=500');
    if(ticket!==requestSerial||route()!=='calls')return;
    cache.lines=Object.fromEntries(items.map(line=>[line.id,line]));
    showDialTest();return;
  }if(button.dataset.ussdRefresh){await showUssd(button.dataset.ussdRefresh);return;}
  if(button.hasAttribute('data-card-diagnostics-refresh')){
    await showCardDiagnostics(button.closest('[data-card-diagnostics]'));return;
  }
  if(button.dataset.callDetail){await showCall(button.dataset.callDetail);return;}
  if(button.dataset.callCancel){
    await api('sim-activity-runs/'+encodeURIComponent(button.dataset.callCancel)+'/cancel',{method:'POST',body:'{}'});
    await showCall(button.dataset.callCancel);return;
  }
  if(button.dataset.detail){
    if(route()==='ussd'&&summaryEnabled&&me.role!=='viewer'){await showUssd(button.dataset.detail);return;}
    detail(button.dataset.detail);
    await Promise.all([showNetworkDetail(button.dataset.detail),
      ...Array.from(document.querySelectorAll('#modal-content [data-card-diagnostics]'),showCardDiagnostics)]);return;
  }if(button.dataset.wire){const r=currentRows.find(x=>x.id===button.dataset.wire);modal('Line identifier',`<form id="wire-form" data-id="${r.id}"><label>Wire ID<input name="wire_id" value="${esc(r.wire_id)}" required maxlength="64"></label><p class="field-hint">Enter the actual identifier from the SMS/GoIP, settings, not the table row number.</p><p id="form-error" class="error"></p><div class="modal-actions"><button class="primary">Save</button></div></form>`);return;}if(button.dataset.page){offset=Math.max(0,offset+(button.dataset.page==='next'?50:-50));await load();return;}if(button.dataset.op){const s=specs[route()],r=currentRows.find(x=>x.id===button.dataset.id);modal('Confirm action',`<p>Object: <strong>${esc(r.name||r.label||r.id)}</strong></p><p>Action: ${esc({release:'request release of SIM',cancel:'cancel the job before dispatch',enable:'enable the inventory record',disable:'disable the inventory record',config_backup:'create a configuration backup job'}[button.dataset.op])}.</p><form id="action-form" data-id="${r.id}" data-op="${button.dataset.op}" data-generation="${r.generation||0}"><p id="form-error" class="error"></p><div class="modal-actions"><button type="button" data-close>Cancel</button><button class="primary">Confirm</button></div></form>`);return;}if(button.dataset.action==='export'){const data=await api('export'),a=document.createElement('a');a.href=URL.createObjectURL(new Blob([JSON.stringify(data,null,2)],{type:'application/json'}));a.download='goip-catalog.json';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000);return;}if(button.dataset.action==='bulk'){const ids=[...document.querySelectorAll('.row-select:checked')].map(x=>x.value);if(!ids.length){toast('Select devices first.');return;}modal('Bulk restart',`<p>Separate jobs will be created for ${ids.length} devices:</p><ul>${ids.map(id=>`<li>${esc(entityName('devices',id))}</li>`).join('')}</ul><p class="field-hint">Jobs will remain pending until a device adapter is available.</p><form id="bulk-form" data-ids="${ids.join(',')}"><div id="bulk-results"></div><div class="modal-actions"><button type="button" data-close>Cancel</button><button class="primary">Create jobs</button></div></form>`);}}catch(error){toast(error.message);}});
document.addEventListener('submit',async e=>{e.preventDefault();const form=e.target;if(form.closest('.noc')||form.id==='softsim-form'||form.id==='pptp-password-source'||form.id.startsWith('subscription-'))return;
if(form.id==='ussd-menu-form'){
  const action=e.submitter?.value||'reply';
  const body={action,step_id:Number(form.dataset.step)};
  if(action==='reply')body.command=form.elements.command.value;
  const buttons=form.querySelectorAll('[type=submit]');
  buttons.forEach(button=>button.disabled=true);
  try{
    await api('ussd/'+encodeURIComponent(form.dataset.id)+'/actions',{method:'POST',body:JSON.stringify(body)});
    await showUssd(form.dataset.id);
  }catch(error){form.querySelector('#form-error').textContent=error.message;}
  finally{buttons.forEach(button=>button.disabled=false);}
  return;
}
if(form.id==='binding-form'){
  const submit=form.querySelector('button.primary');
  submit.disabled=true;
  try{
    const body={action:form.dataset.op,expected_generation:Number(form.dataset.generation),
      ...Object.fromEntries(new FormData(form))};
    await api('bindings/'+encodeURIComponent(form.dataset.id)+'/actions',{method:'POST',body:JSON.stringify(body)});
    $('#modal').close();
    await load();
    toast(body.action==='discard'?'Assignment removed.':'Assignment saved.');
  }catch(error){
    form.querySelector('#form-error').textContent=error.message;
  }finally{
    submit.disabled=false;
  }
  return;
}
if(form.id==='traffic-filters'){
  const query=new URLSearchParams(location.hash.split('?')[1]||'');
  const line=form.elements.line_id.value;
  if(line)query.set('line_id',line);else query.delete('line_id');
  const hash='#'+route()+(query.size?'?'+query:'');
  if(location.hash===hash)await load();else location.hash=hash;
  return;
}if(form.id==='connection-filters'){
  const query=new URLSearchParams([...new FormData(form)].filter(([,value])=>value));
  const hash='#connections'+(query.size?'?'+query:'');
  if(location.hash===hash)await load();else location.hash=hash;
  return;
}if(form.id==='node-leg-filters'){
  const query=new URLSearchParams([...new FormData(form)].filter(([,value])=>value));
  const hash='#node-legs'+(query.size?'?'+query:'');
  if(location.hash===hash)await load();else location.hash=hash;
  return;
}if(form.id==='node-route-filters'){
  const query=new URLSearchParams([...new FormData(form)].filter(([,value])=>value));
  const hash='#node-routes'+(query.size?'?'+query:'');
  if(location.hash===hash)await load();else location.hash=hash;
  return;
}if(form.id==='network-filters'){Object.assign(networkFilters,Object.fromEntries(new FormData(form)));await networkPanel(requestSerial);return;}const submit=form.querySelector('[type=submit],button.primary');if(submit)submit.disabled=true;try{const data=Object.fromEntries(new FormData(form));if(form.id==='login-form'){const result=await api('login',{method:'POST',body:JSON.stringify(data)});csrf=result.csrf;me=await api('me');await loadFeatures();$('#login').hidden=true;$('#workspace').hidden=false;await load();return;}if(form.hasAttribute('data-dial-form')){
      await api('calls',{method:'POST',body:JSON.stringify({...data,duration_seconds:Number(data.duration_seconds)})});
      $('#modal').close();await load();toast('Dial request queued.');return;
    }if(form.elements.interactive&&route()==='ussd'){
      const {id}=await api('ussd',{method:'POST',body:JSON.stringify({
        ...data,interactive:!form.elements.interactive.disabled&&form.elements.interactive.checked
      })});
      await load();await showUssd(id);return;
    }if(form.dataset.hardwareProfile||form.dataset.newNativeProfile){
      const id=form.dataset.hardwareProfile||form.dataset.newNativeProfile;
      const values={model:data.model,firmware:data.firmware,profile_id:data.profile_id||null};
      if(form.dataset.newNativeProfile){
        const capabilities=new FormData(form).getAll('capability');
        if(!capabilities.length)throw Error('Select at least one operation tested on this firmware');
        const {items}=await api('device-profiles?limit=500');
        const previous=items.filter(item=>item.code==='native-sms-utf8');
        const revision=1+Math.max(0,...previous.map(item=>item.revision));
        const profile=await api('device-profiles',{method:'POST',body:JSON.stringify({
          ...{model:values.model,firmware:values.firmware},code:'native-sms-utf8',revision,
          device_kind:'gateway',evidence_kind:'hardware',evidence_ref:data.evidence_ref,capabilities,
        })});
        values.profile_id=profile.id;
      }
      await api('devices/'+encodeURIComponent(id),{method:'PATCH',body:JSON.stringify(values)});
      await load();await showHardwareProfile(id);toast('Hardware profile saved.');return;
    }if(form.dataset.gatewayId){
      const {gatewayId:id,protocol}=form.dataset;
      const body={...data,protocol,line:protocol==='sms'?Number(data.line):0};
      if(protocol==='sim')body.base_id=Number(data.base_id);
      await api('devices/'+encodeURIComponent(id)+'/registration',{method:'POST',body:JSON.stringify(body)});
      for(const input of form.querySelectorAll('[data-credential],[data-revealed]'))input.value='';
      await showGatewayRegistration(id,protocol);toast('Credentials saved.');return;
    }if(form.dataset.deviceSetup||form.querySelector('[data-enable-setup]:checked')){
      const setup=deviceSetupRequest(form,data);
      const id=form.dataset.deviceSetup;
      const path=id?'devices/'+encodeURIComponent(id)+'/setup':'devices';
      const inventory=Object.fromEntries(Object.entries(data).filter(([name])=>!name.startsWith('setup_')));
      if(!id){
        inventory.capacity=Number(inventory.capacity);
        inventory.name=inventory.name.trim()||setup.radmin?.wire_id||String(setup.sim?.base_id??setup.sms?.[0]?.wire_id??'');
      }
      const result=await api(path,{method:'POST',body:JSON.stringify(id?setup:{...inventory,setup})});
      for(const input of form.querySelectorAll('[data-credential],[data-revealed]'))input.value='';
      await load();
      await showDeviceSetup(result.id);
      toast('Device setup saved.');return;
    }if(form.id==='entity-form'){const s=specs[route()];for(const [key,type] of fields[s.table])if(type==='number')data[key]=Number(data[key]);const result=await api(s.table,{method:'POST',body:JSON.stringify(data)});$('#modal').close();toast(result.job_id?'Request recorded. Check the job for its current status.':'Saved.');await load();}else if(form.id==='settings-form'){await api('settings',{method:'PATCH',body:JSON.stringify(data)});toast('Settings saved.');}else if(form.id==='wire-form'){await api('lines/'+form.dataset.id,{method:'PATCH',body:JSON.stringify(data)});$('#modal').close();await load();}else if(form.id==='action-form'){await api(specs[route()].table+'/'+form.dataset.id+'/actions',{method:'POST',body:JSON.stringify({
        action:form.dataset.op,...(form.dataset.op==='release'?{expected_generation:Number(form.dataset.generation)}:{}),
      })});$('#modal').close();await load();toast(form.dataset.op==='delete'?'Device deleted.':'Action recorded.');}else if(form.id==='bulk-form'){const results=[];for(const id of form.dataset.ids.split(',')){try{const r=await api('devices/'+id+'/actions',{method:'POST',body:JSON.stringify({action:'reboot'})});results.push(entityName('devices',id)+': job '+r.job_id.slice(0,10));}catch(error){results.push(entityName('devices',id)+': '+error.message);}}$('#bulk-results').innerHTML='<pre class="detail-text">'+esc(results.join('\n'))+'</pre>';if(submit)submit.hidden=true;}}catch(error){const target=form.querySelector('#form-error')||$('#login-error');if(target)target.textContent=error.message;else toast(error.message);}finally{if(submit)submit.disabled=false;}});
document.addEventListener('input',e=>{
  const counter=e.target.form?.querySelector('[data-message-length]');
  if(counter&&e.target.name==='text'){
    const bytes=new TextEncoder().encode(e.target.value).length;
    counter.textContent=bytes+' / 3000 bytes';
    e.target.setCustomValidity(bytes>3000?'Use 3000 bytes or fewer.':'');
  }
  if(e.target.id==='search'){search=e.target.value;offset=0;clearTimeout(window.searchTimer);window.searchTimer=setTimeout(async()=>{await listPage(specs[route()]);const input=$('#search');if(input){input.focus();input.setSelectionRange(input.value.length,input.value.length);}},300);}});
document.addEventListener('change',e=>{
  if(e.target.id==='select-all')document.querySelectorAll('.row-select').forEach(x=>x.checked=e.target.checked);
  if(e.target.matches('[data-enable-setup],[data-setup-service],[name="kind"],[name="capacity"],[name="setup_transport"]')){
    const form=e.target.closest('#entity-form');
    if(form)syncDeviceSetup(form);
  }
});
$('#mobile-menu').onclick=()=>$('.sidebar').classList.toggle('open');
$('#logout').onclick=async()=>{try{await api('logout',{method:'POST',body:'{}'});}finally{showLogin();}};
window.addEventListener('hashchange',()=>{offset=0;search='';$('.sidebar').classList.remove('open');load();});
(async()=>{try{me=await api('me');csrf=me.csrf;await loadFeatures();$('#workspace').hidden=false;await load();}catch{showLogin();}})();
