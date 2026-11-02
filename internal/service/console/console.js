(() => {
  'use strict';
  const $ = id => document.getElementById(id);
  const el = (tag, text, cls) => { const n = document.createElement(tag); if (text !== undefined) n.textContent = text; if (cls) n.className = cls; return n; };
  let token = '', epoch = 0, account = null, accounts = [], accountNext = '', tab = 'task', selected = '', rows = [], next = '', busy = false, refreshing = false, detailSignature = '', listSignature = '', timer, messageTimer;
  const pending = new Set(), drafts = new Map();
  let accessView=null, accessPrincipal="", accessSaving=false;
 let visiblePages = 1;
  const can = op => !!account?.allowed_operations.includes(op) && !account.quiescing && account.state !== 'disconnected';
  const date = v => v ? new Date(v).toLocaleString([], {dateStyle:'medium',timeStyle:'short'}) : '';
  function notify(text, error = false) { clearTimeout(messageTimer); $('message').textContent = text; $('message').dataset.error = String(error); $('message').hidden = false; messageTimer = setTimeout(() => $('message').hidden = true, error ? 15000 : 6000); }
  function resetCounts() {for(const kind of ["task","job","workflow"]) $(kind+"-count").textContent="";}
  function invalidate() { epoch++; for (const c of pending) c.abort(); pending.clear(); }
  async function api(operation, args = {}) {
    const current = epoch, controller = new AbortController(); pending.add(controller);
    try {
      const response = await fetch('/v1/call', {method:'POST',headers:{'Content-Type':'application/json','Authorization':'Bearer '+token},body:JSON.stringify({operation,arguments:args}),signal:controller.signal,cache:'no-store',credentials:'omit'});
      const data = await response.json(); if (current !== epoch) throw new DOMException('View changed','AbortError');
      if (response.status === 401) { lock(); throw new Error('Access token is no longer accepted. Connect again.'); }
      if (!response.ok) {const error=new Error(data.error || 'Request failed');error.status=response.status;throw error;} return data.result;
    } finally { pending.delete(controller); }
  }
  function lock() {
    invalidate(); resetCounts(); clearInterval(timer); token = ''; account = null; accounts = []; rows = []; selected = ''; detailSignature = ''; listSignature = ''; busy = false;
    accessView=null;accessPrincipal='';accessSaving=false;$('access-dialog').close();$('access-options').replaceChildren();$('access-principals').replaceChildren();$('access-editor').hidden=true;$('access-pick').reset();$('access-title').textContent='Manage account access';$('access-state').textContent='';$('access-editing').textContent='';$('access-lifecycle').replaceChildren();$('access-error').textContent='';$('access-error').hidden=true;
    drafts.clear(); $('token').value = ''; $('workspace').hidden = true; $('login-view').hidden = false; $('lock').hidden = true; $('connection-state').textContent = 'Locked';
    $('accounts').replaceChildren(); $('work-list').replaceChildren(); $('detail').replaceChildren(); $('task-dialog').close(); $('task-form').reset(); $('account-dialog').close(); $('account-form').reset(); $('add-account').hidden=true; $('token').focus();
  }
  async function act(label, callback) {
    if (busy) return; busy = true; const view = epoch;
    try { await callback(); if (view !== epoch) return; detailSignature = ''; await refresh(); notify(label); }
    catch (e) { if (e.name !== 'AbortError') notify(e.message, true); if (view === epoch) { detailSignature=''; await refresh().catch(() => {}); } }
    finally { if (view === epoch) busy = false; }
  }
  function button(text, operation, args, cls = '') {
    const b = el('button', text, cls); b.addEventListener('click', () => act(text+' completed.', async () => { b.disabled=true; return api(operation,{account_id:account.id,...args}); })); return b;
  }
  function badge(state) { const b = el('span', state.replaceAll('-',' '), 'badge'); b.dataset.state=state; return b; }
  function renderAccounts() {
    $('accounts').replaceChildren(...accounts.map(a => {
      const b=el('button',a.id,'account-row'); b.setAttribute('aria-current',String(account?.id === a.id)); b.append(el('small',a.state==='disconnected'?'Disconnected':a.expected_identity||'Local environment'));
      b.addEventListener('click',()=>chooseAccount(a)); return b;
    })); $('more-accounts').hidden=!accountNext;
  }
  async function loadAccounts(append=false) {
    const result=await api('account.list',{limit:50,...(append?{after:accountNext}:{})}); accounts=append?[...new Map([...accounts,...result.items].map(a=>[a.id,a])).values()]:result.items; accountNext=result.next_cursor||''; $('add-account').hidden=!result.can_create_account; renderAccounts();
  }
  function chooseAccount(a) {
    if (busy) {notify('Wait for the current action to settle before changing accounts.');return;}
    invalidate(); resetCounts(); account=a; visiblePages=1; rows=[];selected='';next='';detailSignature='';listSignature=''; $('account-title').textContent=a.id;
    $('account-meta').textContent=a.expected_identity?'Expected account: '+a.expected_identity:'Isolated local environment';
    $('manage-account').hidden=!account?.allowed_operations.includes('account.access');$('new-task').hidden=!can('task.create'); $('account-warning').hidden=!a.quiescing&&a.state!=='disconnected'; $('account-warning').textContent=a.quiescing?'Account access is changing. New work is paused while existing work stops.': 'This account is disconnected. Historical work remains available to its owner.';
    renderAccounts(); renderList(); $('detail').replaceChildren(el('p','Select an item to inspect its status and next steps.','empty')); refresh().catch(showError);
  }
  function showError(e) { if(e.name!=='AbortError') {notify(e.message,true);$('sync').textContent='Refresh failed. Displayed information may be out of date.';} }
  function switchTab(kind) {
    if(busy)return;visiblePages=1;tab=kind;selected='';rows=[];next='';detailSignature='';listSignature='';
    document.querySelectorAll('[data-tab]').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.tab===tab)));
    $('detail').replaceChildren(el('p','Select an item to inspect its status and next steps.','empty')); renderList(); refresh().catch(showError);
  }
  async function loadRows(append=false) {
    if(!account)return;
    if(!account.allowed_operations.includes(tab+'.list')) {rows=[];next='';renderList('Your token does not permit this view.');return;}
    const a=account.id,kind=tab; let cursor=append?next:'', result, combined=append?[...rows]:[];
    for(let page=0;page<(append?1:visiblePages);page++) {
      result=await api(kind+'.list',{account_id:a,limit:50,...(cursor?{after:cursor}:{})});
      if(a!==account?.id||kind!==tab)return;
      combined.push(...result.items);cursor=result.next_cursor||'';if(!cursor)break;
    }
    if(append)visiblePages++;rows=combined;next=cursor;renderList();
  }

  function renderList(message='') {
    const signature=JSON.stringify([rows,selected,tab,next,message]);if(signature===listSignature)return;listSignature=signature;
    const focus=document.activeElement?.dataset?.item;
    $('work-list').replaceChildren(); $('more-work').hidden=!next;
    $(tab+'-count').textContent=rows.length ? String(rows.length)+(next?'+':'') : '';
    if(!rows.length){$('work-list').append(el('p',message||({task:'No tasks yet. Create one to begin discovery.',job:'No jobs yet. Run a validated workflow to start one.',workflow:'No saved workflows yet. Your agent creates them from captured evidence.'}[tab]),'empty'));return;}
    for(const r of rows) {
      const b=el('button',undefined,'work-row');b.dataset.item=r.id;b.setAttribute('aria-current',String(selected===r.id));
      b.append(el('span',r.name||r.description||'Job '+r.id.slice(0,8),'row-title'));
      const foot=el('span',undefined,'row-bottom');foot.append(badge(r.state||(r.validated?'validated':r.built?'built':'draft')),el('span',date(r.created)));b.append(foot);
      b.addEventListener('click',()=>{if(busy)return;selected=r.id;detailSignature='';renderList();loadDetail().catch(showError);});$('work-list').append(b);
      if(focus===r.id)b.focus({preventScroll:true});
    }
  }
  function dataBlock(parent,title,data) {parent.append(el('h3',title),el('pre',JSON.stringify(data,null,2)));}
  function androidPanel(parent, task) {
    const panel=el('div',undefined,'session');
    panel.append(el('h3','Your Android session'),el('p','Agent actions are paused. Use the observed controls below, then Continue to return control in this same session.','muted'));
    if(!can('task.operator_action')||!can('evidence.artifact')) {panel.append(el('p','The owner can operate this paused device with permission to view its protected UI.','hint'));parent.append(panel);return;}
    const controls=el('div',undefined,'actions'),display=el('div'),feedback=el('p','Load the current screen to see available controls.','hint');
    let snapshot='',localBusy=false;
    const invoke=(tool,args={})=>api('task.operator_action',{account_id:account.id,task_id:task.id,tool,arguments:args});
    async function observe() {
      snapshot='';display.replaceChildren();
      const r=await invoke('android_snapshot');
      const image=await api('evidence.artifact',{account_id:account.id,event_ref:r.images[0]});
      const raw=await api('evidence.artifact',{account_id:account.id,event_ref:r.artifacts[0]});
      const img=el('img',undefined,'preview');img.alt='Current Android session';img.src='data:image/png;base64,'+image.data;display.append(img);
      snapshot=r.result.snapshot_id||'';
      feedback.textContent=snapshot?'Select a control from this observed screen.':'This screen is diagnostic only. The configured app is not available for interaction.';
      const tree=new DOMParser().parseFromString(raw.text,'application/xml');
      if(tree.querySelector('parsererror'))throw new Error('Native UI could not be read.');
      const targets=el('div',undefined,'native-targets');
      for(const node of [...tree.querySelectorAll('node[workflow-ref]')].slice(0,200)) {
        const label=node.getAttribute('content-desc')||node.getAttribute('text');
        const nativeRef=node.getAttribute('workflow-ref');
        if(snapshot&&node.getAttribute('class')==='android.widget.EditText'&&node.getAttribute('focused')==='true'&&node.getAttribute('password')==='false'){
          const field=el('label',label||'Focused text field'),input=el('input');input.type='text';input.maxLength=1024;input.autocomplete='off';input.placeholder='Text to type';input.dataset.nativeInput=nativeRef;field.append(input);
          const type=el('button','Type text','quiet');type.addEventListener('click',()=>perform('android_type',{snapshot_id:snapshot,ref:nativeRef,text:input.value}));targets.append(field,type);
          for(const [key,title] of [['backspace','Backspace'],['enter','Enter']]){const b=el('button',title,'quiet');b.addEventListener('click',()=>perform('android_key',{snapshot_id:snapshot,ref:nativeRef,key}));targets.append(b);}
        }
        if(snapshot&&node.getAttribute('scrollable')==='true'){
          for(const direction of ['up','down']){const b=el('button','Scroll '+direction+' · '+(label||'scrollable area').slice(0,80),'quiet');b.addEventListener('click',()=>perform('android_scroll',{snapshot_id:snapshot,ref:nativeRef,direction}));targets.append(b);}
        }
        if(!label||!snapshot||!node.closest('node[clickable="true"]'))continue;
        const ref=node.getAttribute('workflow-ref');const b=el('button',label.slice(0,180),'quiet');b.dataset.nativeRef=ref;
        b.addEventListener('click',()=>perform('android_tap',{snapshot_id:snapshot,ref}));targets.append(b);
      }
      display.append(targets);
    }
    async function perform(tool,args={}) {
      if(busy||localBusy)return;busy=localBusy=true;const view=epoch;
      controls.querySelectorAll('button').forEach(b=>b.disabled=true);display.querySelectorAll('button,input').forEach(b=>b.disabled=true);
      try {if(tool!=='android_snapshot'){await invoke(tool,args);snapshot='';}await observe();}
      catch(e){snapshot='';display.replaceChildren();showError(e);}
      finally {if(view===epoch){busy=localBusy=false;controls.querySelectorAll('button').forEach(b=>b.disabled=false);}}
    }
    const observeButton=el('button','View Android screen','quiet');observeButton.addEventListener('click',()=>perform('android_snapshot'));
    const launch=el('button','Open configured app','quiet');launch.addEventListener('click',()=>perform('android_launch'));
    const back=el('button','Back','quiet');back.addEventListener('click',()=>{if(!snapshot){notify('Observe the configured app first.',true);return;}perform('android_back',{snapshot_id:snapshot});});
    controls.append(observeButton,launch,back);panel.append(controls,feedback,display);parent.append(panel);
  }
  function desktopPanel(parent, task) {
    const mac=task.environment_kind==='macos-native';
    const platform=mac?'macOS':'Linux';
    const panel=el('div',undefined,'session');
    panel.append(el('h3','Your '+platform+' desktop session'),el('p','Agent actions are paused. Observe the app, use its controls, then Continue in this same session.','muted'));
    if(!can('task.operator_action')||!can('evidence.artifact')){panel.append(el('p','The owner can operate this paused app with permission to view its protected UI.','hint'));parent.append(panel);return;}
    const controls=el('div',undefined,'actions'),display=el('div'),feedback=el('p','Load the current screen to see available controls.','hint');
    let snapshot='',localBusy=false;
    const invoke=(tool,args={})=>api('task.operator_action',{account_id:account.id,task_id:task.id,tool,arguments:args});
    async function observe(){
      snapshot='';display.replaceChildren();
      const r=await invoke('desktop_snapshot');
      const image=await api('evidence.artifact',{account_id:account.id,event_ref:r.images[0]});
      const raw=await api('evidence.artifact',{account_id:account.id,event_ref:r.artifacts[0]});
      const tree=JSON.parse(raw.text),nodes=mac?tree.elements:tree.nodes;if(tree.snapshot_id!==r.result.snapshot_id||tree.truncated||!Array.isArray(nodes)||(mac&&!tree.screenshot_frame_valid))throw new Error('Native observation could not be verified.');
      const img=el('img',undefined,'preview');img.alt='Current '+platform+' application window';img.src='data:image/png;base64,'+image.data;display.append(img);
      snapshot=tree.snapshot_id;feedback.textContent='Choose an observed control. Each change refreshes this view.';
      const targets=el('div',undefined,'native-targets');
      for(const native of nodes.slice(0,200)){
        const node=mac?{name:native.label,id:native.element_token,role:native.role,value:native.value,enabled:native.enabled,actions:native.actions}:native;
        if(mac&&node.enabled!==true)continue;
        if(!node.name||!node.id)continue;
        if(node.role==='text_field'||(mac&&['AXTextField','AXTextArea'].includes(node.role))){
          const label=el('label',node.name.slice(0,180)),input=el('input');input.type='text';input.maxLength=4096;input.value=typeof node.value==='string'?node.value:'';label.append(input);
          const button=el('button','Set '+node.name.slice(0,180),'quiet');button.addEventListener('click',()=>perform('desktop_act',{snapshot_id:snapshot,ref:node.id,action:'set_value',value:input.value}));targets.append(label,button);
        }else if((!mac&&(node.role==='button'||node.role==='checkbox'))||(mac&&node.actions?.includes('AXPress'))){
          const button=el('button',node.name.slice(0,180),'quiet');button.addEventListener('click',()=>perform('desktop_act',{snapshot_id:snapshot,ref:node.id,action:'press'}));targets.append(button);
        }
      }
      display.append(targets);
    }
    async function perform(tool,args={}){
      if(busy||localBusy)return;busy=localBusy=true;const view=epoch;
      controls.querySelectorAll('button').forEach(n=>n.disabled=true);display.querySelectorAll('button,input').forEach(n=>n.disabled=true);
      try{if(tool!=='desktop_snapshot'){await invoke(tool,args);snapshot='';}await observe();}
      catch(e){snapshot='';display.replaceChildren();showError(e);}
      finally{if(view===epoch){busy=localBusy=false;controls.querySelectorAll('button').forEach(n=>n.disabled=false);}}
    }
    const view=el('button','View '+platform+' desktop','quiet');view.addEventListener('click',()=>perform('desktop_snapshot'));controls.append(view);panel.append(controls,feedback,display);parent.append(panel);
  }
  function sessionPanel(parent,run,task) {
    if(['linux-space','macos-native'].includes(task?.environment_kind)){desktopPanel(parent,task);return;}
    if(['android-emulator','android-usb','android-remote'].includes(task?.environment_kind)){androidPanel(parent,task);return;}
    if(!run)return;const panel=el('div',undefined,'session');panel.append(el('h3','Your browser session'),el('p','Use the existing Cua Chrome window to complete the task or sign-in. Continue verifies this same session before returning control.','muted'));
    const feedback=el('p','Session '+run.slice(0,12),'hint');panel.append(feedback);
	if(can('auth.login.get')) {
	  const view=epoch,accountID=account.id,login=el('div',undefined,'session');
	  api('auth.login.get',{account_id:accountID,run_id:run}).then(status=>{
	    if(view!==epoch||account?.id!==accountID||!panel.isConnected||!status.available)return;
	    login.append(el('h3','Saved-password sign-in'),el('p',status.instruction,'hint'));
	    if(status.started_at)login.append(el('p','Attempt started '+new Date(status.started_at).toLocaleString(),'muted'));
	    if(status.failure_reason){
	      const reasons={transport_unavailable:'The provider connection did not return a usable result.',provider_refused:'Cua refused or failed the sign-in request.',response_invalid:'The provider returned an invalid sign-in result.',binding_mismatch:'The response did not match the owned browser or request.',journal_failed:'The attempt could not be saved reliably.',interrupted:'The service stopped before this attempt finished.',outcome_unknown:'The saved record does not identify the failure.'};
	      login.append(el('p',reasons[status.failure_reason]||reasons.outcome_unknown,'hint'));
	    }
	    if(status.phase==='none'&&can('auth.login.request'))login.append(button('Request saved-password sign-in','auth.login.request',{run_id:run,expected_revision:account.revision},'quiet'));
	    if(status.phase==='awaiting-approval'&&can('auth.login.continue'))login.append(button('I approved in Cua — continue sign-in','auth.login.continue',{run_id:run,attempt_id:status.attempt_id,expected_revision:account.revision,approved_in_cua:true},'primary'));
	    if(status.phase==='filled-unverified'&&can('auth.handoff'))login.append(button('Verify account identity','auth.handoff',{run_id:run},'quiet'));
	    panel.append(login);
	  }).catch(e=>{if(view===epoch&&panel.isConnected)panel.append(el('p','Saved-password status unavailable: '+e.message,'hint'));});
	}
    if(can('capture.get')) {
      const view=epoch;api('capture.get',{account_id:account.id,run_id:run}).then(r=>{if(view===epoch&&panel.isConnected)feedback.textContent='Cua Chrome · process '+(r.process_id||'starting')+' · '+r.state+' · session '+run.slice(0,12);}).catch(()=>{});
    }
    if(can('capture.action')&&can('evidence.artifact')) {
      const observe=el('button','View current browser','quiet');observe.addEventListener('click',async()=>{
        if(busy)return;busy=true;observe.disabled=true;const view=epoch;
        try {
          const r=await api('capture.action',{account_id:account.id,run_id:run,tool:'get_browser_state',arguments:{include_screenshot:true,snapshot_format:'semantic_v2'}});
          const ref=r.images?.[0];if(typeof ref!=='string')throw new Error('No screenshot was returned for this browser session.');
          const img=await api('evidence.artifact',{account_id:account.id,event_ref:ref});const node=el('img',undefined,'preview');node.alt='Current Cua browser session';node.src='data:image/png;base64,'+img.data;panel.querySelector('img')?.remove();panel.append(node);
        } catch(e){showError(e);} finally {if(view===epoch){busy=false;observe.disabled=false;}}
      });panel.append(observe);
    }
    parent.append(panel);
  }
  async function loadDetail() {
    if(!account||!selected)return;const kind=tab,id=selected,a=account.id;
    if(!account.allowed_operations.includes(kind+'.get')) { $('detail').replaceChildren(el('p','Your token does not permit item details.','empty'));return; }
    const key=kind==='task'?'task_id':kind==='job'?'job_id':'version_id';const value=await api(kind+'.get',{account_id:a,[key]:id});if(kind!==tab||id!==selected||a!==account?.id)return;
    const signature=JSON.stringify([value,account.allowed_operations,account.state,account.quiescing]);if(signature===detailSignature)return;detailSignature=signature;const p=$('detail');p.replaceChildren();
    const state=value.state||(value.validated?'validated':value.built?'built':'draft');p.append(badge(state),el('h2',value.spec?.name||value.description||'Job '+id.slice(0,8)),el('p',id,'detail-id'));
    const actions=el('div',undefined,'actions');
    if(kind==='task') {
      dataBlock(p,'Expected outcome',value.expected);
      if(value.reason)p.append(el('p',value.reason,'notice'));
      if(state==='queued'&&can('task.start'))actions.append(button('Start discovery','task.start',{task_id:id},'primary'));
      if(state==='running'&&can('task.takeover'))actions.append(button('Take over','task.takeover',{task_id:id,reason:'Operator requested control in the local console'},'primary'));
      if(['paused','needs-sign-in'].includes(state)&&can('task.continue'))actions.append(button('Continue','task.continue',{task_id:id},'primary'));
      if(!['completed','failed','canceled','interrupted'].includes(state)&&can('task.cancel'))actions.append(button('Cancel task','task.cancel',{task_id:id},'danger'));
      p.append(actions);
      if(['paused','needs-sign-in'].includes(state))sessionPanel(p,value.run_id,value);
      if(state==='running')p.append(el('p','Discovery is ready for your agent. The console does not generate or execute an agent plan.','hint'));
      if(value.outcome_evidence)p.append(el('p','Verified outcome: '+value.outcome_evidence,'hint'));
    } else if(kind==='job') {
      if(value.error)p.append(el('p',value.error,'notice'));
      if(['needs-sign-in','needs-reconciliation'].includes(state)) {
        if(account.credential_mode==='bearer') {
          p.append(el('p',"The owner must replace this account's API key using the private-file credential import command. Then select Continue to verify the key and resume this job.",'hint'));
          if(can('job.continue'))actions.append(button('Continue','job.continue',{job_id:id},'primary'));
        } else {
          if(can('job.takeover')&&(!value.capture_run_id||value.interactive_recovery))actions.append(button('Complete sign-in','job.takeover',{job_id:id},'primary'));
          if(can('job.continue')&&value.capture_run_id)actions.append(button('Continue','job.continue',{job_id:id},'primary'));
        }
      }
      if(['queued','running','needs-sign-in','needs-approval'].includes(state)&&can('job.cancel'))actions.append(button('Cancel job','job.cancel',{job_id:id},'danger'));
      if(state==='needs-approval'&&value.approval_plan) {
        const plan=value.approval_plan;
        p.append(el('h3','Review this submission'),el('p','Approves one controlled POST with the exact account and fields below. The approval expires at '+new Date(plan.expires).toLocaleString()+'.'));
        p.append(el('p','Account: '+plan.identity+' · '+plan.account_id),el('p',plan.operation.method+' '+plan.operation.url,'detail-id'));
        dataBlock(p,'Exact fields',plan.fields);
        p.append(el('p','Limit: one submission. Outcome checked at '+plan.operation.write.verify_url+'.','hint'));
        const policy=el('details');policy.append(el('summary','Limits and workflow identity'),el('pre',JSON.stringify(plan,null,2)));p.append(policy);
        if(can('job.approve'))actions.append(button('Approve this submission','job.approve',{job_id:id,plan_digest:plan.digest},'primary'));
      }
      if(state==='needs-reconciliation') {
        p.append(el('p','Submission may have committed. Check the independent receipt before starting any replacement. Reconciliation never submits again.','notice'));
        if(can('job.reconcile'))actions.append(button('Check receipt','job.reconcile',{job_id:id},'primary'));
      }
      if(value.transaction)dataBlock(p,'Submission record',value.transaction);
      p.append(actions);if(['needs-sign-in','needs-reconciliation'].includes(state))sessionPanel(p,value.capture_run_id);
      dataBlock(p,'Input',value.input);
      if(value.result?.output!==undefined&&value.result?.output!==null)dataBlock(p,'Result',value.result.output);
      if(value.result?.broker){const d=el('details');d.append(el('summary','Request audit'),el('pre',JSON.stringify(value.result.broker,null,2)));p.append(d);}
      p.append(el('p','Workflow version: '+value.version_id,'hint'));
    } else {
      p.append(el('p',value.spec.description||'Saved agent-authored workflow','muted'));
      if(value.validated&&can('workflow.run')) {
        const form=el('form',undefined,'json-form'),label=el('label','Input JSON'),input=el('textarea');input.id='workflow-input';input.value=drafts.get(a+'/'+id)||'{}';input.addEventListener('input',()=>drafts.set(a+'/'+id,input.value));input.required=true;label.htmlFor=input.id;
        const run=el('button','Run workflow','primary');run.type='submit';form.append(label,input,run);form.addEventListener('submit',e=>{e.preventDefault();let data;try{data=JSON.parse(input.value);}catch{notify('Enter valid JSON for the workflow input.',true);return;}
          act('Workflow queued.',async()=>{run.disabled=true;const job=await api('workflow.run',{account_id:account.id,version_id:id,input:data});tab='job';selected=job.id;detailSignature='';listSignature='';document.querySelectorAll('[data-tab]').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.tab===tab)));});});p.append(form);
      } else p.append(el('p',value.validated?'This token cannot run the workflow in the current account state.':'Your agent must build this version and validate fresh outcomes before it can run.','hint'));
      if(value.validation){const d=el('details');d.append(el('summary','Validated cases'),el('pre',JSON.stringify(value.validation.map(v=>({input:v.input,expected:v.expected,actual:v.actual,match:v.match})),null,2)));p.append(d);}
    }
  }
  async function refresh() {
    if(!token||!account||refreshing)return;refreshing=true;
    try {
      const current=account.id;let view;
      try {view=await api('account.get',{account_id:current});}
      catch(e) {
        if(e.status===422&&current===account?.id) {
          resetCounts();account=null;selected='';rows=[];next='';detailSignature='';listSignature='';
          $('manage-account').hidden=true;$('new-task').hidden=true;$('account-title').textContent='Account unavailable';$('account-meta').textContent='Select an account you can still access.';
          $('account-warning').hidden=false;$('account-warning').textContent=e.message;
          renderList('No account selected.');$('detail').replaceChildren(el('p','Account access changed. Previously displayed details have been cleared.','empty'));await loadAccounts();
        }
        throw e;
      }
      if(current!==account?.id)return;
      account={...account,revision:view.account.revision,credential_mode:view.account.credential_mode,state:view.account.state,quiescing:view.quiescing,allowed_operations:view.allowed_operations};
      accounts=accounts.map(a=>a.id===account.id?account:a);
      $('manage-account').hidden=!account?.allowed_operations.includes('account.access');$('new-task').hidden=!can('task.create');$('account-warning').hidden=!account.quiescing&&account.state!=='disconnected';$('account-warning').textContent=account.quiescing?'Account access is changing. New work is paused while existing work stops.':'This account is disconnected. Historical work remains available to its owner.';
      if(account.quiescing) {detailSignature='';$('detail').replaceChildren(el('p','Account changes are in progress. Controls will return after cleanup finishes.','empty'));$('sync').textContent='Waiting for account cleanup to finish.';return;}
      await loadRows();await loadDetail();$('sync').textContent='Updated '+new Date().toLocaleTimeString()+'. Checks every 3 seconds while this tab is visible.';}
    finally {refreshing=false;}
  }
  $('login-form').addEventListener('submit',e=>{e.preventDefault();const b=e.submitter;b.disabled=true;token=$('token').value.trim();$('token').value='';invalidate();loadAccounts().then(()=>{
    $('login-view').hidden=true;$('workspace').hidden=false;$('lock').hidden=false;$('connection-state').textContent='Connected locally';
    if(accounts.length)chooseAccount(accounts[0]);else {$('account-title').textContent='No accessible accounts';$('account-meta').textContent=$('add-account').hidden?'No accounts have been shared with this token.':'Use Add browser account to create an isolated workspace. Agent access is configured through the API or CLI.';}
    clearInterval(timer);timer=setInterval(()=>{if(!document.hidden&&!busy)refresh().catch(showError);},3000);
  }).catch(e=>{token='';showError(e);}).finally(()=>b.disabled=false);});
  $('lock').addEventListener('click',lock);$('refresh').addEventListener('click',()=>{if(!busy)(account?refresh():loadAccounts()).catch(showError);});
  $('more-accounts').addEventListener('click',()=>loadAccounts(true).catch(showError));$('more-work').addEventListener('click',()=>loadRows(true).catch(showError));
  document.querySelectorAll('[data-tab]').forEach(b=>b.addEventListener('click',()=>switchTab(b.dataset.tab)));
  $('new-task').addEventListener('click',()=>{$('task-dialog').showModal();$('task-description').focus();});$('close-dialog').addEventListener('click',()=>$('task-dialog').close());
  $('task-form').addEventListener('submit',e=>{e.preventDefault();let expected;try{expected=JSON.parse($('task-expected').value);}catch{expected=$('task-expected').value;}
    act('Task created.',async()=>{const result=await api('task.create',{account_id:account.id,description:$('task-description').value,expected});$('task-dialog').close();$('task-form').reset();tab='task';selected=result.id;detailSignature='';listSignature='';document.querySelectorAll('[data-tab]').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.tab===tab)));});});
  $('add-account').addEventListener('click',()=>{if(busy)return;$('account-create-error').hidden=true;$('account-dialog').showModal();$('account-id').focus();});
  $('close-account-dialog').addEventListener('click',()=>{if(!busy)$('account-dialog').close();});
  $('account-dialog').addEventListener('cancel',e=>{if(busy)e.preventDefault();});
  $('account-form').addEventListener('submit',async e=>{
    e.preventDefault();if(busy)return;
    const origins=$('account-origins').value.split(/\r?\n/).map(s=>s.trim()).filter(Boolean);
    const id=$('account-id').value.trim(),view=epoch;busy=true;$('create-account').disabled=true;$('close-account-dialog').disabled=true;$('account-create-error').hidden=true;
    try {
      const result=await api('account.create',{id,origins});
      const details=await api('account.get',{account_id:result.account.id});
      await loadAccounts();
      const created={...details.account,quiescing:details.quiescing,allowed_operations:details.allowed_operations};
      if(!accounts.some(a=>a.id===created.id))accounts.push(created);
      $('account-dialog').close();$('account-form').reset();busy=false;chooseAccount(created);
      notify('Browser account created. Website sign-in has not been verified.');
    } catch(e) {
      if(e.name!=='AbortError'&&view===epoch){$('account-create-error').textContent=e.message+' If the response was interrupted, refresh the account list before trying again.';$('account-create-error').hidden=false;}
    } finally {if(view===epoch)busy=false;$('create-account').disabled=false;$('close-account-dialog').disabled=false;}
  });
  const assigned=(map,key)=>map&&Object.hasOwn(map,key)?(map[key]||[]):[];
  function accessError(e) {if(e.name!=='AbortError'){$('access-error').textContent=e.message;$('access-error').hidden=false;}}
  function editPrincipal(principal) {
    if(accessSaving||!accessView)return;
    if(!/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$/.test(principal)||principal==='owner'){accessError(new Error('Enter a valid non-owner principal identifier.'));return;}
    accessPrincipal=principal;$('access-principal').value=principal;$('access-editing').textContent='Permissions for '+principal;$('access-editor').hidden=false;$('access-options').replaceChildren();$('access-error').hidden=true;
    const a=accessView.account,c=accessView.permission_catalog;
    const apiOps=a.grants&&Object.hasOwn(a.grants,principal)?(a.grants[principal]||[]):(a.principals||[]).includes(principal)?c.default_operations:[];
    for(const [key,title,options,selected] of [['grants','Account operations',c.operations,apiOps],['http_operations','Configured HTTP operations',c.http_operations,assigned(a.http_operations,principal)],['native_operations','Configured native operations',c.native_operations,assigned(a.native_operations,principal)],['interactive_operations','Configured browser workflow operations',c.interactive_operations,assigned(a.interactive_operations,principal)]]) {
      const section=el('fieldset',undefined,'permission-group');section.append(el('legend',title));
      if(!options.length)section.append(el('p','No operations configured for this environment.','hint'));
      // Preserve previously accepted global operation names when editing an old policy.
      const choices=[...options,...selected.filter(id=>!options.some(o=>o.id===id)).map(id=>({id,description:'Existing permission'}))];
      for(const option of choices){const label=el('label',undefined,'permission-option'),input=el('input');input.type='checkbox';input.value=option.id;input.dataset.grantGroup=key;input.checked=selected.includes(option.id);input.setAttribute('aria-label',option.id);const text=el('span');text.append(el('strong',option.id),el('small',option.description));label.append(input,text);section.append(label);}
      $('access-options').append(section);
    }
    $('access-revoke').hidden=!(a.principals||[]).includes(principal);
  }
  async function loadAccess() {
    if(!account||busy)return;busy=true;const view=epoch,id=account.id;
    try {
      const value=await api('account.get',{account_id:id});if(!value.permission_catalog)throw new Error('Owner access is required.');
      accessView=value;accessPrincipal='';$('access-title').textContent='Access for '+id;$('access-state').textContent=value.account.state+' · policy revision '+value.account.revision+(value.quiescing?' · cleanup in progress':'');
      $('access-editor').hidden=true;$('access-options').replaceChildren();$('access-pick').reset();$('access-error').hidden=true;$('access-principals').replaceChildren();$('access-lifecycle').replaceChildren();
      for(const principal of value.account.principals||[]){const b=el('button','Edit access for '+principal,'quiet');b.type='button';b.addEventListener('click',()=>editPrincipal(principal));$('access-principals').append(b);}
      if(!value.account.principals?.length)$('access-principals').append(el('p','Only the owner has access.','hint'));
      const disconnected=value.account.state==='disconnected',b=el('button',disconnected?'Reconnect account':'Disconnect account',disconnected?'quiet':'danger');b.type='button';b.addEventListener('click',()=>applyAccess(disconnected?'account.reconnect':'account.disconnect',{}));$('access-lifecycle').append(b);
      $('access-lifecycle').append(el('p',disconnected?'Reconnecting retains this profile. Canceled work and schedules will not restart.':'Disconnecting clears executable handoff material. The browser profile and captured evidence remain; this does not sign out at the website.','hint'));
      $('access-dialog').showModal();$('access-pick').hidden=value.quiescing;
      $('access-dialog').querySelectorAll('button').forEach(b=>b.disabled=value.quiescing&&!['close-access-dialog','access-reload'].includes(b.id));
    }catch(e){if(view===epoch)accessError(e);}finally{if(view===epoch)busy=false;}
  }
  async function applyAccess(operation,changes) {
    if(busy||accessSaving||!accessView)return;busy=accessSaving=true;const view=epoch,id=accessView.account.id,revision=accessView.account.revision;
    $('access-error').hidden=true;$('access-dialog').querySelectorAll('button,input').forEach(n=>n.disabled=true);
    let succeeded=false;
    try {await api(operation,{account_id:id,expected_revision:revision,...changes});succeeded=true;$('access-dialog').close();accessView=null;accessPrincipal='';notify('Account policy updated. Previous work and schedules were not restarted.');}
    catch(e){if(view===epoch)accessError(new Error(e.message+' Reload saved permissions before trying again. A failed or interrupted response may still have committed the policy.'));}
    finally {
      if(view===epoch){busy=accessSaving=false;$('access-dialog').querySelectorAll('button,input').forEach(n=>n.disabled=false);if(!succeeded){$('access-save').disabled=true;$('access-revoke').disabled=true;$('access-lifecycle').querySelectorAll('button').forEach(n=>n.disabled=true);}detailSignature='';await refresh().catch(showError);}
    }
  }
  $('manage-account').addEventListener('click',loadAccess);
  $('access-reload').addEventListener('click',loadAccess);
  $('close-access-dialog').addEventListener('click',()=>{if(!accessSaving){$('access-dialog').close();accessView=null;accessPrincipal='';}});
  $('access-dialog').addEventListener('cancel',e=>{if(accessSaving)e.preventDefault();});
  $('access-pick').addEventListener('submit',e=>{e.preventDefault();editPrincipal($('access-principal').value.trim());});
  $('access-reads').addEventListener('click',()=>{if(!accessView||accessSaving)return;$('access-options').querySelectorAll('input').forEach(n=>n.checked=n.dataset.grantGroup==='grants'&&accessView.permission_catalog.default_operations.includes(n.value));});
  $('access-clear').addEventListener('click',()=>{if(!accessSaving)$('access-options').querySelectorAll('input').forEach(n=>n.checked=false);});
  $('access-save').addEventListener('click',()=>{
    if(!accessView||!accessPrincipal||accessSaving)return;const a=accessView.account,p=accessPrincipal;
    const changes={principals:[...new Set([...(a.principals||[]),p])]};
    for(const key of ['grants','http_operations','native_operations','interactive_operations'])changes[key]={...(a[key]||{}),[p]:[...$('access-options').querySelectorAll('input')].filter(n=>n.dataset.grantGroup===key&&n.checked).map(n=>n.value)};
    applyAccess('account.access',changes);
  });
  $('access-revoke').addEventListener('click',()=>{if(accessPrincipal)applyAccess('account.revoke',{principal:accessPrincipal});});
  window.addEventListener('pagehide',lock);
})();
