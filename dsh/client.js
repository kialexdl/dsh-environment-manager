/* DSH browser module artifact: React is supplied by the client runtime. */
window.__ModuleLoader__.load({
  id:'dsh-environment-manager',
  factory(require) {
    const React=require('react');
    const el=React.createElement;
    const route=()=>new URL('dsh-environment-manager/browser',new URL('./',document.baseURI));
    function useRoute(sessionId) {
      const [state,update]=React.useState({url:null,requests:[],error:''});
      React.useEffect(()=>{
        let dead=false,timer;
        const controller=new AbortController();
        const poll=async()=>{
          try {
            const url=route();if(sessionId)url.searchParams.set('session',sessionId);
            const response=await fetch(url,{credentials:'same-origin',cache:'no-store',signal:controller.signal});
            if (!response.ok) throw Error('请用有管理权限的 DSH 浏览器账号打开此页面。');
            const next=await response.json();
            if(!dead)update({url:new URL('./console/',url).href,requests:next.requests,error:''});
          } catch(e) {if(!dead)update({url:null,requests:[],error:e.message});}
          if(!dead && sessionId)timer=setTimeout(poll,1600);
        };
        poll();
        return ()=>{dead=true;clearTimeout(timer);controller.abort();};
      },[sessionId]);
      return state;
    }
    const panelId='dsh-environment-manager';
    const deepLinkParam='dshEnvVerifyHost';

    const inboxListeners=new Set();
    let inbox={rows:[],session:null,selected:null,deferred:new Set(),global:false,message:''};
    const snapshot=()=>inbox;
    function subscribe(listener){
      inboxListeners.add(listener);
      return ()=>inboxListeners.delete(listener);
    }
    function changeInbox(fields){
      inbox={...inbox,...fields};
      for(const listener of inboxListeners)listener();
    }
    const useInbox=()=>React.useSyncExternalStore(subscribe,snapshot);
    function dismissRequest(id){
      changeInbox({selected:null,deferred:new Set([...inbox.deferred,id])});
    }
    function replacePending(rows){
      const ids=new Set(rows.map(row=>row.id));
      const closed=inbox.selected && !ids.has(inbox.selected);
      const deferred=new Set([...inbox.deferred].filter(id=>ids.has(id)));
      if(!closed && deferred.size===inbox.deferred.size && JSON.stringify(rows)===JSON.stringify(inbox.rows))return;
      changeInbox({rows,deferred,
        ...(closed?{selected:null,message:'这项申请已结束，请核对最新待办。'}:{})});
    }
    function PanelIcon({size=16,openApprovals}) {
      const count=useInbox().rows.length;
      return el('span',{style:{position:'relative',display:'inline-flex'}},
        el('span',{'aria-hidden':true,style:{display:'inline-flex',alignItems:'center',justifyContent:'center',
          boxSizing:'border-box',width:size,height:Math.round(size*0.84),border:'1.5px solid currentColor',
          borderRadius:3,font:'bold '+Math.round(size*0.72)+'px/1 monospace'}},'›_'),
        count>0 && el('span',{title:'查看 '+count+' 项环境审批','aria-label':count+' 项待审批',
          onClick:event=>{event.stopPropagation();openApprovals();},
          style:{position:'absolute',insetInlineStart:'65%',bottom:'50%',padding:'1px 4px',borderRadius:8,
            background:'var(--dsw-alias-state-error-primary, #ab3630)',color:'white',font:'bold 10px/1.2 sans-serif'}},count));
    }

    const pendingHash='#pending-approvals';
    function ConsolePanel({back,readTarget,consumeTarget}) {
      const state=useRoute(null);
      const [target]=React.useState(readTarget);
      const [pendingLink,setPendingLink]=React.useState(()=>target?.pending?pendingHash:'');
      React.useEffect(()=>{
        const open=event=>{
          event.preventDefault();
          setPendingLink(value=>value===pendingHash?pendingHash+'-open':pendingHash);
        };
        window.addEventListener('dsh-environment-open-approvals',open);
        return ()=>window.removeEventListener('dsh-environment-open-approvals',open);
      },[]);
      React.useEffect(()=>{if(target)consumeTarget(target);},[target,consumeTarget]);
      const address=state.url&&new URL(state.url);
      if(address && target && !target.pending)for(const [key,value] of Object.entries(target))address.searchParams.set(key,value);
      if(address && pendingLink)address.hash=pendingLink;
      return el('section',{'aria-label':'环境管理',style:{display:'flex',flexDirection:'column',width:'100%',
        height:'100%',minHeight:0,minWidth:0,overflow:'hidden'}},
        el('header',{style:{display:'flex',alignItems:'center',
          padding:'5px 12px',minHeight:32,flex:'none',boxSizing:'border-box',borderBottom:'1px solid var(--dsw-alias-border-l2, currentColor)'}},
          el('button',{type:'button',onClick:back,style:{font:'inherit',color:'inherit',cursor:'pointer',
            border:0,background:'transparent',padding:'4px 8px'}},'返回工作区')),
        address?el('iframe',{title:'环境管理控制台',src:address.href,allow:'clipboard-read; clipboard-write',
          style:{display:'block',flex:'1 1 0',width:'100%',height:'100%',minHeight:0,border:0,colorScheme:'inherit',background:'var(--dsw-alias-bg-base, transparent)'}}):
          el('p',{role:'status',style:{margin:16}},state.error||'正在打开环境管理…'));
    }
    function Prompt({row,resolve,later}) {
      const ref=React.useRef(null);
      const [busy,setBusy]=React.useState(false),[error,setError]=React.useState('');
      const [includeRoot,setIncludeRoot]=React.useState(false);
      React.useEffect(()=>{
        const d=ref.current;
        if(typeof d.showModal==='function')d.showModal();else d.setAttribute('open','');
        return ()=>{if(d.open && typeof d.close==='function')d.close();};
      },[row.id]);
      const button=(label,action,disabled=false,primary=false)=>el('button',{type:'button',disabled:busy||disabled,onClick:action,style:{
        font:'inherit',fontSize:13,fontWeight:500,padding:'6px 12px',borderRadius:8,cursor:busy||disabled?'default':'pointer',
        opacity:busy||disabled?0.5:1,
        border:primary?'1px solid var(--dsw-alias-brand-primary, currentColor)':'1px solid var(--dsw-alias-border-l3, currentColor)',
        background:primary?'var(--dsw-alias-brand-primary, currentColor)':'var(--dsw-alias-bg-layer-1, transparent)',
        color:primary?'var(--dsw-alias-label-primary-foreground, Canvas)':'var(--dsw-alias-label-primary, inherit)'
      }},label);
      const choose=async (allow,{scope=false,rememberCommand=false,keyboard}={})=>{
        if(busy)return;setBusy(true);setError('');
        try {
          const result=await fetch(route(),{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json','X-DSH-Environment-UI':'1'},
            body:JSON.stringify({id:row.id,chatId:row.chatId,challenge:row.challenge,allow,
              ...(allow && plan?{reviewedPlan:true}:{}),...(scope?{scope:offer.kind,includeRoot}:{}),
              ...(rememberCommand?{rememberCommand:true}:{}),...(keyboard?{keyboard}:{})})});
          if(!result.ok){const detail=await result.json().catch(()=>null);throw Error(detail?.error||'本次申请已失效，或当前浏览器无权审批。');}
          resolve();
        } catch(e){setError(e.message);setBusy(false);}
      };
      const connection=row.kind==='connect',plan=row.kind==='command_plan',input=row.kind==='terminal_reply';
      const vrp=row.terminalType==='vrp';
      const raw=vrp && row.rawConfiguration===true;
      const sensitive=raw || (vrp && row.redacted===true);
      const isKeyboard=input && row.keyboard===true;
      const switching=row.kind==='elevate' || row.kind==='switch_root';
      const canRemember=!sensitive && row.kind==='run' && row.allowSessionRemember===true;
      const offer=!vrp && !isKeyboard && row.scopeOffer?.kind==='configured-commands'?row.scopeOffer:null;
      const needsRoot=switching || (row.expectedUser==='root' && row.user!=='root');
      const rootOption=!!(offer?.rootRevision && offer.rootCommand);
      const facts=[['对话',row.chatId],['所属环境',row.env],['目标节点',row.hostName+' · '+row.address],['登录账号',row.user]];
      if(vrp)facts.push(['终端类型','华为 VRP']);
      if(vrp && row.view)facts.push(['设备视图',row.view]);
      if(row.approvalReason)facts.push(['强制审批原因',row.approvalReason]);
      if(row.riskReview)facts.push(['AI 风险评估',({low:'低风险',high:'存在风险',unknown:'无法确定'}[row.riskReview.level]||'无法确定')+' · '+row.riskReview.reason]);
      if(row.startupNotice)facts.push(['执行说明',row.startupNotice]);
      if(connection && row.grantAccounts)facts.push(['可接入账号',row.grantAccounts.join('、')||'账号已变更，请重新申请']);
      if(plan)facts.push(['执行账号',row.expectedUser]);
      else if(isKeyboard)facts.push(['当前账号',row.expectedUser],['任务与按键',row.command]);
      else if(!connection)facts.push(['当前账号',row.expectedUser],[switching?'切换目标':'执行账号',switching?'root':row.expectedUser],[input?'任务与应答':'命令',row.command]);
      if(offer)facts.push(['免审规则文件',offer.configFile]);
      if(offer?.allCommands)facts.push(['免审范围',offer.openAll?'含 ALL：全部命令与应答（未排除项）':'含 ALL：仅可静态核对的命令']);
      const scopeHint=offer?.openAll?'当前文件包含不限参数的 ALL，覆盖全部未排除命令与应答。':offer?.allCommands?'当前文件包含 ALL，仅覆盖可静态核对的命令。':'';
      const vrpHint=connection?'授权后，本对话在用户视图下执行普通 display 查询和常规单目标诊断（ping 连通性测试、tracert 路由跟踪）默认免逐条审批。诊断会主动发包。tracert 最大跳数超过 64 时需逐次人工审批。黑白名单和强制审批优先。启用独立风险评估时仅低风险免审。查看当前配置（display current-configuration）默认免逐条审批。未脱敏的配置原文会发送给助手使用的模型并显示在共享终端，凭据和密文可能进入对话历史。其他敏感查询仍需逐次人工审批，结果脱敏。确认和密码提示需人工接管。'
        :raw?'批准后，未脱敏的当前配置原文会发送给助手使用的模型并显示在共享终端。内容可能包含凭据、密文、描述和地址，并可能保存在对话历史中。本次批准不可复用。'
        :sensitive?'脱敏后，对话仍能看到设备地址和网络拓扑。请核对命令范围和影响，仅批准本次操作。'
        :canRemember?'选择「本会话允许此命令」后，仅能在此连接和用户视图中复用相同查询。接管或重连后需重新授权。'
        :'请核对上方命令、参数和设备视图。仅批准本次操作，无法复用。';
      return el('dialog',{ref,onCancel:e=>{e.preventDefault();later();},style:{pointerEvents:'auto',color:'var(--dsw-alias-label-primary, CanvasText)',background:'var(--dsw-alias-bg-layer-1, Canvas)',border:'1px solid var(--dsw-alias-border-l3, currentColor)',borderRadius:12,padding:20,maxWidth:'min(90vw, 560px)',maxHeight:'85vh',overflow:'auto'}},
        el('h3',{style:{margin:'0 0 12px',fontSize:16,fontWeight:600}},isKeyboard?'向前台程序发送这组按键？':input?'向当前程序发送这次应答？':plan?'允许此命令组？':connection?'允许此对话接入节点？':switching?'在共享终端切换用户？':raw?'允许返回当前配置原文？':'允许执行这条命令？'),el('dl',{style:{display:'grid',gridTemplateColumns:'6.5em minmax(0, 1fr)',gap:'6px 10px',fontSize:13}},
          ...facts.flatMap(([k,v])=>[el('dt',{key:k,style:{color:'var(--dsw-alias-label-secondary, inherit)'}},k),el('dd',{key:k+'v',style:{margin:0,overflowWrap:'anywhere',whiteSpace:'pre-wrap'}},v)])),
        plan&&el('ol',{'aria-label':'待授权的命令',style:{paddingInlineStart:'2em'}},...(row.commands||[]).map((command,i)=>
          el('li',{key:i},el('pre',{style:{margin:'4px 0',padding:'6px 8px',borderRadius:6,background:'var(--dsw-alias-bg-module-platform, transparent)',whiteSpace:'pre-wrap',overflowWrap:'anywhere',unicodeBidi:'plaintext'}},command)))),
        rootOption&&el('label',{style:{display:'block',overflowWrap:'anywhere',margin:'10px 0'}},
          el('input',{type:'checkbox',disabled:busy,checked:includeRoot,onChange:event=>setIncludeRoot(event.target.checked)}),
          ' 允许切换到管理员，并以该身份使用免审规则（'+offer.rootCommand+'）'),
        el('p',{style:{fontSize:raw?14:12.5,color:raw?'inherit':'var(--dsw-alias-label-secondary, inherit)'}},vrp?vrpHint:plan?'批准后 5 分钟内，本对话可在此终端按顺序各执行一次。':offer?'按配置授权后，本对话中匹配文件规则的命令免逐条审批。'+scopeHint+'黑白名单和强制审批规则仍生效，可在「治理与配置 → 命令策略」核对文件位置。':connection?'本次授权允许该对话连接并请求执行命令。':canRemember?'本次确认用于执行所示命令；选择「本会话允许此命令」后，本对话在同一账号下再次执行完全相同的命令可直接复用此次审批结论。':row.reason),
        error&&el('p',{role:'alert',style:{color:'var(--dsw-alias-state-error-primary, #f47676)'}},error),el('div',{style:{display:'flex',gap:8,flexWrap:'wrap',justifyContent:'flex-end',marginTop:14,paddingTop:12,borderTop:'1px solid var(--dsw-alias-border-l2, transparent)'}},
          button('稍后处理',later),
          isKeyboard&&button('本连接禁止助手按键',()=>choose(false,{keyboard:'deny'})),
          button(isKeyboard?'拒绝本次':'拒绝',()=>choose(false)),
          isKeyboard&&row.allowSessionKeyboard===true&&button('本连接允许助手按键',()=>choose(true,{keyboard:'session'})),
          button(isKeyboard?'仅发送本次按键':input?'发送本次应答':plan?'允许此命令组':connection?(offer?'仅允许接入节点':'允许此对话接入'):switching?'仅允许本次切换':raw?'仅本次返回原文':'仅允许本次执行',()=>choose(true),plan&&!(row.commands?.length>=2),!offer&&!canRemember),
          canRemember&&button('本会话允许此命令',()=>choose(true,{rememberCommand:true}),false,!offer),
          offer&&button((connection?'允许接入并按配置免审':'按配置免审')+(includeRoot?'（含管理员）':''),()=>choose(true,{scope:true}),needsRoot&&!includeRoot,true)));
    }
    const noticeStyle={position:'fixed',insetInlineEnd:16,top:'var(--dsh-frame-overlay-top, 16px)',zIndex:1000,pointerEvents:'auto',
      maxWidth:'min(90vw, 420px)',padding:'10px 14px',borderRadius:10,boxShadow:'0 3px 16px #0003',
      color:'var(--dsw-alias-label-primary, CanvasText)',background:'var(--dsw-alias-bg-layer-1, Canvas)',
      border:'1px solid var(--dsw-alias-border-l2, currentColor)',overflowWrap:'anywhere'};
    const kinds={connect:'接入节点',run:'执行命令',scope:'申请免审范围',command_plan:'执行命令组',
      elevate:'切换账号',switch_root:'切换账号',terminal_reply:'提交终端应答',
      'files.list':'列出文件','files.read':'读取文件','files.write':'写入文件'};
    async function readRequests(query,signal){
      const url=route();
      url.search=new URLSearchParams(query);
      const response=await fetch(url,{credentials:'same-origin',cache:'no-store',signal});
      if(!response.ok)throw Object.assign(Error('无法读取审批，请检查宿主登录状态。'),{status:response.status});
      return (await response.json()).requests;
    }
    function ApprovalDetail({id,chatId,onDone}){
      const [row,setRow]=React.useState(null);
      const [error,setError]=React.useState('');
      const [attempt,retry]=React.useReducer(value=>value+1,0);
      React.useEffect(()=>{
        const controller=new AbortController();
        setError('');
        readRequests({session:chatId,id},controller.signal).then(rows=>{
          if(controller.signal.aborted)return;
          const match=rows.find(item=>item.id===id && item.chatId===chatId);
          if(match)setRow(match);
          else onDone(id,'这项申请已结束，请核对最新待办。');
        }).catch(error=>{if(!controller.signal.aborted)setError(error.message);});
        return ()=>controller.abort();
      },[id,chatId,attempt,onDone]);
      if(row)return el(Prompt,{row,later:()=>dismissRequest(id),resolve:()=>onDone(id,'')});
      if(!error)return null;
      return el('div',{role:'alert',style:noticeStyle},error,' ',
        el('button',{onClick:retry},'重试'),' ',el('button',{onClick:()=>dismissRequest(id)},'稍后处理'));
    }
    function finishRequest(id,message){
      changeInbox({selected:inbox.selected===id?null:inbox.selected,rows:inbox.rows.filter(row=>row.id!==id),
        deferred:new Set([...inbox.deferred,id]),message});
    }
    function ApprovalOverlay(){
      const state=useInbox();
      React.useEffect(()=>{
        const controller=new AbortController();
        let timer,running=false;
        async function refresh(){
          if(running || controller.signal.aborted)return;
          clearTimeout(timer);
          running=true;
          try{
            const rows=await readRequests({view:'pending'},controller.signal);
            if(!controller.signal.aborted)replacePending(rows);
          }catch(error){
            if(!controller.signal.aborted){
              if(error.status===401 || error.status===403)replacePending([]);
              else replacePending(inbox.rows.filter(row=>row.expiresAt>Date.now()));
            }
          }finally{
            running=false;
            if(!controller.signal.aborted)timer=setTimeout(refresh,2000);
          }
        }
        refresh();
        window.addEventListener('focus',refresh);
        document.addEventListener('visibilitychange',refresh);
        return ()=>{
          controller.abort();clearTimeout(timer);
          window.removeEventListener('focus',refresh);
          document.removeEventListener('visibilitychange',refresh);
        };
      },[]);
      const local=state.rows.find(row=>row.chatId===state.session && !state.deferred.has(row.id));
      const selected=state.rows.find(row=>row.id===state.selected) || local;
      if(selected)return el(ApprovalDetail,{key:selected.id,id:selected.id,chatId:selected.chatId,onDone:finishRequest});
      const other=state.rows.find(row=>row.chatId!==state.session && !state.deferred.has(row.id));
      if(other)return el('aside',{'aria-label':'环境审批提醒',style:noticeStyle},
        el('span',{role:'status'},'会话 '+other.chatId+' 请求'+(kinds[other.kind]||'执行环境操作')+'。'),' ',
        el('button',{type:'button',onClick:()=>changeInbox({selected:other.id,message:''})},'查看'),' ',
        el('button',{type:'button',onClick:()=>dismissRequest(other.id)},'稍后处理'));
      if(state.message)return el('aside',{style:noticeStyle},el('span',{role:'status'},state.message),' ',
        el('button',{onClick:()=>changeInbox({message:''})},'关闭'));
      return null;
    }
    const mountedHeaders=new Set();
    function useCommandSubmission(sessionId) {
      React.useEffect(()=>{
        if(!sessionId)return;
        const scope={sessionId};
        mountedHeaders.add(scope);
        const syncSession=()=>changeInbox({session:mountedHeaders.size===1?[...mountedHeaders][0].sessionId:null});
        syncSession();
        // DSH exposes the conversation composer independently of the terminal iframe.
        const submit=event=>{
          if(!event.isTrusted || mountedHeaders.size!==1 || event.isComposing || event.keyCode===229)return;
          const target=event.target;
          if(!(target instanceof Element))return;
          const card=target.closest('[data-composer-card]');
          const input=card?.querySelector('[data-composer-input][contenteditable="true"]');
          if(!input || input.hasAttribute('data-composer-composing'))return;
          if(event.type==='keydown'){
            if(event.key!=='Enter' || event.shiftKey || event.altKey || !input.contains(target))return;
          }else if(!target.closest('button[aria-busy][aria-label]:not(:disabled)'))return;
          if(input.querySelector('[data-composer-quote],[data-composer-chip],[data-composer-text-ref]'))return;
          const text=(input.innerText||'').trim();
          if(text.length>8192 || !/^(?:请\s*)?在[^\n]+?执行(?:命令)?[\s：:]+[^\n]+$/u.test(text))return;
          // The host separately checks DSH committed this exact user text in this chat.
          fetch(route(),{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json','X-DSH-Environment-UI':'1'},
            body:JSON.stringify({action:'submit-command',chatId:sessionId,text})}).catch(()=>{});
        };
        document.addEventListener('keydown',submit,true);
        document.addEventListener('click',submit,true);
        return ()=>{
          mountedHeaders.delete(scope);
          syncSession();
          document.removeEventListener('keydown',submit,true);
          document.removeEventListener('click',submit,true);
        };
      },[sessionId]);
    }
    function Header({sessionId}) {
      useCommandSubmission(sessionId);
      const state=useInbox();
      if(!state.global)return el(SessionApproval,{sessionId});
      const row=state.rows.find(row=>row.chatId===sessionId);
      return row?el('button',{type:'button',onClick:()=>changeInbox({selected:row.id,message:''})},'待授权'):null;
    }
    function SessionApproval({sessionId}) {
      const state=useRoute(sessionId);
      const [hidden,setHidden]=React.useState(null);
      const row=sessionId && state.requests.find(r=>r.chatId===sessionId);
      return el(React.Fragment,null,
        row && row.id===hidden && el('button',{type:'button',onClick:()=>setHidden(null)},'待授权'),
        row && row.id!==hidden && el(Prompt,{key:row.id,row,resolve:()=>setHidden(row.id),later:()=>setHidden(row.id)}));
    }
    return {name:'dsh-environment-manager-client',inject:['slots','layout'],apply(ctx) {
      const page=new URL(window.location.href);
      const verifyHost=page.searchParams.get(deepLinkParam);
      const hostId=page.searchParams.get('dshEnvTerminalHost'),identityId=page.searchParams.get('dshEnvTerminalIdentity');
      const draft=page.searchParams.get('draft');
      let target=verifyHost?{verifyHost}:hostId&&identityId?{hostId,identityId,...(draft?{draft}:{})}:null;
      const back=()=>ctx.layout.selectPanel(null);
      const readTarget=()=>target;
      const consumeTarget=value=>{if(target===value)target=null;};
      ctx.slots.inject('main',()=>{
        const release=ctx.slots.register({name:'main',key:panelId,
          inject:()=>({back,readTarget,consumeTarget})},ConsolePanel);
        if(target){
          ctx.layout.selectPanel(panelId);
          page.searchParams.delete(deepLinkParam);
          page.searchParams.delete('dshEnvTerminalHost');
          page.searchParams.delete('dshEnvTerminalIdentity');
          if(hostId && identityId)page.searchParams.delete('draft');
          history.replaceState(history.state,'',page);
        }
        return release;
      });
      ctx.slots.inject('shell.overlay',()=>{
        const release=ctx.slots.register({name:'shell.overlay',id:panelId},ApprovalOverlay);
        changeInbox({global:true});
        return ()=>{release();changeInbox({global:false,rows:[],deferred:new Set(),selected:null,message:''});};
      });
      const openApprovals=()=>{
        const event=new Event('dsh-environment-open-approvals',{cancelable:true});
        if(window.dispatchEvent(event))target={pending:true};
        ctx.layout.selectPanel(panelId);
      };
      ctx.slots.inject('sidebar.panellist',()=>ctx.slots.register({
        name:'sidebar.panellist',id:panelId,order:20,label:()=>'环境管理',inject:()=>({openApprovals})},PanelIcon));
      ctx.slots.inject('conversation.session.header.actions',()=>ctx.slots.register({
        name:'conversation.session.header.actions',id:'dsh-environment-manager',order:86},Header));
    }};
  }
});
