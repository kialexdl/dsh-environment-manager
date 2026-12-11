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

    function PanelIcon({size=16}) {
      return el('span',{'aria-hidden':true,style:{display:'inline-flex',alignItems:'center',justifyContent:'center',
        boxSizing:'border-box',width:size,height:Math.round(size*0.84),border:'1.5px solid currentColor',
        borderRadius:3,font:'bold '+Math.round(size*0.72)+'px/1 monospace'}},'›_');
    }

    function ConsolePanel({back,readTarget,consumeTarget}) {
      const state=useRoute(null);
      const [target]=React.useState(readTarget);
      React.useEffect(()=>{if(target)consumeTarget(target);},[target,consumeTarget]);
      const address=state.url&&new URL(state.url);
      if(address && target)for(const [key,value] of Object.entries(target))address.searchParams.set(key,value);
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
      const choose=async (allow,{scope=false,rememberCommand=false}={})=>{
        if(busy)return;setBusy(true);setError('');
        try {
          const result=await fetch(route(),{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json','X-DSH-Environment-UI':'1'},
            body:JSON.stringify({id:row.id,chatId:row.chatId,challenge:row.challenge,allow,
              ...(allow && plan?{reviewedPlan:true}:{}),...(scope?{scope:offer.kind,includeRoot}:{}),
              ...(rememberCommand?{rememberCommand:true}:{})})});
          if(!result.ok){const detail=await result.json().catch(()=>null);throw Error(detail?.error||'本次申请已失效，或当前浏览器无权审批。');}
          resolve();
        } catch(e){setError(e.message);setBusy(false);}
      };
      const connection=row.kind==='connect',plan=row.kind==='command_plan',input=row.kind==='terminal_reply';
      const switching=row.kind==='elevate' || row.kind==='switch_root';
      const canRemember=row.kind==='run' && row.allowSessionRemember===true;
      const offer=row.scopeOffer?.kind==='configured-commands'?row.scopeOffer:null;
      const needsRoot=switching || (row.expectedUser==='root' && row.user!=='root');
      const rootOption=!!(offer?.rootRevision && offer.rootCommand);
      const facts=[['对话',row.chatId],['所属环境',row.env],['目标节点',row.hostName+' · '+row.address],['登录账号',row.user]];
      if(row.approvalReason)facts.push(['强制审批原因',row.approvalReason]);
      if(row.riskReview)facts.push(['AI 风险评估',({low:'低风险',high:'存在风险',unknown:'无法确定'}[row.riskReview.level]||'无法确定')+' · '+row.riskReview.reason]);
      if(row.startupNotice)facts.push(['管理员切换',row.startupNotice]);
      if(connection && row.grantAccounts)facts.push(['可接入账号',row.grantAccounts.join('、')||'账号已变更，请重新申请']);
      if(plan)facts.push(['执行账号',row.expectedUser]);
      else if(!connection)facts.push(['当前账号',row.expectedUser],[switching?'切换目标':'执行账号',switching?'root':row.expectedUser],[input?'任务与应答':'命令',row.command]);
      if(offer)facts.push(['免审规则文件',offer.configFile]);
      if(offer?.allCommands)facts.push(['免审范围',offer.openAll?'含 ALL：全部命令与应答（未排除项）':'含 ALL：仅可静态核对的命令']);
      const scopeHint=offer?.openAll?'当前文件包含不限参数的 ALL，覆盖全部未排除命令与应答。':offer?.allCommands?'当前文件包含 ALL，仅覆盖可静态核对的命令。':'';
      return el('dialog',{ref,onCancel:e=>{e.preventDefault();later();},style:{color:'var(--dsw-alias-label-primary, CanvasText)',background:'var(--dsw-alias-bg-layer-1, Canvas)',border:'1px solid var(--dsw-alias-border-l3, currentColor)',borderRadius:12,padding:20,maxWidth:'min(90vw, 560px)',maxHeight:'85vh',overflow:'auto'}},
        el('h3',{style:{margin:'0 0 12px',fontSize:16,fontWeight:600}},input?'向当前程序发送这次应答？':plan?'允许此命令组？':connection?'允许此对话接入节点？':switching?'在共享终端切换用户？':'允许执行这条命令？'),el('dl',{style:{display:'grid',gridTemplateColumns:'6.5em minmax(0, 1fr)',gap:'6px 10px',fontSize:13}},
          ...facts.flatMap(([k,v])=>[el('dt',{key:k,style:{color:'var(--dsw-alias-label-secondary, inherit)'}},k),el('dd',{key:k+'v',style:{margin:0,overflowWrap:'anywhere',whiteSpace:'pre-wrap'}},v)])),
        plan&&el('ol',{'aria-label':'待授权的命令',style:{paddingInlineStart:'2em'}},...(row.commands||[]).map((command,i)=>
          el('li',{key:i},el('pre',{style:{margin:'4px 0',padding:'6px 8px',borderRadius:6,background:'var(--dsw-alias-bg-module-platform, transparent)',whiteSpace:'pre-wrap',overflowWrap:'anywhere',unicodeBidi:'plaintext'}},command)))),
        rootOption&&el('label',{style:{display:'block',overflowWrap:'anywhere',margin:'10px 0'}},
          el('input',{type:'checkbox',disabled:busy,checked:includeRoot,onChange:event=>setIncludeRoot(event.target.checked)}),
          ' 允许切换到管理员，并以该身份使用免审规则（'+offer.rootCommand+'）'),
        el('p',{style:{fontSize:12.5,color:'var(--dsw-alias-label-secondary, inherit)'}},plan?'批准后 5 分钟内，本对话可在此终端按顺序各执行一次。':offer?'按配置授权后，本对话中匹配文件规则的命令免逐条审批。'+scopeHint+'黑白名单和强制审批规则仍生效，可在「治理与配置 → 命令策略」核对文件位置。':connection?'本次授权允许该对话连接并请求执行命令。':canRemember?'本次确认用于执行所示命令；选择「本会话允许此命令」后，本对话在同一账号下再次执行完全相同的命令可直接复用此次审批结论。':row.reason),
        error&&el('p',{role:'alert',style:{color:'var(--dsw-alias-state-error-primary, #f47676)'}},error),el('div',{style:{display:'flex',gap:8,flexWrap:'wrap',justifyContent:'flex-end',marginTop:14,paddingTop:12,borderTop:'1px solid var(--dsw-alias-border-l2, transparent)'}},
          button('稍后处理',later),button('拒绝',()=>choose(false)),
          button(input?'发送本次应答':plan?'允许此命令组':connection?(offer?'仅允许接入节点':'允许此对话接入'):switching?'仅允许本次切换':'仅允许本次执行',()=>choose(true),plan&&!(row.commands?.length>=2),!offer&&!canRemember),
          canRemember&&button('本会话允许此命令',()=>choose(true,{rememberCommand:true}),false,!offer),
          offer&&button((connection?'允许接入并按配置免审':'按配置免审')+(includeRoot?'（含管理员）':''),()=>choose(true,{scope:true}),needsRoot&&!includeRoot,true)));
    }
    const mountedHeaders=new Set();
    function useCommandSubmission(sessionId) {
      React.useEffect(()=>{
        if(!sessionId)return;
        const scope={sessionId};
        mountedHeaders.add(scope);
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
          document.removeEventListener('keydown',submit,true);
          document.removeEventListener('click',submit,true);
        };
      },[sessionId]);
    }
    function Header({sessionId}) {
      useCommandSubmission(sessionId);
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
      ctx.slots.inject('sidebar.panellist',()=>ctx.slots.register({
        name:'sidebar.panellist',id:panelId,order:20,label:()=>'环境管理'},PanelIcon));
      ctx.slots.inject('conversation.session.header.actions',()=>ctx.slots.register({
        name:'conversation.session.header.actions',id:'dsh-environment-manager',order:86},Header));
    }};
  }
});
