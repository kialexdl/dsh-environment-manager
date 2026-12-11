import {openSourceImport} from './source-import.js';
export const escapeHtml = value => String(value ?? '').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const e=escapeHtml;
const arr=v=>Array.isArray(v)?v:[];
const matches=(ids,id)=>ids.find(x=>x.id===id);
const label=(rows,id)=>matches(arr(rows),id)?.name || id || '—';
const formValues=form=>Object.fromEntries(new FormData(form).entries());
const lines=v=>String(v??'').split(/\r?\n/).map(x=>x.trim()).filter(Boolean);
const field=(title,control,note='')=>'<label class="de-field"><span>'+e(title)+'</span>'+control+(note?'<small>'+e(note)+'</small>':'')+'</label>';
const input=(name,value='',extra='')=>'<input name="'+name+'" value="'+e(value)+'" '+extra+'>';
const opt=(value,text,selected)=>'<option value="'+e(value)+'"'+(value===selected?' selected':'')+'>'+e(text)+'</option>';
const select=(name,pairs,selected,extra='')=>'<select name="'+name+'" '+extra+'>'+pairs.map(([v,t])=>opt(v,t,selected)).join('')+'</select>';
const options=rows=>arr(rows).map(r=>[r.id,r.name || r.id]);
const textarea=(name,value='',extra='')=>'<textarea name="'+name+'" '+extra+'>'+e(value)+'</textarea>';
const action=(id,text,style='')=>'<button type="button" data-action="'+id+'" class="de-btn '+style+'">'+e(text)+'</button>';
const link=(id,key,text)=>'<button type="button" class="de-link" data-row-action="'+id+'" data-key="'+e(key)+'">'+e(text)+'</button>';
const table=(heads,rows,empty)=>rows.length?'<div class="de-table-wrap"><table class="de-table"><thead><tr>'+heads.map(h=>'<th>'+e(h)+'</th>').join('')+'</tr></thead><tbody>'+rows.map(cells=>'<tr>'+cells.map(cell=>'<td>'+cell+'</td>').join('')+'</tr>').join('')+'</tbody></table></div>':'<div class="de-box de-empty">'+e(empty)+'</div>';
const head=(title,actions='')=>'<header class="de-title"><h1>'+e(title)+'</h1><div class="de-actions">'+actions+'</div></header>';
const formFoot=(text='保存')=>'<div class="de-form-foot"><button type="button" class="de-btn" data-cancel>取消</button><button class="de-btn de-primary" type="submit">'+e(text)+'</button></div>';
const dateText=value=>{if(!value)return '—';const date=new Date(value);return Number.isNaN(+date)?String(value):date.toLocaleString('zh-CN',{hour12:false});};
const modes={ask:'按会话询问',all:'全部授权',deny:'禁止调用'};
const modesInfo={ask:'每个对话首次接入时确认一次。后续连接和重连沿用获准的账号清单。',all:'已绑定工作区内有访问资格的对话可以使用默认账号。其他账号分别申请。',deny:'拒绝智能助手调用这台节点，并关闭已有的受管连接。人工终端仍然可用。'};
function saveFile(text,name,type) {
  const url=URL.createObjectURL(new Blob([text],{type}));
  const a=document.createElement('a');a.href=url;a.download=name;document.body.append(a);a.click();a.remove();
  setTimeout(()=>URL.revokeObjectURL(url),1000);
}
async function readB64(file) {
  const bytes=new Uint8Array(await file.arrayBuffer()); let result='';
  for(let n=0;n<bytes.length;n+=32768)result+=String.fromCharCode(...bytes.subarray(n,n+32768));
  return btoa(result);
}

// The observation ticket belongs to one server handshake. Refresh replaces the
// displayed ticket and both fingerprints together, so a click cannot mix them.
export function reviewHostKey(anchor, api, host, {connecting=false, signal}={}) {
  if (signal?.aborted || !anchor.isConnected) return Promise.resolve(false);
  const d=document.createElement('dialog');
  d.className='de-dialog de-key-dialog';
  d.setAttribute('aria-label','核对主机密钥');
  d.innerHTML='<header><h2>核对主机密钥</h2><button type="button" data-dismiss aria-label="关闭">×</button></header>'+
    '<div class="de-dialog-body"><p data-target></p><div data-key-info aria-live="polite"></div>'+
    '<p role="alert" class="de-error-text" hidden></p><div class="de-form-foot">'+
    '<button type="button" class="de-btn" data-refresh>重新获取</button>'+
    '<button type="button" class="de-btn" data-cancel autofocus>取消</button>'+
    '<button type="button" class="de-btn de-primary" data-confirm hidden></button></div></div>';
  const pick=attr=>d.querySelector(attr), title=pick('h2'), info=pick('[data-key-info]'), alert=pick('[role=alert]');
  const cancel=pick('[data-cancel]'), dismiss=pick('[data-dismiss]'), retry=pick('[data-refresh]'), accept=pick('[data-confirm]');
  const target=pick('[data-target]');
  target.textContent=host.name+' · '+host.address+':'+host.port;
  anchor.append(d);d.showModal();
  return new Promise(resolve=>{
    let observation=null,saving=false,finished=false;
    const finish=ok=>{
      if(finished)return;
      finished=true;signal?.removeEventListener('abort',abort);if(d.open)d.close();d.remove();resolve(ok);
    };
    const abort=()=>finish(false);
    signal?.addEventListener('abort',abort,{once:true});
    d.addEventListener('cancel',event=>{event.preventDefault();if(!saving)finish(false);});
    d.addEventListener('close',()=>finish(false),{once:true});
    cancel.onclick=dismiss.onclick=()=>{if(!saving)finish(false);};
    function fingerprint(label,value) {
      const caption=document.createElement('div'),code=document.createElement('pre');
      caption.className='de-note';caption.textContent=label;code.textContent=value;info.append(caption,code);
    }
    async function inspect(){
      if(saving||finished)return;
      observation=null;alert.hidden=true;retry.disabled=true;accept.hidden=true;info.textContent='正在读取服务器公钥…';
      try{
        const result=await api('host.key.inspect',{hostId:host.id});
        if(finished)return;
        if(!result || result.hostId!==host.id || !['new','changed','matches'].includes(result.status) || !result.fingerprint ||
          (result.status!=='matches'&&!result.ticket))throw Error('服务未返回可核对的主机指纹，请重新获取。');
        observation=result;
        const changed=result.status==='changed', matches=result.status==='matches';
        title.textContent=changed?'主机密钥已变化':matches?'主机密钥一致':'首次确认主机密钥';
        target.textContent=result.hostName+' · '+result.address+':'+result.port;
        info.replaceChildren();
        const note=document.createElement('p');
        note.textContent=changed?'已暂停登录。请与管理员或服务器控制台核对新指纹，确认是预期的密钥更换后再更新。':
          matches?'服务器当前指纹与保存记录一致。':'首次连接此主机。请与管理员或服务器控制台核对指纹，确认后保存。';
        info.append(note);
        if(changed)fingerprint('原已保存指纹',result.previousFingerprint);
        fingerprint('服务器当前指纹'+(result.algorithm?' · '+result.algorithm:''),result.fingerprint);
        cancel.textContent=matches&&!connecting?'完成':'取消';
        accept.hidden=matches&&!connecting;
        accept.textContent=matches?'继续连接':changed?(connecting?'更新指纹并连接':'更新可信指纹'):(connecting?'信任并连接':'保存可信指纹');
      } catch(error){
        if(!finished){info.textContent='';alert.textContent=error?.message||'无法读取服务器公钥';alert.hidden=false;}
      } finally {if(!finished)retry.disabled=false;}
    }
    accept.onclick=async()=>{
      if(!observation||saving||finished)return;
      if(observation.status==='matches'){finish(true);return;}
      saving=true;alert.hidden=true;accept.disabled=retry.disabled=cancel.disabled=dismiss.disabled=true;
      try{
        await api('host.key.confirm',{hostId:host.id,ticket:observation.ticket});
        finish(true);
      }catch(error){
        if(finished)return;
        observation=null;accept.hidden=true;alert.textContent=(error?.message||'指纹未能保存')+' 请重新获取并核对。';alert.hidden=false;
      }finally{saving=false;accept.disabled=retry.disabled=cancel.disabled=dismiss.disabled=false;}
    };
    retry.onclick=inspect;
    if(signal?.aborted)abort();else inspect();
  });
}

export function createAdmin({main,getData,api,dialog,closeDialog,go,refresh,feedback,report,getViewSignal}) {
  function data(){return getData();}
  function host(id){return matches(arr(data().hosts),id);}
  function chatName(row){return row.chatLabel || arr(data().chats).find(c=>c.id===(row.chatId||row.chat))?.label || row.chatId || row.chat || '—';}
  function scopeOptions(){return [['global','全局'],...arr(data().environments).map(x=>['env:'+x.id,'环境 · '+x.name]),...arr(data().hosts).map(x=>['host:'+x.id,'主机 · '+x.name])];}
  function targetBody(row){return {chatId:row.chatId||row.chat,hostId:row.hostId,identityId:row.identityId};}
  function safely(fn){try{Promise.resolve(fn()).catch(report);}catch(ex){report(ex);}}
  function on(parent,actionName,fn){const b=parent.querySelector('[data-action="'+actionName+'"]');if(b)b.onclick=()=>safely(fn);}
  function rows(parent,handlers){parent.querySelectorAll('[data-row-action]').forEach(b=>b.onclick=()=>safely(()=>handlers[b.dataset.rowAction]?.(b.dataset.key)));}
  function bindForm(title,content,submit,callback,wide=false) {
    const body=dialog(title,'<form>'+content+'<div class="de-error-text" role="alert" hidden></div>'+formFoot(submit)+'</form>',wide);
    const form=body.querySelector('form'),error=form.querySelector('[role=alert]'),button=form.querySelector('[type=submit]');
    form.querySelector('[data-cancel]').onclick=closeDialog;
    form.onsubmit=async event=>{
      event.preventDefault(); if(button.disabled || !form.reportValidity())return;
      button.disabled=true; error.hidden=true;
      try {await callback(formValues(form),form);}
      catch(ex){error.hidden=false;error.textContent=ex?.message||String(ex);}
      finally{button.disabled=false;}
    };
    return body;
  }
  async function saved(message) {closeDialog();await refresh();if(message)feedback(message);}
  function confirm(title,description,button,fn){bindForm(title,'<p>'+e(description)+'</p>',button,fn);}
  let envFilter='',query='',commandTab='quick',policyScope='global',sessionTab='ai';
  const navTabs=(pairs,selected)=>'<div class="de-tabs" role="tablist">'+pairs.map(([id,name])=>'<button type="button" role="tab" data-tab="'+id+'" aria-selected="'+(id===selected)+'">'+e(name)+'</button>').join('')+'</div>';
  function environmentForm(env){
    bindForm(env?'编辑环境':'新增环境',field('环境名称',input('name',env?.name,'required maxlength="120" autocomplete="off"')),'保存',async v=>{
      const result=await api('environment.put',{environment:{...(env?{id:env.id}:{}),name:v.name.trim()}});
      if(result?.id)envFilter=result.id;
      await saved('环境已保存');
    });
  }
  async function deleteAsset(kind,id){
    const isHost=kind==='host',noun=isHost?'主机':'环境',op=kind+'.delete';
    const body=dialog('删除'+noun,'<p data-impact role="status">正在读取删除范围…</p>'+
      '<p data-source hidden></p><p class="de-error-text" role="alert" hidden></p><div class="de-form-foot">'+
      action('cancel','取消')+action('retry','重新查看')+action('remove','确认删除','de-danger')+'</div>');
    const impact=body.querySelector('[data-impact]'),source=body.querySelector('[data-source]');
    const error=body.querySelector('[role=alert]'),remove=body.querySelector('[data-action=remove]'),retry=body.querySelector('[data-action=retry]');
    const active=()=>body.isConnected && body.closest('dialog')?.open;
    remove.hidden=true;retry.hidden=true;
    on(body,'cancel',closeDialog);
    on(body,'retry',()=>deleteAsset(kind,id));
    const failed=ex=>{
      if(!active())return;
      remove.hidden=true;error.hidden=false;error.textContent=ex?.message || String(ex);
      retry.hidden=false;
    };
    try{
      const preview=await api(op,{id,preview:true});
      if(!active())return;
      if(preview?.id!==id || !preview.ticket)throw Error('未能确认删除范围，请重新查看。');
      const address=preview.address?('（'+preview.address+':'+preview.port+'）'):'';
      impact.textContent=isHost
        ? '将删除主机「'+preview.name+'」'+address+'的本地记录、专属登录凭据和节点授权，并断开该主机的连接。'
        : '将删除环境「'+preview.name+'」和其中 '+preview.hostCount+' 台主机的本地记录、专属登录凭据及节点授权，并断开这些主机的连接。';
      if(preview.sourceHostCount){
        source.hidden=false;
        source.textContent=isHost?'这是来源插件导入的主机。来源下次同步时可能重新登记。':'其中 '+preview.sourceHostCount+' 台由来源插件导入。删除环境会同时移除来源对该环境的绑定。';
      }
      remove.hidden=false;
      remove.onclick=async()=>{
        if(remove.disabled)return;
        remove.disabled=true;
        try{
          await api(op,{id,ticket:preview.ticket});
          if(active())await saved(noun+'已删除');
          else await refresh();
        }catch(ex){failed(ex);}
      };
    }catch(ex){failed(ex);}
  }
  function credentialForm(cred){
    const body=bindForm(cred?'更新登录凭据':'新增登录凭据',
      field('凭据名称',input('name',cred?.name,'required maxlength="120" autocomplete="off"'))+
      field('认证方式',select('type',[['key','私钥'],['password','密码']],cred?.type||'key'))+
      '<div data-secret></div>',cred?'保存新凭据':'保存凭据',async (v,form)=>{
        const credential={...(cred?{id:cred.id}:{}),name:v.name.trim(),type:v.type};
        if(v.type==='key'){credential.privateKey=v.privateKey; credential.passphrase=v.passphrase||'';}else credential.password=v.password;
        await api('credential.put',{credential});
        form.reset();await saved('凭据已保存');
      });
    const sel=body.querySelector('[name=type]');
    const sync=()=>{body.querySelector('[data-secret]').innerHTML=sel.value==='key'?
      field(cred?'新私钥':'私钥',textarea('privateKey','','required class="de-mono" rows="5" spellcheck="false" autocomplete="off"'))+
      field('私钥口令（可选）',input('passphrase','','type="password" autocomplete="new-password"')):
      field(cred?'新密码':'密码',input('password','','required type="password" autocomplete="new-password"'));};
    sel.onchange=sync;sync();
  }
  function hostForm(h) {
    const ds=data(),envs=arr(ds.environments),creds=arr(ds.credentials);
    const fromProvider=!!(h?.source&&h.source!=='manual');
    if (!envs.length) {
      const panel=dialog('新增主机','<p>先为这台主机建立所属环境。</p><div class="de-form-foot">'+action('create','新增环境','de-primary')+'</div>');
      on(panel,'create',()=>environmentForm());return;
    }
    const existing=arr(h?.identities);
    const details=fromProvider?'<p><strong>'+e(h.name)+'</strong> · '+e(h.address)+':'+e(h.port)+'</p>':
      field('主机名称',input('name',h?.name,'required autocomplete="off"'))+
      '<div class="de-grid">'+field('所属环境',select('envId',options(envs),h?.envId||envFilter||envs[0].id,'required'))+
      field('主机类型',select('kind',[['vm','虚拟机'],['physical','物理机']],h?.kind||'vm'))+'</div>'+
      '<div class="de-grid">'+field('地址',input('address',h?.address,'required spellcheck="false" autocomplete="off"'))+
      field('端口',input('port',h?.port??22,'type="number" min="1" max="65535" required'))+'</div>';
    const elevation=h?.elevation;
    const defaultCommand=user=>'su - '+(user||'root');
    const initialCommand=elevation?.command===defaultCommand(elevation?.user)?'':elevation?.command||'';
    const elevationFields='<div class="de-section-head"><label><input type="checkbox" name="useElevation"'+(elevation?' checked':'')+'> 登录后切换用户</label></div>'+
      '<small data-elevation-binding hidden></small>'+
      '<div data-elevation-fields class="de-box" hidden><div class="de-grid">'+
      field('切换到的用户',input('elevationUser',elevation?.user||'root','required autocomplete="off" spellcheck="false"'))+
      field('目标用户密码（可选）',input('elevationPassword','','type="password" autocomplete="new-password"'+(elevation?.hasPassword?' placeholder="已保存"':'')))+'</div>'+
      (elevation?.hasPassword?'<label><input type="checkbox" name="clearElevationPassword"> 清除已存的切换密码</label>':'')+
      field('自定义切换命令（可选）',input('elevationCommand',initialCommand,'spellcheck="false" autocomplete="off" class="de-mono"'),'可填写完整命令，例如 sudo su（以管理员权限切换用户）。切换在当前终端完成，留空使用默认命令。')+
      field('管理员命令行启动方式',select('elevationStartupMode',[['auto','自动核验'],['literal','原样执行切换命令']],elevation?.startupMode||'auto'),
        '自动核验会给支持的标准切换命令传入一次性的 Bash 初始化参数。仅放行固定命令参数的主机请选择「原样执行切换命令」。自定义命令保持原样。')+
      '<div class="de-grid">'+field('等待字符（可选）',input('elevationWaitFor',elevation?.waitFor||'','placeholder="例如 assword 或 密码：" maxlength="128" autocomplete="off" spellcheck="false"'),'切换后收到这些字符时发送一次密码，区分大小写。留空使用手动输入。')+
      field('自动输入的密码',select('elevationPasswordSource',[['target','目标用户密码'],['login','当前登录账号密码']],elevation?.passwordSource||'target'),
        '目标用户优先使用上方保存的密码，也可沿用本机唯一同名账号的已存密码。')+'</div>'+
      '<small data-sudo-password hidden>如果 sudo（提权命令）提示输入登录账号的密码，请选择「当前登录账号密码」。</small>'+
      '<small data-elevation-change hidden>更换目标用户或命令后，请重新填写切换密码，或在终端手动输入。</small></div>';
    const lead=details+'<div class="de-section-head"><h3>登录账号</h3>'+(fromProvider?'':action('add-login','添加账号'))+'</div><div data-logins></div>'+elevationFields;
    const accounts=new Map();let sequence=0;
    const body=bindForm(fromProvider?'主机登录设置':h?'编辑主机':'新增主机',lead,fromProvider?'保存登录设置':'保存主机',async (v,form)=>{
      const identities=[];let defaultIdentityId='';
      for(const row of form.querySelectorAll('[data-login-row]')){
        const {id,original}=accounts.get(row);
        const user=row.querySelector('[data-user]').value.trim(),authMode=row.querySelector('[data-mode]').value;
        const password=row.querySelector('[data-password]').value,shared=row.querySelector('[data-credential]')?.value||'';
        if(!original&&!user&&!password&&!shared)continue;
        if(!user)throw Error('请填写登录用户名。');
        const identity={id,user,authMode};
        if(authMode==='hostPassword'){
          if(!password&&original?.authMode!=='hostPassword')throw Error('请填写 '+user+' 的主机密码。');
          if(password)identity.password=password;
        }else{
          identity.credentialId=fromProvider?'':shared;
        }
        identities.push(identity);
        if(row.querySelector('[data-default]')?.checked)defaultIdentityId=id;
      }
      const record=fromProvider?{id:h.id,identities}:{...(h?{id:h.id}:{}),name:v.name.trim(),envId:v.envId,address:v.address.trim(),
        port:Number(v.port),kind:v.kind,identities,defaultIdentityId:defaultIdentityId||identities[0]?.id||''};
      if(v.useElevation){
        const user=v.elevationUser.trim(),command=v.elevationCommand.trim(),waitFor=v.elevationWaitFor||'';
        const passwordSource=v.elevationPasswordSource||'target',startupMode=v.elevationStartupMode||'auto';
        if(!elevation||user!==elevation.user||(command||defaultCommand(user))!==elevation.command||v.elevationPassword||v.clearElevationPassword||
          startupMode!==(elevation.startupMode||'auto')||waitFor!==(elevation.waitFor||'')||(waitFor && passwordSource!==elevation.passwordSource)){
          record.elevation={user,command,waitFor,startupMode,...(waitFor?{passwordSource}:{})};
          if(v.elevationPassword)record.elevation.password=v.elevationPassword;
          if(v.clearElevationPassword)record.elevation.clearPassword=true;
        }
      }else if(elevation){record.elevation=null;}
      await api('host.put',{host:record});
      form.querySelectorAll('input[type=password]').forEach(input=>{input.value='';});
      await saved(fromProvider?'主机登录设置已保存':'主机已保存');
    },true);
    const controls=body.querySelector('form').elements,section=body.querySelector('[data-elevation-fields]');
    function syncElevation(){
      const rebound=!!h&&!fromProvider&&(controls.address.value.trim()!==h.address||Number(controls.port.value)!==h.port||controls.envId.value!==h.envId);
      const bindingNotice=body.querySelector('[data-elevation-binding]');
      bindingNotice.hidden=!rebound;
      if(rebound)bindingNotice.textContent=elevation?'保存新目标后会清除原切换设置，请在新目标上重新配置。':'请先保存新的主机地址或环境，再配置切换用户。';
      controls.useElevation.disabled=rebound;
      const enabled=controls.useElevation.checked&&!rebound,user=controls.elevationUser.value.trim();
      section.hidden=!enabled;
      for(const input of section.querySelectorAll('input,select'))input.disabled=!enabled;
      controls.elevationPasswordSource.disabled=!enabled||!controls.elevationWaitFor.value;
      if(!enabled||controls.clearElevationPassword?.checked)controls.elevationPassword.value='';
      if(controls.clearElevationPassword?.checked)controls.elevationPassword.disabled=true;
      controls.elevationCommand.placeholder=defaultCommand(user);
      body.querySelector('[data-sudo-password]').hidden=!controls.elevationWaitFor.value||!/^(?:\/[^ ]*\/)?sudo(?:\s|$)/.test(controls.elevationCommand.value.trim());
      const changed=elevation&&(user!==elevation.user||(controls.elevationCommand.value.trim()||defaultCommand(user))!==elevation.command);
      body.querySelector('[data-elevation-change]').hidden=!changed||!elevation.hasPassword;
      controls.elevationPassword.placeholder=elevation?.hasPassword&&!changed?'已保存，留空保留':'可在终端手动输入';
    }
    controls.useElevation.onchange=controls.elevationUser.oninput=controls.elevationCommand.oninput=controls.elevationWaitFor.oninput=syncElevation;
    if(controls.clearElevationPassword)controls.clearElevationPassword.onchange=syncElevation;
    if(h&&!fromProvider)controls.address.oninput=controls.port.oninput=controls.envId.onchange=syncElevation;
    syncElevation();
    const group=body.querySelector('[data-logins]');
    function addLogin(login,makeDefault){
      const ix=sequence++;
      const id=login?.id||(!h&&!ix?'default':'login-'+Array.from(crypto.getRandomValues(new Uint8Array(10)),v=>v.toString(16).padStart(2,'0')).join(''));
      const mode=login?(login.authMode||'shared'):'hostPassword';
      const row=document.createElement('div');row.className='de-box';row.dataset.loginRow=String(ix);accounts.set(row,{id,original:login});
      const choices=[['hostPassword','本机专属密码'],['shared',fromProvider?'使用来源映射':'共享凭据']];
      const selected=login?.authMode==='hostPassword'?'':login?.credentialId||'';
      row.innerHTML='<div class="de-grid">'+field('用户名','<input data-user autocomplete="off" value="'+e(login?.user)+'"'+(fromProvider?' readonly':'')+'>')+
        field('登录方式','<select data-mode>'+choices.map(([v,t])=>opt(v,t,mode)).join('')+'</select>')+
        '</div><div data-private-field>'+field('本机密码','<input data-password type="password" autocomplete="new-password"'+
          (login?.authMode==='hostPassword'?' placeholder="已保存，留空沿用原密码"':'')+'>')+'</div>'+
        (fromProvider?'':'<div data-shared-field>'+field('共享凭据','<select data-credential>'+opt('','暂不配置',selected)+options(creds).map(([v,t])=>opt(v,t,selected)).join('')+'</select>')+'</div>')+
        (fromProvider?'':'<div class="de-section-head"><label><input type="radio" name="defaultLogin" data-default value="'+ix+'"'+(makeDefault?' checked':'')+'> 默认账号</label><button type="button" class="de-link" data-del>移除</button></div>');
      const modeSelect=row.querySelector('[data-mode]'),pass=row.querySelector('[data-password]'),shared=row.querySelector('[data-shared-field]');
      const showMode=()=>{
        const privatePassword=modeSelect.value==='hostPassword';
        row.querySelector('[data-private-field]').hidden=!privatePassword;
        pass.disabled=!privatePassword;
        if(!privatePassword)pass.value='';
        if(shared){shared.hidden=privatePassword;shared.querySelector('select').disabled=privatePassword;}
      };
      modeSelect.onchange=showMode;showMode();group.append(row);
      const remove=row.querySelector('[data-del]');
      if(remove)remove.onclick=()=>{pass.value='';accounts.delete(row);row.remove();if(!group.querySelector('[data-default]:checked')){const first=group.querySelector('[data-default]');if(first)first.checked=true;}};
    }
    existing.forEach((v,i)=>addLogin(v,v.id===h.defaultIdentityId||(!h.defaultIdentityId&&i===0)));
    if(fromProvider&&!existing.length){group.textContent='来源尚未提供登录账号。请先在来源插件中配置账号。';body.querySelector('[type=submit]').disabled=true;}
    if(!fromProvider)on(body,'add-login',()=>addLogin(null,!group.children.length));
    if(!h)addLogin(null,true);
  }
  async function trust(h){
    if(!h)throw Error('环境资产中没有找到该主机。');
    const approved=await reviewHostKey(main,api,h,{signal:getViewSignal?.()});
    if(approved){await refresh();feedback('主机指纹已保存');}
  }
  function inventoryIn(){
    let preview='';
    const body=bindForm('导入环境资产',
      '<div class="de-grid">'+field('格式',select('format',[['json','JSON（结构化清单）'],['csv','CSV（逗号分隔表）']],'json'))+
      field('读取本地文件','<input type="file" data-picker accept=".csv,.json,application/json,text/csv">')+'</div>'+
      field('清单内容',textarea('text','','rows="7" required spellcheck="false" class="de-mono"'),'可先导出清单作为模板。密码和授权不随清单迁移，主机指纹在首次登录时确认。')+
      '<div data-preview hidden></div>','预览变更',async(v,form)=>{
        const stamp=v.format+'\n'+v.text;
        if(preview!==stamp){
          const result=await api('inventory.import',{format:v.format,text:v.text,preview:true});
          const box=form.querySelector('[data-preview]');box.hidden=false;
          const kindName={host:'主机',environment:'环境'}, changeName={created:'新增',updated:'更新',unchanged:'无变化',create:'新增',update:'更新',none:'无变化'};
          const changes=arr(result?.changes);
          box.innerHTML='<h3>导入预览</h3><p>新增 '+e(result?.created??0)+' · 更新 '+e(result?.updated??0)+' · 无变化 '+e(result?.unchanged??0)+'</p>'+
            (changes.length?table(['类型','名称','变更'],changes.slice(0,60).map(row=>[e(kindName[row.kind]||row.kind),e(row.name||row.id),e(changeName[row.action]||row.action)]),''):'')+
            (changes.length>60?'<p class="de-note">仅显示前 60 项；上方统计包含全部变更。</p>':'')+
            arr(result?.warnings).map(w=>'<p>'+e(w)+'</p>').join('');
          preview=stamp;form.querySelector('[type=submit]').textContent='确认导入';return;
        }
        await api('inventory.import',{format:v.format,text:v.text,preview:false});await saved('环境资产已导入');
      },true);
    const form=body.querySelector('form');
    const invalidate=()=>{preview='';body.querySelector('[data-preview]').hidden=true;body.querySelector('[type=submit]').textContent='预览变更';};
    form.elements.text.oninput=invalidate;form.elements.format.onchange=invalidate;
    body.querySelector('[data-picker]').onchange=async ev=>{
      try{const file=ev.target.files[0];if(!file)return;if(file.size>5*1024*1024)throw Error('清单超过 5 MiB，请分批导入');const content=await file.text();form.elements.text.value=content;form.elements.format.value=file.name.toLowerCase().endsWith('.csv')?'csv':'json';invalidate();}
      catch(ex){report(ex);}
    };
  }
  function inventoryOut(){
    bindForm('导出环境资产',field('清单格式',select('format',[['json','JSON（结构化清单）'],['csv','CSV（逗号分隔表）']],'json')),'导出文件',async v=>{
      const result=await api('inventory.export',{format:v.format});const text=typeof result==='string'?result:result?.text;
      if(typeof text!=='string')throw Error('导出未返回可下载的清单');
      saveFile(text,'dsh-inventory.'+v.format,v.format==='csv'?'text/csv;charset=utf-8':'application/json');closeDialog();
    });
  }
  function environmentWorkspaces(panel,env,picking=false){
    if(!data().workspaceAvailable){
      panel.innerHTML='<h2>绑定工作区</h2><p>在 DSH（DeepSeek Harness）中启用插件后，可为此环境添加或移除工作区。</p>';
      return;
    }
    const current=()=>main.contains(panel);
    function describeRow(w){
      const name=w.name===w.path?w.path?.split(/[\\/]/).filter(Boolean).at(-1):w.name;
      const detail=[w.path||w.id,w.available===false?'已不在宿主工作区列表':null].filter(Boolean).join(' · ');
      return '<span class="de-ws-name"><strong>'+e(name||w.id)+'</strong><small>'+e(detail)+'</small></span>';
    }
    function render(state,picking=false,selection=[],message=''){
      if(!current())return;
      if(state?.envId!==env.id || !Array.isArray(state.bound) || !Array.isArray(state.choices))throw Error('未取得当前环境的工作区绑定');
      const boundIds=new Set(state.bound.map(w=>w.id)),choices=state.choices.filter(w=>!boundIds.has(w.id));
      const adding=picking&&choices.length>0;
      panel.innerHTML='<div class="de-section-head"><h2>绑定工作区</h2>'+
        (!adding&&choices.length?action('ws-add','添加工作区'):'')+'</div>'+
        (state.bound.length?'<ul class="de-list de-ws-list">'+state.bound.map(w=>'<li>'+describeRow(w)+link('ws-remove',w.id,'解除绑定')+'</li>').join('')+'</ul>':
        '<p>'+(!state.choices.length?'尚无工作区可选。可先在 DSH 中创建工作区。':'尚未绑定工作区。')+'</p>')+
        (adding?'<fieldset class="de-ws-picker"><legend>选择要添加的工作区</legend><div class="de-ws-options">'+choices.map(w=>
          '<label><input type="checkbox" name="addWorkspace" value="'+e(w.id)+'"'+(selection.includes(w.id)?' checked':'')+'>'+describeRow(w)+'</label>').join('')+
          '</div><div class="de-form-foot">'+action('ws-cancel','取消')+action('ws-save','添加所选工作区','de-primary')+'</div></fieldset>':'')+
        (message?'<p class="de-error-text" role="alert">'+e(message)+'</p>':'');
      on(panel,'ws-add',()=>render(state,true));
      on(panel,'ws-cancel',()=>render(state));
      rows(panel,{'ws-remove':id=>{
        const w=matches(state.bound,id);
        confirm('解除工作区绑定','解除「'+(w.name||w.id)+'」与环境「'+env.name+'」的绑定？此工作区的对话将失去对该环境的访问，相关对话连接会断开。环境资产和其他工作区的绑定会保留。','解除绑定',async(_values,form)=>{
          const next=await api('workspace.unbind',{envId:env.id,workspaceId:id});
          if(current()){
            if(form.isConnected && form.closest('dialog')?.open)closeDialog();
            await refresh();feedback('已解除工作区绑定');
          }
        });
      }});
      if(!adding)return;
      const inputs=Array.from(panel.querySelectorAll('[name=addWorkspace]')),save=panel.querySelector('[data-action=ws-save]');
      const selected=()=>inputs.filter(input=>input.checked).map(input=>input.value);
      const changed=()=>{const count=selected().length;save.disabled=!count;save.textContent=count?'添加所选工作区（'+count+'）':'添加所选工作区';};
      inputs.forEach(input=>input.onchange=changed);changed();
      on(panel,'ws-save',async()=>{
        if(save.disabled)return;
        const ids=selected();
        panel.querySelectorAll('button,input').forEach(el=>el.disabled=true);
        let latest=state;
        try{
          for(const workspaceId of ids){
            latest=await api('workspace.bind',{envId:env.id,workspaceId});
          }
          if(current()){await refresh();feedback('已为「'+env.name+'」添加 '+ids.length+' 个工作区');}
        }catch(error){
          if(!current())return;
          // A response may be lost after commit. Reload the actual bindings
          // and keep only still-available, unbound choices selected for retry.
          try{latest=await api('workspace.describe',{envId:env.id});}catch{/* Keep last confirmed state. */}
          const remaining=ids.filter(id=>!latest.bound.some(w=>w.id===id)),completed=ids.length-remaining.length;
          if(!remaining.length){await refresh();feedback('已为「'+env.name+'」添加 '+completed+' 个工作区');return;}
          render(latest,true,remaining,'添加未完成。'+(completed?'已保存 '+completed+' 项。':'')+(error?.message||String(error)));
        }
      });
    }
    async function load(){
      panel.innerHTML='<h2>绑定工作区</h2><p role="status">正在读取…</p>';
      try{render(await api('workspace.describe',{envId:env.id}),picking);}
      catch(error){
        if(!current())return;
        panel.innerHTML='<h2>绑定工作区</h2><p class="de-error-text" role="alert">'+e(error?.message||error)+'</p>'+action('ws-retry','重试');
        on(panel,'ws-retry',load);
      }
    }
    load();
  }
  let assetView='envs',assetTab='hosts',envQuery='';
  const importUI={api,dialog,closeDialog,refresh,feedback,e,action,select,field,on,fromFile:inventoryIn,
    targets:()=>arr(data().inventory?.targets)};
  function pickWorkspace(id=''){
    if(id){envFilter=id;assetTab='workspaces';assets(true);return;}
    const envs=arr(data().environments);
    if(!envs.length){environmentForm();return;}
    bindForm('绑定工作区',field('目标环境（必选）',select('envId',[['','请选择目标环境'],...options(envs)],'','required'),
      '下一步可一次选择多个工作区。'),'选择工作区',async v=>{closeDialog();pickWorkspace(v.envId);});
  }
  function assets(picking=false){
    const ds=data(),envs=arr(ds.environments);
    const current=matches(envs,envFilter);
    if(!current)envFilter='';
    const local=current?assetTab:assetView;
    const tabs=current?[['hosts','主机'],['workspaces','工作区绑定'],['sources','来源与导入'],['settings','环境设置']]:
      [['envs','环境列表'],['all','全部主机']];
    main.innerHTML=(current?'<p>'+action('back','返回环境列表')+'</p>':'')+
      head(current?current.name:'环境资产',(current?'':action('env','新增环境'))+action('import','导入资产')+action('bind','绑定工作区','de-primary'))+
      '<p class="de-note">'+(current?'当前操作范围：'+e(current.name):'查看环境、可用来源和已绑定的工作区。选择环境可以管理其中的主机。')+'</p>'+
      navTabs(tabs,local)+'<section class="de-box de-assets-panel" data-content></section>';
    const panel=main.querySelector('[data-content]');
    main.querySelectorAll('[data-tab]').forEach(b=>b.onclick=()=>{if(current)assetTab=b.dataset.tab;else assetView=b.dataset.tab;assets();});
    on(main,'back',()=>{envFilter='';assetView='envs';assets();});
    on(main,'env',()=>environmentForm());on(main,'import',()=>openSourceImport(importUI,{envId:envFilter}));
    on(main,'bind',()=>pickWorkspace(envFilter));
    if(local==='envs'){
      panel.innerHTML='<div class="de-section-head"><h2>环境列表</h2><input type="search" data-env-search placeholder="搜索环境名称" aria-label="搜索环境名称"></div><div data-env-list></div>';
      const input=panel.querySelector('[data-env-search]'),part=panel.querySelector('[data-env-list]');input.value=envQuery;
      const fill=()=>{
        const counts=new Map();for(const host of arr(ds.hosts))counts.set(host.envId,(counts.get(host.envId)||0)+1);
        part.innerHTML=table(['环境名称','主机','可用来源插件','已绑定工作区','操作'],envs.filter(v=>v.name.includes(envQuery.trim())).map(env=>{
          const ws=ds.workspaceBindings?.[env.id]||[];
          return [link('open',env.id,env.name),e(counts.get(env.id)||0),e(arr(ds.providers).filter(p=>p.environmentIds.includes(env.id)).map(p=>p.name||p.id).join('、')||'—'),
            ws.length?e(ws.slice(0,2).map(w=>w.name).join('、'))+(ws.length>2?' '+link('workspaces',env.id,'共 '+ws.length+' 个'):''):
            (ds.workspaceAvailable?'尚未绑定':'宿主工作区未连接'),link('bind',env.id,'绑定工作区')];
        }),envs.length?'没有匹配的环境。':'暂无环境。请先新增环境。');
        rows(part,{open:id=>{envFilter=id;assetTab='hosts';query='';assets();},bind:pickWorkspace,workspaces:id=>{envFilter=id;assetTab='workspaces';assets();}});
      };
      fill();input.oninput=()=>{envQuery=input.value;fill();};return;
    }
    if(local==='workspaces'){environmentWorkspaces(panel,current,picking);return;}
    if(local==='settings'){
      panel.innerHTML=head('环境设置',action('env-edit','编辑环境名称')+action('env-delete','删除此环境','de-danger'));
      on(panel,'env-delete',()=>deleteAsset('environment',envFilter));on(panel,'env-edit',()=>environmentForm(current));return;
    }
    if(local==='sources'){
      const targets=arr(ds.inventory?.targets).filter(t=>t.envId===envFilter);
      panel.innerHTML='<h2>来源与导入</h2><p>重新导入和清空仅作用于该来源在当前环境中的主机。</p>'+
        table(['来源','主机数','环境版本','接入状态','操作'],targets.map(t=>[e(t.sourceName),e(arr(ds.hosts).filter(h=>h.envId===envFilter&&h.source===t.source).length),e(t.version||'—'),
          e(!t.connected?'来源离线':!t.pull?'由来源插件推送':!t.mapped?'请到来源插件配置采集范围':'支持重新导入'),
          '<div class="de-row-actions">'+(t.connected&&t.pull&&t.mapped?link('pull',t.source,'重新导入'):'')+link('history',t.source,'导入记录')+link('clear',t.source,'清空本来源')+'</div>']),
          '暂无获准写入此环境的来源。可在“管理 → 插件接入”配置。');
      rows(panel,{pull:source=>openSourceImport(importUI,{source,envId:envFilter}),clear:source=>openSourceImport(importUI,{source,envId:envFilter,mode:'clear'}),
        history:async source=>{
          const envId=envFilter,list=await api('import.history',{source,envId});
          if(!panel.isConnected)return;
          const status={preview:'待确认',committed:'已提交',failed:'失败',expired:'预览已过期',collecting:'正在采集',interrupted:'采集中断',cancelled:'已取消'};
          const body=dialog('导入记录 · '+current.name,table(['请求编号','状态','结果','操作'],list.map(r=>[e(r.requestId),e(status[r.status]||r.status),
            e(r.message||(r.version!=null?'环境版本 '+r.version:'—')),link('inspect',r.requestId,'查看或恢复')]),'此来源在该环境暂无逐环境导入记录。'),true);
          rows(body,{inspect:resume=>openSourceImport(importUI,{source,envId,resume})});
        }});return;
    }
    panel.innerHTML='<div class="de-section-head"><h2>'+e(current?'环境主机':'全部主机')+'</h2>'+action('host','新增主机','de-primary')+'</div>'+
      '<div class="de-filter"><input data-search type="search" placeholder="搜索主机、地址或环境" aria-label="搜索主机" value="'+e(query)+'"></div><div data-table></div>'+
      '<details class="de-asset-tools"><summary>资产工具（文件清单、全局指纹策略）</summary><div class="de-actions">'+action('in','从文件导入')+
      action('out','导出资产文件')+action('first-use-trust','全局首次指纹：'+(ds.firstUseTrust?'自动信任':'人工核验'))+'</div></details>';
    const fill=()=>{
      const list=arr(ds.hosts).filter(h=>(!envFilter||h.envId===envFilter)&&(h.name+' '+h.address+' '+label(envs,h.envId)).toLowerCase().includes(query.trim().toLowerCase()));
      const part=main.querySelector('[data-table]');
      part.innerHTML=table(['主机','地址','环境','类型','登录状态','操作'],list.map(h=>{
        const ready=arr(h.identities).some(i=>i.authMode==='hostPassword'||(i.credentialId&&matches(arr(ds.credentials),i.credentialId)));
        const state=ready?(h.hostKey?'可连接':ds.firstUseTrust?'AI 首次连接自动信任':'首次登录待确认指纹'):'待配置登录账号或凭据';
        return ['<strong>'+e(h.name)+'</strong><small>'+e(!h.source||h.source==='manual'?'手动维护':label(ds.providers,h.source))+'</small>','<code>'+e(h.address)+':'+e(h.port)+'</code>',e(label(envs,h.envId)),h.kind==='physical'?'物理机':'虚拟机',state,'<div class="de-row-actions">'+(ready?link('login',h.id,'登录'):'')+link('edit',h.id,h.source&&h.source!=='manual'?'登录设置':'编辑')+link('trust',h.id,'核对指纹')+link('access',h.id,'节点授权')+'<button type="button" class="de-link de-destructive" data-row-action="delete" data-key="'+e(h.id)+'">删除</button></div>'];
      }),ds.hosts?.length?'没有匹配的主机。':'尚无主机。新建环境并添加主机，或导入已有清单。');
      rows(part,{edit:id=>hostForm(host(id)),login:id=>go('terminal',{initialHostId:id}),trust:id=>trust(host(id)),access:accessHost,delete:id=>deleteAsset('host',id)});
    };
    fill();main.querySelector('[data-search]').oninput=ev=>{query=ev.target.value;fill();};
    on(main,'first-use-trust',()=>{
      const enabled=!ds.firstUseTrust;
      confirm('首次连接指纹策略',enabled?'允许 AI 会话访问已登记节点时，自动记录尚未保存的首次服务器指纹。不额外弹出指纹确认；原节点授权仍生效。首次密钥没有独立验证，建议仅在可信网络中使用。后续指纹不一致必须人工核验。':'恢复首次指纹人工核验。已经保存的指纹不变，后续仍严格核对。',enabled?'启用首次自动信任':'恢复人工核验',async()=>{
        await api('host.key.firstUse',{enabled});await saved('首次指纹策略已保存');
      });
    });
    on(main,'host',()=>hostForm());on(main,'in',inventoryIn);on(main,'out',inventoryOut);
  }
  function credentials(){
    main.innerHTML=head('共享登录凭据',action('new','新增共享凭据','de-primary'))+
      table(['名称','认证方式','版本','操作'],arr(data().credentials).map(c=>[e(c.name),c.type==='password'?'密码':'私钥',e(c.revision??'—'),link('edit',c.id,'更新凭据')]),'暂无共享凭据。每台主机也可在环境资产中单独设置账号密码。');
    on(main,'new',()=>credentialForm());rows(main,{edit:id=>credentialForm(matches(data().credentials,id))});
  }
  function shortcutsForm(item){
    bindForm(item?'编辑快捷命令':'新增快捷命令',
      field('名称',input('name',item?.name,'required'))+field('作用范围',select('scope',scopeOptions(),item?.scope||'global'))+
      field('命令',input('command',item?.command,'required spellcheck="false" class="de-mono"'),'快捷命令仍须满足目标主机的命令策略。'),
      '保存',async v=>{await api('shortcut.put',{shortcut:{...(item?{id:item.id}:{}),name:v.name.trim(),command:v.command.trim(),scope:v.scope}});await saved('快捷命令已保存');});
  }
  function commands(){
    const ds=data(),scopes=scopeOptions();if(!scopes.some(([id])=>id===policyScope))policyScope='global';
    main.innerHTML=head('命令与策略',commandTab==='quick'?action('new','新增快捷命令','de-primary'):'')+
      navTabs([['quick','快捷命令'],['policy','命令策略']],commandTab)+'<section data-command></section>';
    main.querySelectorAll('[data-tab]').forEach(b=>b.onclick=()=>{commandTab=b.dataset.tab;commands();});
    const panel=main.querySelector('[data-command]');
    if(commandTab==='quick'){
      panel.innerHTML=table(['名称','命令','作用范围','操作'],arr(ds.shortcuts).map(s=>[e(s.name),'<code>'+e(s.command)+'</code>',e(scopes.find(x=>x[0]===s.scope)?.[1]||s.scope),link('edit',s.id,'编辑')]),'暂无快捷命令。');
      on(main,'new',()=>shortcutsForm());rows(main,{edit:id=>shortcutsForm(matches(ds.shortcuts,id))});return;
    }
    const rule=ds.policies?.[policyScope]||{};
    panel.innerHTML='<form class="de-box">'+field('作用范围',select('scope',scopes,policyScope))+
      '<div class="de-grid">'+field('黑名单（每行一条）',textarea('deny',arr(rule.deny).join('\n'),'class="de-mono" rows="5"'))+
      field('白名单（每行一条）',textarea('allow',arr(rule.allow).join('\n'),'class="de-mono" rows="5"'))+'</div>'+
      '<label><input type="checkbox" name="allowEnabled" '+(rule.allowEnabled?'checked':'')+'> 启用此范围的白名单</label>'+
      field('强制人工审批规则（每行一条）',textarea('requireApproval',arr(rule.requireApproval).join('\n'),'class="de-mono" rows="5"'),'规则叠加，匹配任一范围或无法静态核对时要求人工审批，不会解除命令访问限制。填写大写 ALL 表示任意命令都要求人工审批。')+
      (policyScope==='global'?'<label><input type="checkbox" name="forceAllApproval" '+(rule.forceAllApproval?'checked':'')+'> 全量命令人工审批</label><br><label><input type="checkbox" name="aiReviewEnabled" '+(rule.aiReviewEnabled?'checked':'')+'> 启用独立 AI 风险评估（跟随当前会话模型）</label><p class="de-note">模型评估不授予新的执行权限；仅已获准的免审范围可直接执行。免审批规则文件写入 ALL 时，评估覆盖全部命令，即全量 AI 审批。风险不明时交由人工确认。</p>':'')+
      '<p class="de-note">命中任一范围的黑名单即拦截，填写大写 ALL 表示拦截任意命令。已启用且非空的白名单须逐层满足，填写大写 ALL 表示允许任意命令。白名单留空时，仅过滤黑名单。</p>'+
      '<div class="de-form-foot"><button type="submit" class="de-btn de-primary">保存策略</button></div></form>';
    const config=ds.approvalExemptions;
    if(config){
      const configStatus={active:'已生效',empty:'无可用免审规则',missing:'文件缺失，配置免审已停用',invalid:'配置无效，配置免审已停用'};
      const box=document.createElement('section');
      box.className='de-box';
      box.innerHTML='<h3>免审批规则文件</h3><p><code data-path style="overflow-wrap:anywhere"></code></p>'+
        '<p role="status"></p><p class="de-note">在宿主机编辑此文件。保存后下一次调用即使用新配置。获准使用此文件的对话可免审执行匹配的命令。写入 ALL 即进入免审黑名单模式，可用 !/绝对路径（含通配符）排除不支持免审的命令；被排除命令仅首次需人工确认，审批时可选「本会话允许此命令」以在同会话复用结论。黑白名单和强制人工审批规则始终生效。</p>'+
        action('refresh-exemptions','刷新状态');
      const showStatus=info=>{
        box.querySelector('[data-path]').textContent=info.path;
        box.querySelector('[role=status]').textContent=(configStatus[info.status]||'状态未知')+(info.detail?' · '+info.detail:'')+
          (info.all?(info.openAll?' · 含 ALL：全部命令免审（含无法静态核对的行）':' · 含 ALL：仅可静态核对的命令免审'):'');
      };
      showStatus(config);panel.append(box);
      on(box,'refresh-exemptions',async()=>{showStatus((await api('snapshot',{})).approvalExemptions);});
    }
    const form=panel.querySelector('form');form.elements.scope.onchange=()=>{policyScope=form.elements.scope.value;commands();};
    if(arr(ds.hosts).length) {
      const checker=document.createElement('details');
      checker.className='de-box';
      checker.innerHTML='<summary>检查一条命令</summary><form>'+field('目标主机',select('host',ds.hosts.map(h=>[h.id,h.name||h.address||h.id]),policyScope.startsWith('host:')?policyScope.slice(5):''))+
        field('完整命令',input('command','','required maxlength="2048" spellcheck="false" placeholder="ls -la /tmp"'))+
        '<button type="submit" class="de-btn">检查已保存策略</button><p role="status"></p></form>';
      panel.append(checker);
      const check=checker.querySelector('form'),message=check.querySelector('[role=status]');
      check.onsubmit=async event=>{
        event.preventDefault();
        const request={hostId:check.elements.host.value,command:check.elements.command.value};
        check.querySelector('button').disabled=true;
        try {
          const result=await api('policy.check',request);
          const label=result.allowed?'命令策略允许':'命令策略拦截';
          message.textContent=label+(result.reason?'。'+result.reason:'')+(result.approval?.required?'；'+result.approval.reason:'');
        } catch(error){message.textContent=error?.message||String(error);}
        finally {check.querySelector('button').disabled=false;}
      };
    }
    form.onsubmit=async ev=>{ev.preventDefault();const b=form.querySelector('[type=submit]');b.disabled=true;try{await api('policy.set',{scope:policyScope,rule:{deny:lines(form.elements.deny.value),allow:lines(form.elements.allow.value),allowEnabled:form.elements.allowEnabled.checked,requireApproval:lines(form.elements.requireApproval.value),...(policyScope==='global'?{forceAllApproval:form.elements.forceAllApproval.checked,aiReviewEnabled:form.elements.aiReviewEnabled.checked}:{})}});await refresh();feedback('策略已保存');}catch(ex){report(ex);}finally{b.disabled=false;}};
  }
  function accessHost(id) {
    const ds=data(),h=host(id);if(!h)throw Error('主机已不存在');
    const mode=ds.nodeModes?.[id]||ds.modes?.[id]||'ask', grants=arr(ds.grants).filter(g=>g.hostId===id),except=arr(ds.exceptions).filter(g=>g.hostId===id),pending=arr(ds.pending).filter(r=>r.hostId===id);
    const online=g=>arr(ds.connections).some(c=>c.hostId===id&&(c.chatId||c.chat)===(g.chatId||g.chat)&&c.identityId===g.identityId&&c.state!=='closed'&&c.online!==false);
    const scopeList=(items,key)=>items.map((g,i)=>{
      const hasScope=key!=='restore' && g.taskScope?.kind==='configured-commands';
      const remembered=key!=='restore' ? Number(g.approvedCommands||0) : 0;
      const scope=hasScope?'按配置免审'+(g.taskScope.includeRoot?'（含管理员）':''):'仅节点接入';
      const meta=[scope,remembered?'已记 '+remembered+' 条命令':'',online(g)?'已连接':'未连接'].filter(Boolean).join(' · ');
      return '<li><div><strong>'+e(chatName(g))+'</strong><small>'+e(g.user||g.identityId)+' · '+
        (key==='restore'?'已撤销':meta)+'</small></div><div class="de-row-actions">'+
        (hasScope?link('revokeScope',i,'撤销配置免审'):'')+
        (remembered?link('revokeCommands',i,'撤销已记命令'):'')+
        (key==='restore'&&mode==='deny'?'':link(key,i,key==='restore'?'恢复节点接入':'撤销节点接入'))+'</div></li>';
    }).join('');
    const body=dialog('节点授权','<p class="de-node-top"><strong>'+e(h.name)+'</strong> · '+e(label(ds.environments,h.envId))+' · '+e(h.address)+'</p>'+
      '<h3>对话访问方式</h3><div class="de-rule">'+Object.entries(modes).map(([k,t])=>'<label class="de-mode"><input type="radio" name="mode" value="'+k+'"'+(mode===k?' checked':'')+'><span><strong>'+t+'</strong><small>'+modesInfo[k]+'</small></span></label>').join('')+'</div>'+
      '<div data-change hidden><p data-impact></p>'+action('save','确认更改','de-primary')+'</div><hr class="de-sep">'+
      '<h3>已授权会话 · '+new Set(grants.map(g=>g.chatId||g.chat)).size+'</h3>'+(grants.length?'<ul class="de-list">'+scopeList(grants,'revoke')+'</ul>':'<p>暂无已授权会话。</p>')+
      (pending.length?'<h3>待处理申请</h3><ul class="de-list">'+pending.map(r=>'<li><div><strong>'+e(chatName(r))+'</strong><small>'+e(r.user||r.identityId)+'</small></div>'+link('decide',r.id,'处理')+'</li>').join('')+'</ul>':'')+
      (except.length?'<h3>已撤销</h3><ul class="de-list">'+scopeList(except,'restore')+'</ul>':''));
    const chosen=()=>body.querySelector('[name=mode]:checked').value;
    body.querySelectorAll('[name=mode]').forEach(r=>r.onchange=()=>{
      body.querySelector('[data-change]').hidden=chosen()===mode;
      const copy={all:'确认后，符合条件的现有及未来对话可自动使用此节点的默认账号。',deny:'确认后，该节点待处理申请失效，受管连接立即断开。',ask:'恢复逐会话授权。仅通过“全部授权”获得访问资格的会话，下次访问需要重新申请。'};
      body.querySelector('[data-impact]').textContent=copy[chosen()];
    });
    on(body,'save',async()=>{const selected=chosen();await api('access.mode',{hostId:id,mode:selected});await refresh();accessHost(id);feedback('节点访问方式已更新');});
    const grantChange=(method,row)=>{
      if(!row)throw Error('该授权已发生变化，请重新打开节点授权');
      const caption={restore:'恢复节点接入',revoke:'撤销节点接入',revokeScope:'撤销配置免审',revokeCommands:'撤销已记命令'}[method];
      const impact={restore:'该对话将重新获得此账号的接入权限。',revoke:'撤销此账号的接入、免审与已记命令授权，并断开连接。',
        revokeScope:'撤销该对话在此账号上的免审授权。节点接入许可继续有效。',
        revokeCommands:'撤销该对话在此账号上记住的单命令复用审批，后续再次执行需重新确认。'}[method];
      confirm(caption,chatName(row)+' · '+(row.user||row.identityId)+'@'+h.name+'。'+impact,caption,async()=>{
        await api('access.'+method,targetBody(row));await refresh();accessHost(id);feedback('授权已更新');
      });
    };
    rows(body,{revoke:n=>grantChange('revoke',grants[Number(n)]),revokeScope:n=>grantChange('revokeScope',grants[Number(n)]),
      revokeCommands:n=>grantChange('revokeCommands',grants[Number(n)]),
      restore:n=>grantChange('restore',except[Number(n)]),decide:key=>requestForm(arr(ds.pending).find(r=>r.id===key))});
  }
  function showRequestAction(row){
    const value=row.action;
    if(typeof value==='string')return value;
    if(value?.command)return value.command;
    if(row.command)return row.command;
    return value?.kind==='connect'?'接入节点':[value?.kind,value?.path].filter(Boolean).join(' ')||'接入节点';
  }
  function requestForm(req) {
    if(!req){feedback('这项请求已处理或失效');return;}
    const h=host(req.hostId), a=req.action||{};
    const switching=a.kind==='elevate'||a.kind==='switch_root';
    const plan=a.kind==='command_plan',input=a.kind==='terminal_reply',once=a.kind==='run'||switching||input;
    const canRemember=a.kind==='run' && (req.allowSessionRemember===true || a.allowSessionRemember===true);
    const proposal=req.scopeOffer||a.scopeOffer;
    const offer=proposal?.kind==='configured-commands'?proposal:null;
    const needsRoot=switching || (a.expectedUser==='root' && req.user!=='root');
    const rootOption=!!(offer?.rootRevision && offer.rootCommand);
    const details=[['当前对话',chatName(req)],['环境',label(data().environments,h?.envId)],['目标节点',(h?.name||req.hostId)+' · '+(h?.address||'')],['登录账号',req.user||req.identityId]];
    if(a.approvalReason)details.push(['强制审批原因',a.approvalReason]);
    if(a.riskReview)details.push(['AI 风险评估',({low:'低风险',high:'存在风险',unknown:'无法确定'}[a.riskReview.level]||'无法确定')+' · '+a.riskReview.reason]);
    if(req.startupNotice)details.push(['管理员切换',req.startupNotice]);
    if(a.kind==='connect' && req.grantAccounts)details.push(['可接入账号',req.grantAccounts.join('、')||'账号已变更，请重新申请']);
    if(plan)details.push(['执行账号',a.expectedUser]);
    if(once)details.push(['当前账号',a.expectedUser||req.user||req.identityId],[switching?'切换目标':'执行账号',switching?'root':a.expectedUser||req.user||req.identityId]);
    if(input)details.push(['当前提示',a.prompt],['拟发送',a.replyLabel]);
    if(offer)details.push(['免审规则文件',offer.configFile]);
    if(offer?.allCommands)details.push(['免审范围',offer.openAll?'含 ALL：全部命令与应答（未排除项）':'含 ALL：仅可静态核对的命令']);
    if(a.switchCommand)details.push(['先执行的切换命令',a.switchCommand]);
    if(req.expiresAt)details.push(['请求有效至',dateText(req.expiresAt)]);
    const scopeHint=offer?.openAll?'当前文件包含不限参数的 ALL，覆盖全部未排除命令与应答。':offer?.allCommands?'当前文件包含 ALL，仅覆盖可静态核对的命令。':'';
    const body=dialog(input?'向当前程序发送这次应答？':plan?'允许此命令组？':once?'允许在共享终端执行？':'允许对话接入节点？','<dl class="de-kv">'+details.map(([t,v])=>'<dt>'+e(t)+'</dt><dd>'+e(v)+'</dd>').join('')+'</dl>'+
      (plan?'<ol aria-label="待授权的命令">'+arr(a.commands).map(command=>'<li><pre class="de-exact-command">'+e(command)+'</pre></li>').join('')+'</ol><p>批准后 5 分钟内，本对话可在此终端按顺序各执行一次。</p>':'')+
      (once?'<pre class="de-exact-command">'+e(showRequestAction(req))+'</pre>':'')+
      (rootOption?'<label class="de-mode"><input name="includeRoot" type="checkbox"><span>允许切换到管理员，并以该身份使用免审规则（'+e(offer.rootCommand)+'）</span></label>':'')+
      (offer?'<p>按配置授权后，本对话中匹配文件规则的命令免逐条审批。'+scopeHint+'黑白名单和强制审批规则仍生效，可在「命令与策略 → 命令策略」核对文件位置。</p>':canRemember?'<p>选择「本会话允许此命令」后，本对话在同一账号下再次执行完全相同的命令可直接复用此次审批结论。</p>':a.kind==='connect'?'<p>本次授权允许该对话连接并请求执行命令。</p>':'')+
      '<div class="de-form-foot">'+action('later','稍后处理')+action('no','拒绝')+
      action('yes',input?'发送本次应答':plan?'允许此命令组':switching?'仅允许本次切换':once?'仅允许本次执行':offer?'仅允许接入节点':'允许此对话接入',(offer||canRemember)?'':'de-primary')+
      (canRemember?action('remember','本会话允许此命令',offer?'':'de-primary'):'')+
      (offer?action('scope','按配置免审','de-primary'):'')+'</div>');
    on(body,'later',closeDialog);
    const rootBox=body.querySelector('[name=includeRoot]'),scopeButton=body.querySelector('[data-action=scope]');
    const updateScope=()=>{
      if(!scopeButton)return;
      scopeButton.disabled=needsRoot&&!rootBox?.checked;
      scopeButton.textContent=(a.kind==='connect'?'允许接入并按配置免审':'按配置免审')+(rootBox?.checked?'（含管理员）':'');
    };
    if(rootBox)rootBox.onchange=updateScope;
    updateScope();
    const decide=async (allow,{scope=false,rememberCommand=false}={})=>{
      if(plan&&allow&&arr(a.commands).length<2)throw Error('命令组不完整，请刷新页面。');
      const includeRoot=!!rootBox?.checked;
      const buttons=Array.from(body.querySelectorAll('button'));buttons.forEach(b=>b.disabled=true);
      if(rootBox)rootBox.disabled=true;
      try{
        const decision=await api('access.decide',{id:req.id,allow,...(plan&&allow?{reviewedPlan:true}:{}),...(scope?{scope:offer.kind,includeRoot}:{}),...(rememberCommand?{rememberCommand:true}:{})});
        if(decision.status!==(allow?'approved':'rejected'))throw Error('这项请求已处理或失效，请刷新查看。');
        await saved(scope?'已授权本对话按配置免审':rememberCommand?'已允许并记住本会话复用此命令':allow?(plan?'已允许此命令组':once?'已允许本次操作':'已允许对话接入'):'已拒绝此次请求');
      }
      catch(ex){buttons.forEach(b=>b.disabled=false);if(rootBox)rootBox.disabled=false;updateScope();throw ex;}
    };
    on(body,'yes',()=>decide(true));on(body,'no',()=>decide(false));
    if(canRemember)on(body,'remember',()=>decide(true,{rememberCommand:true}));
    if(scopeButton)on(body,'scope',()=>decide(true,{scope:true}));
  }
  function accessQueue(){
    const list=arr(data().pending);
    main.innerHTML=head('授权请求',action('refresh','刷新'))+table(['对话','节点与账号','申请操作','请求时间','操作'],list.map(r=>[
      e(chatName(r)),e(r.user||r.identityId)+'@'+e(host(r.hostId)?.name||r.hostId),'<code>'+e(showRequestAction(r))+'</code>',e(dateText(r.createdAt)),link('decide',r.id,'处理申请')]),'当前没有待处理的授权请求。');
    on(main,'refresh',refresh);rows(main,{decide:id=>requestForm(list.find(r=>r.id===id))});
  }
  function publish(row){
    bindForm('发布文件','<p>'+e(chatName(row))+' · '+e(row.user||row.identityId)+'@'+e(host(row.hostId)?.name||row.hostId)+'</p>'+
      field('本地文件','<input type="file" name="local" required accept=".txt,.log,.json,.csv">','上传到此对话专用的交换目录。支持文本、日志、结构化清单和逗号分隔表，最大 8 MiB（8 兆二进制字节）；仅可新建文件。'),
      '发布文件',async(v,form)=>{
        const file=form.elements.local.files?.[0];
        if(!file||file.size>8*1024*1024||!/[.](txt|log|json|csv)$/i.test(file.name))throw Error('请选择不超过 8 MiB 的 .txt、.log、.json 或 .csv 文件');
        await api('exchange.publish',{...targetBody(row),name:file.name,data:await readB64(file)});await saved('文件已发布到对话交换目录');
      });
  }
  function sessions(){
    const ds=data(),humans=arr(ds.terminals),connections=arr(ds.connections);
    main.innerHTML=head('会话管理',action('refresh','刷新'))+navTabs([['ai','对话连接'],['human','人工终端']],sessionTab)+'<section data-session-list></section>';
    main.querySelectorAll('[data-tab]').forEach(b=>b.onclick=()=>{sessionTab=b.dataset.tab;sessions();});
    const panel=main.querySelector('[data-session-list]');on(main,'refresh',refresh);
    if(sessionTab==='human'){
      panel.innerHTML=table(['主机','登录账号','当前账号','状态','建立时间','操作'],humans.filter(t=>!t.managedConnectionId&&!t.shared).map(t=>[
        e(host(t.hostId)?.name||t.hostName||t.hostId),e(t.user||t.identityId),e(t.effectiveUser||'待核验'),
        e(t.online===false||t.closed||t.state==='closed'?'已结束':t.state==='connecting'?'连接中':'已连接'),e(dateText(t.startedAt||t.createdAt)),
        (t.online===false||t.closed||t.state==='closed')?'—':'<div class="de-row-actions">'+link('attach',t.id,'打开')+link('end',t.id,'结束')+'</div>']), '暂无人工终端。');
      rows(panel,{attach:id=>go('terminal',{initialSessionId:id}),end:id=>confirm('结束人工终端','将关闭此远程终端，正在该终端中运行的交互程序可能退出。','结束终端',async()=>{await api('terminal.close',{id});await saved('人工终端已结束');})});
    }else{
      const sessions=connections;
      const stateName=c=>c.online===false||c.state==='closed'?'已断开':c.state==='connecting'?'连接中':c.awaitingInitialPrompt?'等待登录提示符':
        ({editing:'人工输入中',busy:'执行中',private:'认证中',starting:'正在初始化'}[c.terminalState]||'已连接');
      panel.innerHTML=table(['对话','目标','当前账号','状态','操作'],sessions.map((c,i)=>{
        const id=c.connectionId||c.id,connected=c.state!=='closed'&&c.state!=='connecting'&&c.online!==false;
        return [e(chatName(c)),e(c.user||c.identityId)+'@'+e(host(c.hostId)?.name||c.hostName||c.hostId),e(c.effectiveUser||'待核验'),e(stateName(c)),
          '<div class="de-row-actions">'+(connected?link('attach',id,'打开共享终端'):'')+link('node',i,'节点授权')+(connected?link('publish',i,'发布文件')+link('end',i,'断开'):'')+'</div>'];
      }), '暂无对话连接。');
      rows(panel,{attach:id=>go('terminal',{sharedConnection:id}),node:n=>accessHost(sessions[Number(n)].hostId),publish:n=>publish(sessions[Number(n)]),end:n=>{const c=sessions[Number(n)];
        confirm('断开对话连接',chatName(c)+' · '+(c.user||c.identityId)+'@'+(host(c.hostId)?.name||c.hostId)+'。该对话保留访问授权。','断开',async()=>{await api('connection.release',{...targetBody(c),id:c.id||c.connectionId});await saved('对话连接已断开');});}});
    }
  }
  function providerForm(source) {
    const ds=data(),envs=arr(ds.environments);
    if(!envs.length){const b=dialog('配置接入插件','<p>先创建允许该插件写入的环境。</p>'+action('go','创建环境'));on(b,'go',()=>{closeDialog();go('assets');});return;}
    const maps=Object.entries(source?.credentialMap||{});
    const discovered=arr(ds.inventory?.discovered).filter(p=>!arr(ds.providers).some(v=>v.id===p.id));
    const body=bindForm('配置接入插件',(source?'':field('显示名称',input('name','','maxlength="120" placeholder="默认使用来源标识"')))+field('来源插件标识',input('id',source?.id,'required spellcheck="false" autocomplete="off"'+(source?' readonly':'')),discovered.length?'从下方已连接的来源中选择，或填写稳定标识。':'来源插件接入时使用的稳定标识。')+(source||!discovered.length?'':field('已连接的来源',select('discovered',[['','请选择'],...options(discovered)],'')))+
      '<div class="de-fields-title">允许写入的环境</div><div class="de-actions">'+envs.map(h=>'<label><input type="checkbox" name="env" value="'+e(h.id)+'"'+(source?.environmentIds?.includes(h.id)?' checked':'')+'> '+e(h.name)+'</label>').join('')+'</div>'+
      '<div class="de-section-head"><h3>凭据引用映射</h3>'+action('row','添加映射')+'</div><div data-mapping></div>'+
      '<p class="de-note">接入插件提交外部引用，由管理员关联对应凭据。主机指纹、会话授权和命令策略由管理员维护。</p>','保存设置',async(v,form)=>{
        const environmentIds=new FormData(form).getAll('env').map(String);
        if(!environmentIds.length)throw Error('请选择至少一个环境');
        const entries=Array.from(form.querySelectorAll('[data-alias-row]')).map(el=>[el.querySelector('input').value.trim(),el.querySelector('select').value]);
        if(entries.some(([a,b])=>!a||!b)||new Set(entries.map(x=>x[0])).size!==entries.length)throw Error('每个映射需要唯一别名并选择有效凭据');
        await api('provider.configure',{provider:{id:v.id.trim(),...(!source && v.name.trim()?{name:v.name.trim()}:{}),environmentIds,credentialMap:Object.fromEntries(entries)},expectedVersion:source?.configVersion??null});await saved('插件接入范围已保存');
      });
    const list=body.querySelector('[data-mapping]');function add(a='',v=''){
      const row=document.createElement('div');row.className='de-list-row';row.dataset.aliasRow='';row.innerHTML='<div class="de-grid">'+field('外部引用',input('alias',a,'required'))+field('本地凭据',select('ref',[['','请选择'],...options(ds.credentials)],v,'required'))+'</div><button type="button" class="de-link">移除</button>';list.append(row);row.querySelector('button').onclick=()=>row.remove();
    }
    const picker=body.querySelector('[name=discovered]');
    if(picker)picker.onchange=()=>{const p=matches(discovered,picker.value);if(p){body.querySelector('[name=id]').value=p.id;body.querySelector('[name=name]').value=p.name||p.id;}};
    maps.forEach(([a,v])=>add(a,v));on(body,'row',()=>add());
  }
  function providers(){
    const ds=data(),list=arr(ds.providers);
    main.innerHTML=head('插件接入',action('new','配置来源','de-primary'))+
      table(['来源插件','允许的环境','凭据映射','旧协议最近修订','操作'],list.map(s=>[
        e(s.name||s.id)+(s.name&&s.name!==s.id?'<small>'+e(s.id)+'</small>':''),
        e(arr(s.environmentIds).map(k=>label(ds.environments,k)).join('、')),e(Object.keys(s.credentialMap||{}).length),e(s.revision??'—'),
        '<div class="de-row-actions">'+link('config',s.id,'配置')+link('rename',s.id,'改名')+link('remove',s.id,'删除')+'</div>'
      ]),'暂无已配置的资产来源。');
    on(main,'new',()=>providerForm());
    rows(main,{config:id=>providerForm(matches(list,id)),rename:id=>{
      const source=matches(list,id);
      bindForm('修改来源名称',field('显示名称',input('name',source.name||id,'required maxlength="120"'),'来源标识 '+id+' 用于绑定上游插件。'),'保存',async v=>{
        await api('provider.rename',{id,name:v.name,expectedVersion:source.configVersion});await saved('来源名称已更新');
      });
    },remove:id=>{
      const source=matches(list,id);
      confirm('删除来源插件接入','删除「'+(source.name||id)+'」后将停止接收其资产同步。已导入的主机将转为手动维护，保留环境、登录设置和会话授权。','删除接入',async()=>{
        await api('provider.delete',{id,expectedVersion:source.configVersion});await saved('来源接入已删除');
      });
    }});
  }
  function audit(){
    const list=arr(data().audit);
    const labels={'approval.requested':'发起授权申请','approval.approved':'批准申请','approval.denied':'拒绝申请','approval.rejected':'拒绝申请','approval.expired':'申请过期','approval.cancelled':'申请已取消','approval.consumed':'处理获准请求','grant.revoked':'撤销会话授权','grant.restored':'恢复会话授权','scope.granted':'授予配置免审权限','scope.revoked':'撤销配置免审权限','command-approval.granted':'授予单命令会话复用','command-approval.revoked':'撤销单命令会话复用','node.policy':'变更节点策略','node.changed':'节点配置变化','node.removed':'节点移除','session.closed':'会话结束'};
    const actors={system:'系统',user:'操作者',tool:'对话工具'};
    main.innerHTML=head('操作审计',action('refresh','刷新'))+table(['时间','操作者','操作','详情'],list.map(r=>{
      const d=r.details||{}, event=r.event||r.action;
      const info=[d.chatId&&chatName(d),d.hostId&&(host(d.hostId)?.name||d.hostId),d.user||d.identityId,d.effectiveUser&&('执行账号 '+d.effectiveUser),d.mode&&(modes[d.mode]||d.mode),d.command,d.path,d.scope,d.kind==='configured-commands'?'按配置免审':d.kind==='host-read'?'旧版主机排查':d.kind==='network-read'?'旧版网络排查':'',d.reusedApproval&&'复用本会话人工审批',d.wholeCommand&&(d.uncheckedCommand?'免审 ALL 整行（未静态核对）':'免审 ALL 整行'),d.includeRoot&&'含管理员',d.source&&(d.name||label(data().providers,d.source)),d.status||d.result,d.previousFingerprint&&('原指纹 '+d.previousFingerprint),d.fingerprint&&('指纹 '+d.fingerprint),event==='修改首次指纹信任策略'&&(d.enabled?'启用':'关闭'),d.level&&({low:'低风险',high:'存在风险',unknown:'无法确定'}[d.level]||d.level),d.reason].filter(Boolean);
      return [e(dateText(r.at||r.time)),e(actors[r.actor]||r.actor||'—'),e(labels[event]||event),e(info.join(' · ')||d.id||'—')];
    }),'暂无审计记录。');
    on(main,'refresh',refresh);
  }
  const pages={assets,credentials,commands,sessions,access:accessQueue,providers,audit};
  return {verifyHost:id=>trust(host(id)),reviewApproval:id=>requestForm(arr(data().pending).find(r=>r.id===id)),
    render(route){const render=pages[route];if(!render)throw Error('页面不存在');render();}};
}
