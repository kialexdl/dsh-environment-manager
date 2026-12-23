import assert from 'node:assert/strict';

export function clientFor(service,target,chatId) {
  const context={chatId,consumeUserCommand:()=>true,approve:()=>true};
  return (op,args={})=>service.ai(context,op,{...target,...args});
}

export async function reconnect(call,session,user) {
  const fresh=await call('connect');
  assert.equal(fresh.session.connectionState,'reused');
  assert.equal(fresh.session.connectionId,session.connectionId);
  assert.equal(fresh.session.loginUser,session.loginUser);
  assert.equal(fresh.session.effectiveUser,user);
  assert.equal(fresh.loginUser,session.loginUser);
  assert.equal(fresh.user,user);
  assert.equal(fresh.result.effectiveUser,user);
  assert.equal(fresh.result.loginUser,session.loginUser);
  assert.equal(fresh.result.user,user);
  assert.equal(fresh.result.alreadyConnected,true);
  return fresh;
}

// No Vim dependency in the disposable guest. Exercise a real raw-mode reader,
// a canonical line prompt and a foreground signal handler on the same Bash.
const programs={
  menu:{
    source:'import os,tty,termios; a=termios.tcgetattr(0); tty.setraw(0); print("MENU",flush=True); key=os.read(0,1); termios.tcsetattr(0,termios.TCSANOW,a); print("choice="+key.hex())',
    wait:'MENU',answer:{inputs:[{text:'j'}]},pattern:/choice=6a/,code:0
  },
  line:{
    source:'print("answer="+input("Value: "))',
    wait:'Value: ',answer:{text:'17',enter:true},pattern:/answer=17/,code:0
  },
  interrupt:{
    source:'import signal,sys; signal.signal(signal.SIGINT,lambda *_: sys.exit(17)); print("WAIT",flush=True); signal.pause()',
    wait:'WAIT',answer:{inputs:[{key:'Ctrl+C'}]},code:17
  }
};

export async function foreground(call,session,user,mode,kind) {
  const program=programs[kind];
  const command="/usr/bin/python3 -c '"+program.source+"'";
  const started=await call('run',{command,mode,timeout:6,expect_end_str:program.wait});
  assert.equal(started.session.connectionId,session.connectionId);
  assert.equal(started.session.effectiveUser,user);
  const task=started.result;
  assert.equal(task.status,'running',task.message);
  assert.equal(task.mode,mode);
  assert.ok(task.output.includes(program.wait));
  assert.match(task.nextStep,/env_interact|env_terminal_state/);
  const busy=await reconnect(call,session,user);
  assert.equal(busy.session.terminalState,'busy');
  assert.equal(busy.result.status,'busy');
  const {session:current,result:state}=await call('terminal_state',{runId:task.runId});
  assert.equal(current.effectiveUser,user);
  assert.equal(state.runId,task.runId);
  assert.equal(state.status,'running');
  if(kind==='line')assert.equal(state.canInput,true,state.inputUnavailableReason);
  else assert.equal(state.canKeyboard,true,state.keyboardUnavailableReason);
  assert.ok(state.inputToken);
  assert.match(state.nextStep,/env_interact/);
  assert.match(state.nextStep,kind==='line'?/text 和 enter=true/:state.interruptOnly?/Ctrl\+C/:/inputs/);
  assert.ok(!state.nextStep.includes(state.inputToken));
  const input={runId:task.runId,inputToken:state.inputToken,...program.answer,timeout:6};
  const done=await call('interact',input);
  assert.equal(done.result.status,'completed',done.result.message);
  assert.equal(done.result.exitCode,program.code);
  if(program.pattern)assert.match(done.result.output,program.pattern);
  await assert.rejects(call('interact',input));
  assert.equal((await reconnect(call,session,user)).session.terminalState,'ready');
}

// This scenario runs only in the opt-in disposable OpenSSH guest.
export async function threeAccounts(service,target) {
  const call=clientFor(service,target,'qa-three-accounts');
  const {session}=await call('connect');
  assert.equal(session.loginUser,'dshfixture');
  assert.equal(session.effectiveUser,'dshfixture');
  const root=await call('switch_root');
  assert.equal(root.session.effectiveUser,'root');
  await reconnect(call,session,'root');
  await foreground(call,session,'root','native','menu');
  const changed=await call('run',{command:'cd /tmp && su -s /bin/bash daemon',timeout:10});
  assert.equal(changed.result.shellReady,true,changed.result.message);
  await reconnect(call,session,'daemon');
  assert.equal((await call('run',{command:'id -un'})).result.stdout.trim(),'daemon');
  for(const mode of ['native','isolated']){
    await foreground(call,session,'daemon',mode,'menu');
    await foreground(call,session,'daemon',mode,'interrupt');
  }
  await foreground(call,session,'daemon','isolated','line');
  for(const user of ['root','dshfixture']){
    assert.equal((await call('run',{command:'exit',timeout:6})).result.status,'completed');
    await reconnect(call,session,user);
    assert.equal((await call('run',{command:'id -un'})).result.stdout.trim(),user);
  }
}
