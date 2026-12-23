import test from 'node:test';
import assert from 'node:assert/strict';
import {classifyVrp,vrpCommandPolicy} from '../lib/vrp-policy.mjs';

const src='192.0.2.1',dst='192.0.2.2';
const compile=(deny=[],allow=[])=>vrpCommandPolicy([{scope:'host',label:'交换机',
  rule:{deny,allow,allowEnabled:true}}]);

test('ping accepts ordered options and preserves instance names and interface spelling',()=>{
  for(const command of [
    'ping '+dst,'ping -a '+src+' '+dst,
    'ping -vpn-instance __LOCAL_OAM_VPN__ -a '+src+' -c 3 '+dst,
    'ping ip -a '+src+' -f -s 8972 -c 5 -t 2000 -m 500 '+dst,
    'ping -i Vlanif 101 -h 16 -tos 64 -q '+dst,
    'ping -i 25GE1/0/1 -a '+src+' -p ff -v '+dst,
    'ping -i Eth-Trunk 10.100 -dscp 46 -8021p 5 '+dst,
    'ping -s 9600 -t 60000 -m 60000 -c 1 -h 255 -tos 255 '+dst,
    'ping -d -n -r -ri -system-time '+dst,
    'ping -vpn-instance Prod_Blue-1 -i Vbdif100 '+dst,
    'ping ipv6 -vpn-instance Tenant_A -a 2001:db8::1 -c 3 2001:db8::2',
    'ping ipv6 -i Vlanif100 fe80::1'
  ]){
    const result=classifyVrp(command);
    assert.equal(result.allowed,true,command+' '+result.reason);
    assert.equal(result.category,'diagnostic');
    assert.equal(result.command,command);
    assert.match(result.reason,/默认免逐条审批/);
    assert.deepEqual(classifyVrp(result.command),result);
  }
  assert.equal(classifyVrp(' PING  -A '+src+'   -VPN-INSTANCE Prod_A  '+dst+' ').command,
    'ping -a '+src+' -vpn-instance Prod_A '+dst);
});

test('malformed and excessive probes fail locally without revealing arbitrary values',()=>{
  for(const command of ['ping','ping -a','ping -a '+src,'ping -a bad '+dst,'ping -a 192.0.2.300 '+dst,
    'ping -a '+src+' -A '+src+' '+dst,'ping -a -c 2 '+dst,'ping -vpn-instance '+dst,
    'ping -i '+dst,'ping -i GE '+dst,'ping -t -c 2 '+dst,'ping -s 65535 '+dst,
    'ping -s 9601 '+dst,'ping -c 6 '+dst,'ping -c 1 -c 2 '+dst,'ping -m -1 '+dst,
    'ping -c 0 '+dst,'ping -t 60001 '+dst,'ping -h 256 '+dst,'ping -tos 256 '+dst,
    'ping -dscp 64 '+dst,'ping -tos 10 -dscp 5 '+dst,'ping -8021p 8 '+dst,
    'ping -p nonhex '+dst,'ping -vpn-instance -a '+src+' '+dst,
    'ping -f -f '+dst,'ping -a 2001:db8::1 '+dst,'ping ipv6 -a '+src+' 2001:db8::2',
    'ping ipv6 fe80::1%eth0','ping ipv6 '+dst,'ping 192.0.2.256','ping ipv6 2001::1::2',
    'ping '+src+' '+dst,'ping '+dst+' -a '+src,'ping -a '+src+' '+dst+';reboot',
    'ping '+dst+' | count','ping '+dst+'\n','ping -a '+src+'\t'+dst,
    'ping -a '+src+' '+dst+' > x','ping -unknown NOT_A_VALUE '+dst,
    'ping -vpn-instance NOT_A_VALUE/file '+dst,'ping -vpn-instance "A B" '+dst,
    'ping -c 1 '+dst+'?','ping '+dst+'/24','ping host.example','ping -w 2000 '+dst]){
    const result=classifyVrp(command);
    assert.equal(result.allowed,false,command);
    assert.doesNotMatch(JSON.stringify(result),/NOT_A_VALUE/);
  }
  assert.match(classifyVrp('ping -a invalid '+dst).reason,/-a/);
  assert.match(classifyVrp('ping -c 10 '+dst).reason,/-c.*5/);
});

test('ping restrictions bind options and destination independently of extra options and order',()=>{
  const probe='ping ip -c 3 -vpn-instance Prod_A -a '+src+' -i Vlanif 100 '+dst;
  for(const rule of ['ping','ping ip','ping '+dst,'PING -a','ping -a '+src,'ping -a '+src+' '+dst,
    'ping -vpn-instance prod_a','ping -a '+src+' -c 3 '+dst,'ping -i Vlanif100','ping -c 3 '+dst]){
    const result=compile([rule])(probe);
    assert.equal(result.allowed,false,rule);
    assert.match(result.reason,/黑名单/);
  }
  for(const rule of ['ping '+src,'ping -a '+dst,'ping -i Vlanif101','ping -c 4','ping ipv6'])
    assert.equal(compile([rule])(probe).allowed,true,rule);
  const v6='ping ipv6 -a 2001:db8::1 -c 3 2001:db8::2';
  assert.equal(compile(['ping ip '+dst])('ping -a '+src+' '+dst).allowed,false);
  assert.equal(compile(['ping ip'])(v6).allowed,true);
  assert.equal(compile(['ping'])(v6).allowed,false);
  assert.equal(compile(['ping ipv6 2001:0db8:0:0:0:0:0:2'])(v6).allowed,false);
  assert.equal(compile(['ping ipv6 -a 2001:db8:0:0::1'])(v6).allowed,false);
  const allow=compile([],[probe]);
  assert.equal(allow(probe).allowed,true);
  for(const candidate of [probe.replace('Prod_A','prod_a'),probe.replace(' -c 3',''),probe.replace(src,dst)])
    assert.equal(allow(candidate).allowed,false,candidate);
  assert.equal(compile([],['display *'])(probe).allowed,false);
});

test('tracert parses source, instance, hops, per-hop count and timeout independently of ping',()=>{
  for(const command of [
    'tracert '+dst,'tracert -a '+src+' '+dst,
    'tracert -vpn-instance Prod_A -a '+src+' -f 2 -m 12 -q 2 -p 33434 -w 1500 '+dst,
    'tracert ip -i Vlanif 101 -m 64 -v -q 5 '+dst,
    'tracert ipv6 -a 2001:db8::1 -f 1 -m 20 -q 1 -w 2000 2001:db8::2',
    'tracert ipv6 -i Vlanif100 fe80::1'
  ]){
    const d=classifyVrp(command);
    assert.equal(d.allowed,true,command+' '+d.reason);
    assert.equal(d.command,command);
    assert.equal(d.category,'diagnostic');
    assert.match(d.reason,/默认免逐条审批/);
    assert.deepEqual(classifyVrp(d.command),d);
  }
  assert.equal(classifyVrp(' TRACERT  -A '+src+'  -VPN-INSTANCE Prod_A '+dst).command,
    'tracert -a '+src+' -vpn-instance Prod_A '+dst);
  for(const params of ['-a','-a bad','-a 2001:db8::1','-a '+src+' -A '+src,
      '-vpn-instance bad/name','-i 123','-c 3','-f','-m 0','-m 256','-f 21 -m 20','-m 20 -f 21',
      '-q 0','-q 6','-p ab','-p 0','-p 65536','-w -1','-w 60001','-q 1 -q 2','-x HIDDEN',
      'ipv6','ip ipv6','-v -v',src,'-a '+src+';reboot']){
    const bad=classifyVrp('tracert '+params+' '+dst);
    assert.equal(bad.allowed,false,params);
    assert.doesNotMatch(bad.reason,/HIDDEN/);
  }
  for(const extra of [' | count','\t','\n',' -a '+src,' > x','/24',' && reboot','?'])
    assert.equal(classifyVrp('tracert '+dst+extra).allowed,false,extra);
  assert.equal(classifyVrp('tracert -a '+src).allowed,false);
  assert.equal(classifyVrp('tracert ipv6 -a '+src+' 2001:db8::2').allowed,false);
});

test('restrictive diagnostic rules match only the intended command and exact allow lists remain narrow',()=>{
  const trace='tracert ip -q 2 -a '+src+' -vpn-instance Prod_A -m 12 '+dst;
  for(const rule of ['tracert','tracert *','tracert '+dst,'tracert -a','tracert -m 12 -q 2 '+dst,
    'TRACERT -VPN-INSTANCE prod_a','tracert -a '+src+' '+dst])
    assert.equal(compile([rule])(trace).allowed,false,rule);
  for(const rule of ['ping','ping '+dst,'ping -a '+src,'tracert '+src,'tracert -m 13','tracert ipv6'])
    assert.equal(compile([rule])(trace).allowed,true,rule);
  assert.equal(compile(['tracert'])('ping '+dst).allowed,true);
  assert.equal(compile(['tracert ipv6 2001:0db8:0:0:0:0:0:2'])('tracert ipv6 -q 1 2001:db8::2').allowed,false);
  const allow=compile([],[trace]);
  assert.equal(allow(trace).allowed,true);
  assert.equal(allow(trace.replace('Prod_A','prod_a')).allowed,false);
  assert.equal(allow(trace.replace('-q 2','-q 3')).allowed,false);
  assert.equal(compile([],['display *'])(trace).allowed,false);
});
