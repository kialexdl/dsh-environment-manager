import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {VrpConfigRedactor} from '../lib/vrp-config.mjs';

test('the configuration projection keeps complete network statements only',()=>{
  const redactor=new VrpConfigRedactor();
  const allowed=['#','vlan 100','vlan batch 100 300 to 320','interface Eth-Trunk10','interface 25GE1/0/1',
    ' port link-type trunk',' port trunk allow-pass vlan 20 25 to 31',' ip address 192.0.2.1 255.255.255.0',
    ' ipv6 address 2001:db8::1/64',' undo shutdown','bgp 65000',' peer 192.0.2.10 as-number 65001',
    'ip route-static 0.0.0.0 0.0.0.0 192.0.2.1','ospf 1 router-id 192.0.2.1','return'];
  for(const line of allowed)assert.equal(redactor.line(line),line);
  assert.equal(redactor.redactedLines,0);
  const marker=randomUUID();
  for(const line of allowed)assert.equal(redactor.line(line+' '+marker).includes(marker),false);
  assert.equal(redactor.redactedLines,allowed.length);
});

test('unknown directives, raw wrapped material and credentials never reach the output',()=>{
  const redactor=new VrpConfigRedactor();
  const marker=randomUUID();
  const lines=['local-user '+marker+' password irreversible-cipher','snmp-agent community read cipher',
    'radius-server shared-key cipher','hwtacacs-server shared-key cipher','ntp-service authentication-keyid 1 md5',
    'peer 192.0.2.10 password cipher','ospf authentication-mode md5 1 cipher','ike peer','pre-shared-key',
    'client-secret','description','sysname','!','Error: unknown token','Warning:','%','new-vendor-feature',''];
  for(const prefix of lines)assert.equal(redactor.line(prefix+' '+marker).includes(marker),false);
  assert.equal(redactor.redactedLines,lines.length);
  for(const [start,end] of [['-----BEGIN PRIVATE KEY-----','-----END PRIVATE KEY-----'],
      ['public-key-code begin','public-key-code end'],['header shell information "','"']]){
    for(const line of [start,marker,'interface Vlanif100','vlan 10',end])assert.equal(redactor.line(line),'[已脱敏]');
    assert.equal(redactor.line('vlan 10'),'vlan 10');
  }
});
