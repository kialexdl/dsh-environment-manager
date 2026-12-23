import {isIPv4,isIPv6} from 'node:net';
import {isVrpPort} from './vrp-policy.mjs';

// Project a small, useful subset of the configuration. Never try to enumerate
// every vendor spelling of a secret, or forward the rest of an unknown line.
const structural=[
  /^(?:#|return|quit|aaa|ipv6|portswitch|shutdown|undo (?:shutdown|portswitch|negotiation auto))$/i,
  /^(?:mtu|jumboframe enable|speed|bandwidth|eth-trunk|vlan|bridge-domain|vxlan vni|vni|access-vlan|port default vlan|port trunk pvid vlan|port hybrid pvid vlan) \d{1,9}$/i,
  /^(?:vlan batch|(?:undo )?port (?:trunk allow-pass|hybrid (?:un)?tagged) vlan) (?:all|\d{1,4}(?: (?:to )?\d{1,4})*)$/i,
  /^port link-type (?:access|trunk|hybrid|dot1q-tunnel)$/i,
  /^(?:mode (?:lacp-static|lacp-dynamic|manual load-balance)|lacp (?:priority \d{1,5}|timeout fast)|duplex (?:full|half)|negotiation auto)$/i,
  /^(?:stp|lldp|dhcp|ipv6|arp broadcast) (?:enable|disable)$/i,
  /^stp (?:mode (?:mstp|rstp|stp)|edged-port enable|root-protection|bpdu-protection|priority \d{1,5})$/i,
  /^(?:user-interface (?:vty|console) \d{1,3}(?: \d{1,3})?|authentication-mode aaa|protocol inbound (?:ssh|all|telnet))$/i,
  /^(?:bgp \d{1,10}(?:\.\d{1,5})?|(?:ospf|ospfv3|isis)(?: \d{1,5})?|(?:ipv4|ipv6)-family (?:unicast|vpnv4|vpnv6)|area (?:\d{1,10}|\d{1,3}(?:\.\d{1,3}){3}))$/i,
  /^(?:ospf (?:cost \d{1,5}|network-type (?:broadcast|p2p|p2mp|nbma))|isis (?:enable|cost) \d{1,6})$/i,
  /^(?:acl (?:number )?\d{1,5}|traffic-filter (?:inbound|outbound) acl \d{1,5}|rule \d{1,5} (?:deny|permit) (?:ip|tcp|udp|icmp))$/i,
  /^(?:encapsulation dot1q|dot1q termination vid|vrrp vrid \d{1,3} priority) \d{1,5}$/i
];
const mask4=s=>isIPv4(s) || (/^\d{1,2}$/.test(s) && Number(s)<=32);
function safeLine(s){
  if(structural.some(rule=>rule.test(s)))return true;
  const intf=/^(?:interface|trunkport) (.+)$/i.exec(s);
  if(intf)return isVrpPort(intf[1]);
  const ip=/^ip address (\S+) (\S+)(?: sub)?$/i.exec(s);
  if(ip)return isIPv4(ip[1]) && mask4(ip[2]);
  const v6=/^ipv6 address ([0-9a-f:]+)[/ ](\d{1,3})$/i.exec(s);
  if(v6)return isIPv6(v6[1]) && Number(v6[2])<=128;
  const route=/^ip route-static (\S+) (\S+) (\S+)(?: preference \d{1,3})?$/i.exec(s);
  if(route)return isIPv4(route[1]) && mask4(route[2]) && isIPv4(route[3]);
  const network=/^network (\S+) (\S+)$/i.exec(s);
  if(network)return isIPv4(network[1]) && mask4(network[2]);
  const endpoint=/^(?:router id|router-id|ospf \d{1,5} router-id|vrrp vrid \d{1,3} virtual-ip|dhcp relay server-ip|vxlan source) (\S+)$/i.exec(s);
  if(endpoint)return isIPv4(endpoint[1]);
  const peer=/^peer (\S+) (?:enable|as-number \d{1,10}(?:\.\d{1,5})?|ebgp-max-hop \d{1,3})$/i.exec(s);
  return !!peer && (isIPv4(peer[1]) || isIPv6(peer[1]));
}

// A command prompt inside a multiline banner or key is still data. Track
// framing even when the owner approved the original configuration text.
export class VrpConfigLines {
  metadata={rawConfiguration:true,redacted:false};
  block=null;
  line(text){
    this.trackBlock(text.trim());
    return text;
  }
  trackBlock(s){
    if(this.block){
      if(this.block.test(s))this.block=null;
    }else if(/^-----BEGIN [A-Z0-9 ]+-----/i.test(s)){
      this.block=/^-----END [A-Z0-9 ]+-----/i;
    }else if(/^public-key-code begin$/i.test(s)){
      this.block=/^public-key-code end$/i;
    }else if(/^header \S+ information /i.test(s)){
      const payload=s.replace(/^header \S+ information +/i,'');
      if(payload.length===1 || !payload.slice(1).includes(payload[0])){
        const delimiter=payload[0];
        this.block={test:value=>value.endsWith(delimiter)};
      }
    }else return false;
    return true;
  }
}

export class VrpConfigRedactor extends VrpConfigLines {
  metadata={redacted:true,redactedLines:0};
  get redactedLines(){return this.metadata.redactedLines;}
  line(text,clipped=false){
    const s=text.trim();
    if(!this.trackBlock(s) && !clipped){
      if(!s)return '';
      if(safeLine(s))return (text.startsWith(' ')?' ':'')+s;
    }
    this.metadata.redactedLines++;
    if(!this.block && !clipped && /^(?:error\s*[:：]|错误[:：])/i.test(s))return 'Error: [设备错误详情已脱敏]';
    if(!this.block && !clipped && /^warning\s*[:：]/i.test(s))return 'Warning: [设备警告详情已脱敏]';
    return '[已脱敏]';
  }
}
