import { randomUUID } from 'node:crypto';

export function hostKeyError(code, message) {
  return Object.assign(new Error(message), {code});
}

// Bind a confirmation to the exact asset, endpoint and previously saved fingerprint.
export function trustBinding(host) {
  return host && JSON.stringify([host.id,host.envId,host.source,host.externalId,host.address,host.port,host.hostKey]);
}

/** Operator-only observations. An observation never opens a login or alters durable trust. */
export class HostKeyConfirmations {
  #tickets = new Map();

  constructor({getHost,probe,save,now=Date.now}) {
    this.getHost=getHost;
    this.probe=probe;
    this.save=save;
    this.now=now;
  }
  discard(hostId) {
    for (const [ticket,row] of this.#tickets) {
      if (row.hostId===hostId) this.#tickets.delete(ticket);
    }
  }
  clear() { this.#tickets.clear(); }
  check(ticket,row) {
    if (!row || this.#tickets.get(ticket)!==row || row.expires<=this.now() ||
        row.binding!==trustBinding(this.getHost(row.hostId))) {
      throw hostKeyError('HOST_KEY_CONFIRMATION_STALE','本次指纹确认已失效，请重新获取并核对指纹。');
    }
  }
  async inspect(hostId) {
    const host=this.getHost(hostId);
    if (!host) throw new Error('找不到待核验的主机');
    for (const [ticket,row] of this.#tickets) {
      if (row.expires<=this.now()) this.#tickets.delete(ticket);
    }
    if (this.#tickets.size>=256) this.#tickets.delete(this.#tickets.keys().next().value);
    const ticket=randomUUID();
    const row={hostId,binding:trustBinding(host),expires:this.now()+5*60_000,ready:false};
    this.#tickets.set(ticket,row);
    try {
      const {fingerprint,algorithm}=await this.probe({address:host.address,port:host.port});
      this.check(ticket,row);
      row.fingerprint=fingerprint;
      row.algorithm=algorithm;
      row.ready=true;
      const previousFingerprint=host.hostKey || '';
      const status=previousFingerprint===fingerprint?'matches':previousFingerprint?'changed':'new';
      if (status==='matches') this.#tickets.delete(ticket);
      return {hostId,hostName:host.name,address:host.address,port:host.port,algorithm,fingerprint,
        previousFingerprint,status,ticket:status==='matches'?null:ticket};
    } catch (error) {
      this.#tickets.delete(ticket);
      throw error;
    }
  }
  async confirm(hostId,ticket) {
    const row=this.#tickets.get(ticket);
    if (!row?.ready || row.hostId!==hostId) {
      throw hostKeyError('HOST_KEY_CONFIRMATION_STALE','请先重新获取并核对本节点的指纹。');
    }
    // Claim before awaiting the second handshake so a double-click cannot replay the decision.
    row.ready=false;
    try {
      this.check(ticket,row);
      const host=this.getHost(hostId);
      const observed=await this.probe({address:host.address,port:host.port});
      this.check(ticket,row);
      if (observed.fingerprint!==row.fingerprint || observed.algorithm!==row.algorithm) {
        throw hostKeyError('HOST_KEY_CONFIRMATION_STALE','确认期间服务器提供的密钥再次变化，已中止保存。请重新获取并核实。');
      }
      this.save(hostId,observed.fingerprint);
      return {hostId,fingerprint:observed.fingerprint,algorithm:observed.algorithm};
    } finally {
      this.#tickets.delete(ticket);
    }
  }
}
