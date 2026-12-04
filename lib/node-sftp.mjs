import {createHash, randomUUID} from 'node:crypto';
import {posix} from 'node:path';

const fileLimit = 8 * 1024 * 1024;
const chunkSize = 32 * 1024;
const exchangeName = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,110}\.(?:txt|log|json|csv)$/i;

function call(target, method, ...args) {
  return new Promise((resolve,reject) => {
    target[method](...args,(error,value) => error ? reject(error) : resolve(value));
  });
}

function pathParts(relative) {
  if (typeof relative!=='string' || relative.length>2048 || relative.startsWith('/') ||
      /[\\\x00-\x1f\x7f]/.test(relative)) throw new Error('请使用主目录内的相对路径');
  const parts=relative.split('/').filter(part => part && part!=='.');
  if (parts.includes('..')) throw new Error('无效的相对路径');
  return parts;
}

function kind(attrs) {
  if (!Number.isInteger(attrs?.mode)) throw new Error('服务器未报告文件类型');
  switch (attrs.mode & 0o170000) {
    case 0o040000: return 'directory';
    case 0o100000: return 'file';
    case 0o120000: return 'symlink';
    default: return 'other';
  }
}

function decodeFile(value) {
  if (typeof value!=='string' || value.length>4*Math.ceil(fileLimit/3))
    throw new Error('文件编码无效或超过 8 MiB');
  const data=Buffer.from(value,'base64');
  if (data.length>fileLimit || data.toString('base64')!==value)
    throw new Error('文件编码无效或超过 8 MiB');
  return data;
}

// One instance belongs to one authenticated connection, including its published-file manifest.
export class NodeSftpFiles {
  #client;
  #sftp;
  #home;
  #exchange;
  #published = new Map();
  #tail = Promise.resolve();
  #closed = false;

  constructor(client) { this.#client=client; }
  close() { this.#closed=true;this.#sftp?.end(); }

  run(action,payload,managed) {
    const operation=this.#tail.then(() => this.#perform(action,payload,managed));
    this.#tail=operation.catch(() => {});
    return operation;
  }

  async #start() {
    if(this.#closed)throw new Error('文件传输通道已关闭');
    if (this.#sftp) return;
    const sftp=await call(this.#client,'sftp').catch(() => {
      throw new Error('服务器未提供 SFTP 文件传输服务或 SSH 连接已关闭');
    });
    const discard=() => { if (this.#sftp===sftp) this.#sftp=null; };
    sftp.on('error',discard);
    sftp.once('close',discard);
    try {
      if(this.#closed)throw new Error('文件传输通道已关闭');
      const home=await call(sftp,'realpath','.');
      if(this.#closed)throw new Error('文件传输通道已关闭');
      if (typeof home!=='string' || !posix.isAbsolute(home)) throw new Error('无法核实服务器主目录');
      this.#home=posix.normalize(home);
      this.#sftp=sftp;
    } catch (error) { sftp.end(); throw error; }
  }

  async #lstat(path,allowMissing=false) {
    try { return await call(this.#sftp,'lstat',path); }
    catch (error) {
      if (allowMissing && (error.code===2 || error.code===10)) return null;
      throw error;
    }
  }

  async #path(relative,allowMissing=false) {
    const parts=pathParts(relative);
    let path=this.#home;
    for (const [i,part] of parts.entries()) {
      path=posix.join(path,part);
      const leaf=i===parts.length-1;
      const attrs=await this.#lstat(path,allowMissing && leaf);
      if (attrs) {
        const type=kind(attrs);
        if (type==='symlink' || (!leaf && type!=='directory')) throw new Error('路径中包含链接或无效目录');
      }
    }
    return path;
  }

  async #list(path) {
    if (kind(await this.#lstat(path))!=='directory') throw new Error('目标并非目录');
    const sftp=this.#sftp;
    const handle=await call(sftp,'opendir',path);
    const entries=[];
    try {
      while (true) {
        const batch=await call(sftp,'readdir',handle,{full:true}).catch(error=>{
          if (error.code===1) return null; // SFTP EOF from READDIR on an open handle.
          throw error;
        });
        if (!batch || !batch.length) break;
        for (const {filename,attrs} of batch) {
          if (filename==='.' || filename==='..') continue;
          if (entries.length>=4096) throw new Error('此目录超过 4096 个条目，请选择子目录');
          entries.push({name:filename,type:kind(attrs),size:attrs.size,mtime:attrs.mtime});
        }
      }
    } finally { await call(sftp,'close',handle); }
    return entries.sort((a,b)=>Number(b.type==='directory')-Number(a.type==='directory') || a.name.localeCompare(b.name));
  }

  async #read(path) {
    const checkFile=attrs=>{
      if (kind(attrs)!=='file' || !Number.isSafeInteger(attrs.size) || attrs.size<0 || attrs.size>fileLimit)
        throw new Error('只能下载 8 MiB 以内的普通文件');
    };
    checkFile(await this.#lstat(path));
    const sftp=this.#sftp, handle=await call(sftp,'open',path,'r');
    try {
      checkFile(await call(sftp,'fstat',handle));
      const chunks=[];
      let total=0;
      while (true) {
        const buf=Buffer.allocUnsafe(chunkSize);
        const n=await call(sftp,'read',handle,buf,0,buf.length,total);
        if (!n) break;
        if (!Number.isInteger(n) || n<0 || n>buf.length || total+n>fileLimit)
          throw new Error('文件超过 8 MiB 或读取长度无效');
        chunks.push(buf.subarray(0,n));
        total+=n;
      }
      return Buffer.concat(chunks,total);
    } finally { await call(sftp,'close',handle); }
  }

  async #write(path,data) {
    if (await this.#lstat(path,true)) throw new Error('目标文件已存在');
    const sftp=this.#sftp;
    const temp=posix.join(posix.dirname(path),'.dsh-'+randomUUID());
    const handle=await call(sftp,'open',temp,'wx',0o600);
    let committed=false;
    try {
      try {
        for (let offset=0;offset<data.length;offset+=chunkSize) {
          const size=Math.min(chunkSize,data.length-offset);
          await call(sftp,'write',handle,data,offset,size,offset);
        }
      } finally { await call(sftp,'close',handle); }
      // Protocol v3 RENAME refuses an existing destination. The OpenSSH rename extension overwrites it.
      await call(sftp,'rename',temp,path);
      committed=true;
    } finally {
      if (!committed) await call(sftp,'unlink',temp).catch(()=>{});
    }
  }

  async #createExchange() {
    if (this.#exchange) return;
    const sftp=this.#sftp;
    const base=await this.#path('dsh-exchange',true);
    if (!await this.#lstat(base,true)) {
      try { await call(sftp,'mkdir',base,{mode:0o700}); }
      catch (error) { if (!await this.#lstat(base,true)) throw error; }
    }
    const attrs=await this.#lstat(base);
    if (kind(attrs)!=='directory' || (attrs.mode & 0o022))
      throw new Error('远端 dsh-exchange 必须是私有且不可被其他账号写入的目录');
    const exchange='dsh-exchange/'+randomUUID();
    const dir=await this.#path(exchange,true);
    await call(sftp,'mkdir',dir,{mode:0o700});
    this.#exchange=exchange;
  }

  async #perform(action,payload,managed) {
    if (!['list','read','write'].includes(action)) throw new Error('当前通道不支持该文件操作');
    await this.#start();
    const name=payload?.path ?? '.';
    let relative=name;
    if (managed) {
      if (action==='list') {
        if (name!=='.' && name!=='') throw new Error('交换目录为单层');
        const entries=Array.from(this.#published,([name,item])=>({name,type:'file',size:item.size}));
        return {path:'.',entries:entries.sort((a,b)=>a.name.localeCompare(b.name))};
      }
      if (typeof name!=='string' || !exchangeName.test(name) || /[\r\n]/.test(name))
        throw new Error('交换文件仅支持字母数字文件名和 txt/log/json/csv');
      if (action==='read' && !this.#published.has(name)) throw new Error('文件尚未发布到本对话的交换目录');
      if (action==='write') await this.#createExchange();
      relative=this.#exchange+'/'+name;
    }
    const path=await this.#path(relative,action==='write');
    if (action==='list') return {path:posix.relative(this.#home,path)||'.',entries:await this.#list(path)};
    if (action==='read') {
      const data=await this.#read(path);
      if (managed && createHash('sha256').update(data).digest('hex')!==this.#published.get(name).hash)
        throw new Error('交换文件内容已改变，请重新发布');
      return {path:name,size:data.length,data:data.toString('base64')};
    }
    const data=decodeFile(payload?.data);
    await this.#write(path,data);
    if (managed) this.#published.set(name,{size:data.length,hash:createHash('sha256').update(data).digest('hex')});
    return {path:name,size:data.length};
  }
}
