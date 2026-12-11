import { createHash } from 'node:crypto';
import { closeSync, constants, fstatSync, lstatSync, openSync, readFileSync, readSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { parseExemptions } from './task-scope.mjs';

const template = new URL('./approval-exemptions.sudoers', import.meta.url);
const filename = 'approval-exemptions.sudoers';
const maxBytes = 256 * 1024;

export class ExemptionsFile {
  constructor(directory, grants) {
    this.path = join(directory, filename);
    // Claim before creation: an interrupted initialization or later deletion
    // must never reactivate the template. A pre-provisioned owner file wins.
    if (grants.claimExemptionsInitialization()) {
      try {
        writeFileSync(this.path, readFileSync(template), {flag:'wx', mode:0o600});
      } catch (error) {
        if (error.code !== 'EEXIST') this.initialError = '首次生成配置失败，请在此路径放置配置文件。';
      }
    }
  }

  current() {
    let fd;
    try {
      if (!lstatSync(this.path).isFile()) throw new Error('配置路径必须是普通文件。');
      fd = openSync(this.path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
      const stat = fstatSync(fd);
      if (!stat.isFile() || stat.size > maxBytes) throw new Error('配置须为不超过 256 KiB 的普通文件。');
      const buffer = Buffer.alloc(stat.size + 1);
      let size = 0;
      while (size < buffer.length) {
        const count = readSync(fd, buffer, size, buffer.length - size, null);
        if (!count) break;
        size += count;
      }
      if (size !== stat.size) throw new Error('读取期间文件发生变化，请在保存完成后重试。');
      const bytes = buffer.subarray(0, size);
      const revision = createHash('sha256').update(bytes).digest('hex');
      if (this.cached?.revision === revision) return this.cached;
      const rules = parseExemptions(new TextDecoder('utf-8', {fatal:true}).decode(bytes));
      const status = rules.enabled ? 'active' : 'empty';
      this.initialError = undefined;
      this.cached = {rules, revision, info:{path:this.path, status, revision, all:rules.all, openAll:rules.openAll}};
      return this.cached;
    } catch (error) {
      this.cached = undefined;
      const missing = error.code === 'ENOENT';
      const detail = missing ? this.initialError ?? '配置文件不存在。' : '无法使用配置文件。' + error.message;
      return {info:{path:this.path, status:missing?'missing':'invalid', detail}};
    } finally {
      if (fd !== undefined) closeSync(fd);
    }
  }
}
