#!/usr/bin/env node
import { homedir } from 'node:os';
import { resolve,join } from 'node:path';
import { EnvironmentService } from '../lib/service.mjs';
import { startConsole } from '../lib/console-server.mjs';

const argv=process.argv.slice(2);
if(argv.includes('--help')){console.log('node bin/console.mjs [--data-dir DIRECTORY] [--port 18623]');process.exit(0);}
const options={directory:join(homedir(),'.dsh-environment-manager','standalone'),port:18623};
for(let i=0;i<argv.length;i+=2){
  if(!argv[i+1])throw new Error('缺少启动参数值');
  if(argv[i]==='--data-dir')options.directory=resolve(argv[i+1]);
  else if(argv[i]==='--port')options.port=Number(argv[i+1]);
  else throw new Error('未知参数 '+argv[i]);
}
const service=new EnvironmentService(options);
try{
  const server=await startConsole({service,port:options.port});
  console.log('管理控制台 '+server.url+'\n本机口令文件 '+server.accessFile);
  let stopping=false;
  async function stop(){if(stopping)return;stopping=true;await server.close();await service.close();}
  process.once('SIGINT',stop);process.once('SIGTERM',stop);
}catch(err){await service.close();throw err;}
