// Provider-side bootstrap. Cordis owns both named services and their lifetimes.
export function inventoryServiceName(source){
  if(typeof source!=='string'||!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(source)||['manual','__proto__','constructor','prototype'].includes(source))
    throw Error('来源标识无效');
  return 'environmentInventorySource_'+Buffer.from(source,'utf8').toString('hex');
}
export function registerInventorySource(ctx,source,provider){
  if(typeof provider?.attachEnvironmentSink!=='function')throw Error('来源需要实现 attachEnvironmentSink');
  ctx.provide(inventoryServiceName(source),provider);
  ctx.inject(['environmentInventory'],scope=>scope.get('environmentInventory').registerProvider(source));
}
