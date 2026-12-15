// Older hosts evaluate a condition for each step. Registry-based hosts query
// the same definitions through get/getAll, including after workspace changes.
export function registerEnvironmentTools(tools,routes,gate) {
  const eligible=agent=>!!agent && agent.session?.id===agent.id && gate.sessionAllowed(agent.id);
  if(typeof tools.include!=='function' || typeof tools.executable==='function'){
    for(const definition of routes.values()){
      tools.register(definition,{when:({agent})=>eligible(agent)});
    }
    return;
  }
  const definitions=new Map([...routes.values()].map(tool=>[tool.name,tool]));
  // The unscoped catalog is used for name validation and preset restrictions.
  const visible=scope=>scope===undefined || eligible(scope);
  tools.include({
    get(name,scope){return visible(scope)?definitions.get(name):undefined;},
    getAll(scope){return visible(scope)?[...definitions.values()]:[];}
  });
}

// Never dispatch a replacement definition, or a tool absent from this step.
export function resolveEnvironmentTool(tools,definition,agent,step) {
  if(!definition || !agent)return undefined;
  if(typeof tools.executable==='function'){
    return tools.executable(definition.name,agent,step)===definition?definition:undefined;
  }
  if(step && (step.agent!==agent || !step.declares(definition)))return undefined;
  return tools.get(definition.name,agent)===definition?definition:undefined;
}

export function nestedToolContext(tools,outer) {
  if(typeof tools.executable==='function')return {parent:outer.token,toolSet:outer.toolSet};
  // The parent changed from a token to a target-bearing record in 0.2.3-alpha.4.
  let parent=outer.token;
  if(typeof tools.setHosts==='function')parent={token:outer.token,host:outer.host};
  else if(typeof tools.setEnvironments==='function')parent={token:outer.token,environment:outer.environment};
  return {parent,toolStep:outer.toolStep};
}
