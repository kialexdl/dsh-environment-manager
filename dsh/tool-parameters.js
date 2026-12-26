import {inputsSchema} from '../lib/keyboard.mjs';

// Both DSH releases render the entire argument type as "unknown" if even one
// nested field uses a limit outside their schema subset. Only edit a copy:
// the original objects and required list belong to the execution validator.
const localLimits=['minLength','maxLength','minimum','maximum','minItems','maxItems','minProperties','maxProperties'];

function project(schema) {
  for(const key of localLimits)delete schema[key];
  if(schema.items)project(schema.items);
  if(schema.properties)for(const field of Object.values(schema.properties))project(field);
}

export function modelParameters(properties,required) {
  const schema=structuredClone({type:'object',properties,required,additionalProperties:false});
  project(schema);
  return schema;
}

function validParameter(schema,value) {
  switch(schema.type){
    case 'string':
      return typeof value==='string' && (schema.minLength===undefined || value.length>=schema.minLength) &&
        (schema.maxLength===undefined || value.length<=schema.maxLength) && (!schema.enum || schema.enum.includes(value));
    case 'number':
    case 'integer':
      return (schema.type==='integer'?Number.isSafeInteger(value):Number.isFinite(value)) &&
        (schema.minimum===undefined || value>=schema.minimum) && (schema.maximum===undefined || value<=schema.maximum);
    case 'boolean':
      return typeof value==='boolean';
    case 'array':
      if(!Array.isArray(value) || value.length<schema.minItems || value.length>schema.maxItems)return false;
      // keyboardAnswer checks every key/text pair, byte budget and ordering
      // together, immediately after the top-level argument checks.
      if(schema===inputsSchema)return true;
      for(const item of value)if(!validParameter(schema.items,item))return false;
      return true;
    default:
      return false;
  }
}

// Return only trusted field names and descriptions. Never echo an argument,
// an unknown key or a command back into a validation diagnostic.
export function argumentError(properties,required,args) {
  if(!args || Array.isArray(args) || typeof args!=='object')return '工具参数无效';
  for(const key of required)if(!Object.hasOwn(args,key))return '工具参数无效，缺少 '+key;
  for(const key of Object.keys(args)){
    if(!Object.hasOwn(properties,key))return '工具参数无效，包含未声明的字段';
    const field=properties[key];
    if(!validParameter(field,args[key]))return '工具参数无效，检查 '+key+(field.description?'。'+field.description:'');
  }
  return '';
}
