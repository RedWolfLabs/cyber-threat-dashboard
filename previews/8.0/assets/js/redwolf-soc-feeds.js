(function(root){'use strict';
const MAX=48*3600000;
function validDate(v,now){const t=Date.parse(v);return typeof v==='string'&&Number.isFinite(t)&&t<=now+300000?t:null;}
function normalize(doc,type,now=Date.now()){
 if(!doc||typeof doc!=='object'||doc.source!==type||!Array.isArray(doc.records)||doc.records.length>500000)return {state:'unavailable',count:null,updatedAt:null,reason:'Missing or invalid source snapshot'};
 const time=validDate(doc.updatedAt,now);
 if(time===null)return {state:'unavailable',count:null,updatedAt:null,reason:'Missing or invalid update timestamp'};
 const ids=new Set(), severity={CRITICAL:0,HIGH:0,MEDIUM:0,LOW:0,UNKNOWN:0};
 for(const r of doc.records){if(!r||typeof r!=='object')return {state:'invalid',count:null,updatedAt:doc.updatedAt,reason:'Invalid record'};
  const id=type==='kev'?r.cveID:r.cveId;
  if(typeof id!=='string'||!/^CVE-\d{4}-\d{4,}$/.test(id)||ids.has(id))return {state:'invalid',count:null,updatedAt:doc.updatedAt,reason:'Invalid or duplicate CVE identifier'};
  ids.add(id);
  if(type==='nvd'){const sev=r.severity;if(!Object.hasOwn(severity,sev))return {state:'invalid',count:null,updatedAt:doc.updatedAt,reason:'Invalid severity'};severity[sev]++;}
 }
 return {state:now-time>MAX?'stale':'current',count:ids.size,updatedAt:doc.updatedAt,reason:null,severity:type==='nvd'?severity:null};
}
async function load(type,fetcher=fetch){try{const r=await fetcher('./assets/data/soc-'+type+'.json',{cache:'no-store'});if(!r.ok)return {state:'unavailable',count:null,reason:'HTTP '+r.status};return normalize(await r.json(),type);}catch{return {state:'unavailable',count:null,reason:'Snapshot could not be loaded'};}}
root.RedWolfSOCFeeds={normalize,load};
})(typeof window!=='undefined'?window:globalThis);
