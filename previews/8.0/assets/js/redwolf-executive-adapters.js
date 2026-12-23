(function(root){'use strict';
const D=['policy','implemented','automated','reported'];
function catalogCoverage(records,ids,engine){
 if(!Array.isArray(ids)||!ids.length||new Set(ids).size!==ids.length||!engine||typeof engine.evaluate!=='function')return null;
 const result=engine.evaluate(records||{},ids);
 return { ...result, catalogSize:ids.length, assessedDecisions:result.decisions.covered, possibleDecisions:ids.length*4, coverage:result.decisions.covered/(ids.length*4)*100 };
}
function feedStatus(doc,now=Date.now(),maxAgeHours=48){
 if(!doc||typeof doc!=='object'||!Array.isArray(doc.records)||!doc.updatedAt)return {state:'unavailable',count:null,updatedAt:null};
 const time=Date.parse(doc.updatedAt);if(!Number.isFinite(time)||time>now+300000)return {state:'unavailable',count:null,updatedAt:null};
 const age=(now-time)/3600000;
 return {state:age<=maxAgeHours?'current':'stale',count:doc.records.length,updatedAt:doc.updatedAt};
}
root.RedWolfExecutiveAdapters={catalogCoverage,feedStatus};
})(typeof window!=='undefined'?window:globalThis);
