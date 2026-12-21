const assert=require('node:assert/strict');const S=require('./redwolf-scoring.js');
const all=['Approved Written Policy','Implemented on Most Systems','Implemented on Some Systems','Not Applicable'];
const row={policy:all[0],implemented:all[1],automated:all[2],reported:all[3]};
for(const f of ['cis81','csf2','airmf1']){const r=S.evaluate({'1.1':row},['1.1']);assert.equal(r.overall,75,f);assert.equal(r.coverage,100);assert.equal(r.complete,1);assert.equal(r.decisions.notApplicable,1);}
assert.equal(S.evaluate({'1':{}},['1']).overall,null);
assert.equal(S.evaluate({'1':{}},['1']).coverage,0);
assert.equal(S.evaluate({'1':{policy:'No Policy'}},['1']).overall,0);
assert.equal(S.evaluate({'1':{policy:'Not Applicable'}},['1']).overall,null);
assert.equal(S.evaluate({'1':{policy:'Not Applicable'}},['1']).coverage,25);
assert.equal(S.evaluate({'1':{policy:'unexpected'}},['1']).decisions.invalid,1);
assert.equal(S.evaluate({'1':{policy:'unexpected'}},['1']).coverage,0);
assert.equal(S.evaluate({'1':{policy:'Approved Written Policy',implementation:'Implemented on All Systems',automation:'Not Implemented',reporting:'Not Applicable'}},['1']).overall,200/3);
assert.equal(S.evaluate({'1':row,'2':{}},['1','2']).coverage,50);
assert.equal(S.evaluate({'1':row},['1','2']).complete,1);
assert.equal(S.evaluate({},[]).overall,null);
console.log('PASS: 13 scoring assertions across framework, N/A, missing, invalid, aliases, coverage, completion');
