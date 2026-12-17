// Independent NO_GO audit. Base a9c97056. No OEM bytes or resource writer.
// Usage: node independent_metric_city.mjs --test
// Usage: node independent_metric_city.mjs metric observations.json
// Usage: node independent_metric_city.mjs revision dependencies.json
// metric input: array of {id,lo_um,hi_um,word}; interval must be independently established.
// revision input: {pins,resources}; declaration consistency, NOT byte authentication.
import {readFileSync} from 'node:fs';
function metricAudit(rows) {
  const names=['floor','ceil','nearest_half_up','nearest_even','floor_min1','ceil_min1','nearest_half_up_min1','nearest_even_min1'];
  const foot=304800;
  function predict(x,mode){
    const base=mode.replace('_min1',''),q=Math.floor(x/foot),r=x%foot;
    const n=base==='floor'?q:base==='ceil'?q+Number(r>0):base==='nearest_half_up'?q+Number(r*2>=foot):q+Number(r*2>foot||(r*2===foot&&q%2===1));
    return mode.endsWith('_min1')&&x>0?Math.max(1,n):n;
  }
  const bins=['<1m','1-10m','10-100m','100m-10km'];
  const out=Object.fromEntries(bins.map(b=>[b,{rows:0,boundary_uncertain:0,models:Object.fromEntries(names.map(n=>[n,{consistent:0,contradicted:0,uncertain:0}]))}]));
  const seen=new Set();
  for(const r of rows){
    if(typeof r.id!=='string'||!r.id||seen.has(r.id)||![r.lo_um,r.hi_um,r.word].every(Number.isSafeInteger)||r.lo_um<0||r.hi_um<r.lo_um||r.hi_um>10000000000||r.word<0||r.word>4294967295)throw Error('invalid or duplicate observation');
    seen.add(r.id);
    const bin=x=>x<1000000?bins[0]:x<10000000?bins[1]:x<100000000?bins[2]:bins[3];
    const a=bin(r.lo_um),b=bin(r.hi_um);
    if(a!==b){out[a].boundary_uncertain++;continue;}
    out[a].rows++;
    for(const n of names){
      const low=predict(r.lo_um,n),high=predict(r.hi_um,n);
      out[a].models[n][r.word<low||r.word>high?'contradicted':low===high?'consistent':'uncertain']++;
    }
  }
  return {status:'NO_GO',scope:'metric_hypothesis_comparison_only',unit:'micrometres',observations:rows.length,bins:out,native_rounding_verified:false};
}
function revisionAudit(p) {
  const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
  const required=['source','boundary','mp0','cty','rd','fea','pdx','iof','il'];
  if(!p||!p.pins||!required.every(k=>hex(p.pins[k]))||!p.resources)throw Error('missing independent pins');
  const deps={fea:['source','mp0'],pdx:['source','boundary','cty'],iof:['mp0','rd'],il:['mp0','rd','iof'],s8:['mp0','rd','iof','il']};
  const missing=[],mismatch=[];
  for(const [name,keys] of Object.entries(deps)){
    const r=p.resources[name];
    if(!r){missing.push(name);continue;}
    if(name!=='s8'&&r.sha256!==p.pins[name])mismatch.push(name+':output');
    if(name==='s8'&&(!Number.isSafeInteger(r.rows)||r.rows<=0))missing.push('s8:nonempty');
    for(const key of keys)if(r[key]!==p.pins[key])mismatch.push(name+':'+key);
  }
  return {status:'NO_GO',scope:'declared_dependency_consistency_only',missing,mismatch,declared_consistent:missing.length===0&&mismatch.length===0,native_accepted:false,bytes_independently_verified:false};
}
function selfTest(){
  let n=0;const eq=(a,b)=>{if(a!==b)throw Error('assert '+a+' != '+b);n++;};
  const reject=f=>{let yes=false;try{f()}catch{yes=true}eq(yes,true)};
  const r=metricAudit([{id:'a',lo_um:100000,hi_um:100000,word:0},{id:'b',lo_um:152400,hi_um:152400,word:0},{id:'c',lo_um:152399,hi_um:152401,word:1},{id:'d',lo_um:999999,hi_um:1000000,word:3},{id:'e',lo_um:3048000,hi_um:3048000,word:10},{id:'f',lo_um:30480000,hi_um:30480000,word:100},{id:'g',lo_um:304800000,hi_um:304800000,word:1000}]);
  eq(r.bins['<1m'].models.floor.consistent,2);eq(r.bins['<1m'].models.nearest_half_up.contradicted,1);eq(r.bins['<1m'].models.nearest_even.consistent,2);eq(r.bins['<1m'].models.nearest_half_up.uncertain,1);eq(r.bins['<1m'].models.floor_min1.contradicted,2);eq(r.bins['<1m'].boundary_uncertain,1);eq(r.bins['1-10m'].models.floor.consistent,1);eq(r.bins['10-100m'].models.floor.consistent,1);eq(r.bins['100m-10km'].models.floor.consistent,1);
  reject(()=>metricAudit([{id:'x',lo_um:2,hi_um:1,word:0}]));reject(()=>metricAudit([{id:'x',lo_um:1,hi_um:1,word:0},{id:'x',lo_um:1,hi_um:1,word:0}]));
  const pins=Object.fromEntries(['source','boundary','mp0','cty','rd','fea','pdx','iof','il'].map((k,i)=>[k,String(i+1).repeat(64)]));
  const resources={fea:{sha256:pins.fea,source:pins.source,mp0:pins.mp0},pdx:{sha256:pins.pdx,source:pins.source,boundary:pins.boundary,cty:pins.cty},iof:{sha256:pins.iof,mp0:pins.mp0,rd:pins.rd},il:{sha256:pins.il,mp0:pins.mp0,rd:pins.rd,iof:pins.iof},s8:{rows:1,mp0:pins.mp0,rd:pins.rd,iof:pins.iof,il:pins.il}};
  eq(revisionAudit({pins,resources}).declared_consistent,true);
  eq(revisionAudit({pins,resources}).native_accepted,false);
  eq(revisionAudit({pins,resources:{...resources,fea:{...resources.fea,mp0:pins.cty}}}).mismatch[0],'fea:mp0');
  eq(revisionAudit({pins,resources:{...resources,s8:{...resources.s8,rows:0}}}).missing[0],'s8:nonempty');
  reject(()=>revisionAudit({pins:{},resources}));
  return n;
}
const [mode,file]=process.argv.slice(2);
if(mode==='--test')console.log(JSON.stringify({assertions:selfTest(),status:'NO_GO'}));
else if(['metric','revision'].includes(mode)&&file)console.log(JSON.stringify((mode==='metric'?metricAudit:revisionAudit)(JSON.parse(readFileSync(file,'utf8'))),null,2));
else throw Error('usage: --test | metric FILE | revision FILE');
