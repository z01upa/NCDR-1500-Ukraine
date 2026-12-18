// Source-scope audit, not a Windows CE emulator or a release validator.
// Run: node audit_h16_scope.mjs /path/to/repository
import {readFileSync} from 'node:fs';
import {join} from 'node:path';
function audit(s){
 const must=(ok,msg)=>{if(!ok)throw Error(msg)};
 const extract=(value,start,end)=>{const a=value.indexOf(start);must(a>=0,"missing "+start);const b=value.indexOf(end,a+start.length);must(b>a,"missing "+end);return value.slice(a,b)};
 const names=x=>[...new Set([...x.matchAll(/['"]([\w.]+\.(?:dll|exe))['"]/gi)].map(m=>m[1].toLowerCase()))].sort();
 const recovered=names(extract(s.recover,"target={","result={}"));
 const initial=names(extract(s.boundary,"targets=(","data=[]"));
 const extra=names(extract(s.boundary,"ce_pins=(","blocks=data[0]+data[1]"));
 const attach=[...new Set([...initial,...extra])].sort();
 const cold=names(extract(s.graphics,"PINS = {","def run("));
 const factory=extract(s.boundary,"for included,expected","ce_pins=(");
 const attachBody=extract(s.boundary,"for entry in","return dict(probes=");
 const run=extract(s.vm,"    def run(","    def _prepare_run(");
 const prepare=extract(s.vm,"    def _prepare_run(","return entry");
 must(factory.includes("v=Cold(")&&attachBody.includes("v=Cold("),"probe context changed");
 must(run.includes("pc=self._prepare_run(")&&run.includes("if resume is not None:"),"run mode changed");
 must(prepare.includes("self.mem.clear();self.reg.clear();self.unique.clear();self.events.clear()"),"cold reset contract changed");
 must(!attachBody.includes("resume=")&&!factory.includes("resume="),"probe uses state continuation");
 must(recovered.includes("ddcore.dll")&&recovered.includes("gwes.exe"),"recovery set changed");
 return {scope:"source audit only; not ROM execution",recovered,initialFactoryWithDDRAW:initial,attachMapped:attach,windowProbeMapped:cold,recoveredButAbsentFromAttach:recovered.filter(n=>!attach.includes(n)),freshVMPerFactory:true,freshVMPerAttach:true,ordinaryRunResetsState:true,resumeInterfaceExists:true,attachUsesResume:false,nativeBootProven:false,release:"NO_GO"};
}
const paths={
  "recover": "research/omega-native-open-blocker-001/h16_graphics/recover_graphics.py",
  "boundary": "research/omega-native-open-blocker-001/h16_graphics/ddraw_boundary.py",
  "graphics": "research/omega-native-open-blocker-001/h16_graphics/graphics.py",
  "vm": "research/omega-native-open-blocker-001/one_road/s4_field_291.py"
};
const root=process.argv[2];if(!root)throw Error("repository path required");
const sources=Object.fromEntries(Object.entries(paths).map(([k,p])=>[k,readFileSync(join(root,p),'utf8')]));
console.log(JSON.stringify(audit(sources),null,2));
