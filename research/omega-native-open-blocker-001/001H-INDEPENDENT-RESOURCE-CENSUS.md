# 001-H: independent resource-scope census (partial)
Base: 6e5463b8919f3424b7023d795bab4f6a6a198b04. NO_GO. This is an analysis of pinned repository metadata, not a new stock-runtime experiment, a release validator, or independent re-reading of ISO bytes.
 
## Findings
Eight archived regional inventories in research/omega-genesis-final/media/COMPARISON.json report exactly one of each of 23 extensions (184 occurrences); update control excluded. Relative to the earlier 12-resource project scope, 11 types lie outside that scope: ABC, AFF, ASC, CNY, MG1, MG2, MG3, PTI, PTP, STT, TYP. Presence does not prove necessity during opening. All 23 corresponding SHA-256 strings differ between the two archived directories below. Their MP0 and ZONE.CFG hashes agree with the independently stored registry receipt for the same region (two anchors per directory, not proof of all other bytes).
 
| Region | DB bytes | 11 out-of-scope types, bytes | MG1+MG2+MG3 bytes | Out-of-scope share |
|---|---:|---:|---:|---:|
| Italy | 479541892 | 67786666 | 67293924 | 14.135713% |
| Scandinavia | 483963596 | 60758343 | 60389004 | 12.554321% |
 
This falsifies the assumption that a complete retail DB catalogue consists of the 12 previously tracked types. It does not establish a minimal openable catalogue, native registration, or that the omitted files all need to be produced. ABC has separate static evidence of a reader in 001-D; do not generalize that evidence to the other ten. Do not infer minimum required size from original regional datasets.
 
## Reproduce
Run the following with Node.js from a checkout pinned to the base commit. The calculation was executed against the three exact JSON contents using a JavaScript execution environment; Node CLI itself was not available in this session.
 
```js
const fs = require('node:fs');
const read = p => JSON.parse(fs.readFileSync(p,'utf8'));
const inv = read('inventory/discs_manifest.json');
const cmp = read('research/omega-genesis-final/media/COMPARISON.json');
const reg = read('research/NCDR-223-First-Ukrainian-Parcel/evidence/ncdr223/NCDR223_RESOURCE_REGISTRY.json');
const original = cmp.filter(x=>x.db_extensions);
const extensions = Object.keys(original[0].db_extensions).map(x=>x.slice(1));
const scope = new Set(['MP0','RT','FEA','PDX','RD','CTY','RL','IOF','IL','CT','CL','CFG']);
const outside = extensions.filter(x=>!scope.has(x));
const regions = [['OPEL NCDx Italia 2010-2011','i'],['OPEL NCDx Scandinavia 2010-2011','sc']];
const rows = regions.map(([prefix,stem])=>{
  const list = inv.filter(x=>x.relative_path.startsWith(prefix+'\\DB\\') && x.relative_path.split('\\').length===3)
    .map(x=>({type:x.relative_path.split('.').pop(),bytes:x.length_bytes,sha:x.sha256}));
  const c = reg.controls.find(x=>x.zone_stem===stem);
  const sum = names=>list.filter(x=>names.includes(x.type)).reduce((n,x)=>n+x.bytes,0);
  const total=sum(extensions), sidecars=sum(outside);
  return {prefix,list,anchorMP0:list.find(x=>x.type==='MP0').sha===c.original_mp0_sha256,
    anchorZone:list.find(x=>x.type==='CFG').sha===c.zone_cfg_sha256,
    total,sidecars,mg:sum(['MG1','MG2','MG3']),share:100*sidecars/total};
});
console.log(JSON.stringify({discs:original.length,extensions,outside,
  allPresent:extensions.every(e=>original.every(x=>x.db_extensions['.'+e]===1)),
  occurrences:original.length*extensions.length,
  identicalCorrespondingHashes:rows[0].list.filter(x=>rows[1].list.find(y=>y.type===x.type)?.sha===x.sha).length,
  rows:rows.map(({list,...r})=>r)},null,2));
```
 
## Physical control and outside evidence
- https://www.navi-express.com/shop/opel/ncdr-ncdc/opel-ncdr-ncdc-navigation-cd-deutschland-2010-2011-final-update/ : reseller explicitly notes firmware generation dependence for the final German CD; no primary OEM confirmation of the exact owner's revision. Never apply an update for this control. Select an original already known compatible with the installed firmware.
- https://www.navidoc.de/hersteller-auswahl/opel.html : second specialized repair provider explicitly lists NCDR 1500 optical symptoms and service; capability to offer a read-only bench session or native log is not established. Request confirmation before sending equipment.
- https://www.opel-turbo.de/threads/bc-testmode.100690/ and https://www.motor-talk.de/forum/testmodus-t2066125.html?page=1 : historical user reports of additional NCDR diagnostic information, not official documentation of map registration or DBVersion. Do not activate undocumented functions for this experiment.
 
## Limits
Four original regional ISO files located in the user's library (7184, 7185, 7186, 7188); materialization tool returned successful copies totalling 1671684096 bytes. Subsequent local runtime access failed, so their bytes were not independently inspected here. No six-agent execution, no physical session, no full ROM reanalysis, no native trace, no ISO generated. Update media not used. The above is partial work, not exhaustion of all approaches or closure of blocker 001. Main and prior commits were not modified.
