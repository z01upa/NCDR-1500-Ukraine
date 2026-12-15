"""Cross-check archived exact-revision metadata. No active-provider inference."""
import hashlib,itertools,json,re,sys
from pathlib import Path

def generate(toc, version):
 def read(p):
  raw=Path(p).read_bytes()
  return json.loads(raw),hashlib.sha256(raw).hexdigest()
 volumes,toc_sha=read(toc)
 prior,version_sha=read(version)
 expected={v["Version"]:v for v in volumes}
 pairs=[]
 for row in prior["verified_static"]["original_rows"]:
  matched=expected.pop(row["toc_version"])
  m=re.fullmatch(r"CD_([0-9]{4})",matched["Volume"])
  zone=row["zone_eight_digit_token"]
  if not m or not re.fullmatch(r"[0-9]{8}",zone):raise ValueError("unexpected token form")
  pairs.append(dict(edition=row["mp0_dataset_code"],archived_volume=matched["Volume"],zone_token=zone,decimal_difference=int(zone)-int(m[1]),matches=zone[4:]==m[1]))
 if expected or len(pairs)!=3:raise ValueError("incomplete stock controls")
 return dict(toc_inventory_sha256=toc_sha,version_receipt_sha256=version_sha,same_edition=pairs,wrong_edition_matches=sum(a["zone_token"][4:]==b["archived_volume"][3:] for a,b in itertools.permutations(pairs,2)),wrong_edition_total=6,active_provider=None)
if __name__=="__main__":print(json.dumps(generate(*sys.argv[1:]),indent=2,sort_keys=True))

