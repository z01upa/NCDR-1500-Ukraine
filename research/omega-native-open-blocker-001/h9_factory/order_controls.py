"""H9 controls for ordering policies. Uses only reviewed public place names."""
from itertools import combinations
import json

CASES = {
    "gibraltar_insertion": (("Portugal","Spain","Ireland","England"),
                            ("Portugal","Spain","Gibraltar","Ireland","England")),
    "italy_vatican": (("Vatican","Italy"), ("Italy","Vatican")),
    "england_scotland": (("Northern Ireland","Wales","Scotland","England"),
                         ("Channel Islands","Northern Ireland","Wales","England","Scotland")),
}


def compare(old,new):
    if len(set(old))!=len(old) or len(set(new))!=len(new):
        raise ValueError("distinct group identities required")
    rank={key:i for i,key in enumerate(new)}
    common=[key for key in old if key in rank]
    changed=[(a,b) for a,b in combinations(common,2) if rank[a]>rank[b]]
    return {
        "relative_order_preserved":not changed,
        "inversions":changed,
        "inserted":[key for key in new if key not in old],
        "removed":[key for key in old if key not in new],
    }


if __name__=="__main__":
    result={label:compare(*pair) for label,pair in CASES.items()}
    if [row["relative_order_preserved"] for row in result.values()] != [True,False,False]:
        raise SystemExit("unexpected control result")
    print(json.dumps(result,indent=2,sort_keys=True))
