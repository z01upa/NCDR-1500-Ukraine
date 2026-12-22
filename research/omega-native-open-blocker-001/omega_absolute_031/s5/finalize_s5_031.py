"""Summarize a measured corpus with explicit blockers/evidence boundaries. No original bytes copied."""
import argparse,collections,json
from pathlib import Path
from s5_corpus_031 import combine,dump,check
from s5_pure_holdout_031 import combine as pure
def finalize(work,dest):
    combine(work,dest);pure(work,dest)
    mat=[json.loads(p.read_text()) for p in sorted(work.glob('*.match.json'))]
    meta=json.loads((dest/'S5-DIFFERENTIAL-CORPUS-031.json').read_text());meta['paired_bbox_differentials']=mat;dump(dest/'S5-DIFFERENTIAL-CORPUS-031.json',meta)
    numbers=collections.Counter();nat=collections.Counter()
    for row in meta['originals']: numbers.update(row['counts'])
    for row in mat:nat.update(row['matched'])
    purestats=json.loads((dest/'S5-PURE-CONTROLS-031.json').read_text())['heldout_by_edition']
    unique_neg=sum(v['counts'].get('known_negative',0) for v in purestats.values())
    fields={'scope':'ordinary cartographic records only; all author output LAB/NON_DRIVABLE. No full Siemens S5 is emitted.',
    'original_member_source_counts':dict(numbers),'paired_diagnostic_counts_physical_not_unique_across_comparisons':dict(nat),
    'heldout_clean_negative_rows_after_training_overlap_filter_sum_not_unique_across_holdout_volumes':unique_neg,
    'fields':{
    'u16_at_0_bits_12_13':{'state':'PROVEN_GENERATIVE_SCOPED','origin':'existing O29 dated_mp0_029; control against joined S0/S2 and logical source IDs','scope':'qualified typed physical layout; parcel copy identity is not a road permission'},
    'u16_at_0_bit15':{'state':'PROVEN_CONTEXTUAL','generation':'zero in partial mask only for an explicitly authored S10-free direct-segment page; no new positive-bit/shaped edge emission. Prior MF001 decoding knew this bit.','experimental_extension':'S10 catalogue cardinality, direct all/none parcels, 31 alternatives; geometry-disjoint results reported separately. Mixed assignment cannot be inferred from count alone.'},
    'S10_empty_offset_table':{'state':'GENERATIVE_IN_N_PLUS_ONE_OFFSET_TABLE_DIALECT_LAB_ONLY','operation':'If explicitly choosing this witnessed ordinary directory dialect and n=0, its one 16-bit terminal offset must equal its own size (2 bytes). Read same field in original empty sections, then encode/decode authored output. Count=0 does not imply zero bytes.','caveat':'Exact cross-edition repetitions of the original empty pages do not validate generalization to an independent road model. No mandatory-all-Siemens claim. No new native evidence.'},
    'remaining_u16_at_0':{'state':'NOT_AUTHORIZED_FOR_GENERATION','mask':'0x4fff','reason':'Remaining ordinary fields are not determined by the tested observable features; no validated OSM→OEM encoding.'},
    'bytes_2_through_5':{'state':'NOT_AUTHORIZED_FOR_GENERATION','reason':'Neither exact geometry nor previously inferred assignments authorize generating the unmapped four bytes; possible contextual causes unresolved.'},
    'bytes_6_through_9':{'state':'PROVEN_GENERATIVE_SCOPED','scope':'two u16 point slots in qualified S0/S2 domains read back against typed IDs'},
    'bytes_10_through_13':{'state':'PROVEN_GENERATIVE_SCOPED','scope':'u32 straight metric for noncollapsed qualified direct E5 endpoints only; add no new ground truth for S10 metric.'}},
     'supplemental_experiments':{'metric_saturation_holdout':'S5-SATURATION-ORACLE-031.json','adaptive_reopened_context':'S5-ADAPTIVE-CONTEXT-031.json','full_layout_control':'S5-FIXED-LAYOUT-COUNTERCONTROL-031.json','opposite_domain_projection_pairs':'S5-INTERPARCEL-COPY-031.json','source_singleton_vs_S4':'S4-S5-INDEPENDENT-27-031.json','strict_H26_vs_original_empty_shape_section':'S10-STRICT-H26-DIALECT-031.json'},
    'new_complete_S5_record_generated':False,'new_permissions':0,'oem_execution':False}
    dump(dest/'S5-GENERATIVE-FIELDS-031.json',fields)
    dump(dest/'MP0-RESIDUAL-BLOCKERS-031.json',{'target':'complete dated MP0','result':'BLOCKER 001 / NO_GO','complete_dated_MP0':False,'unknowns':['S4 arm order/start slot, byte +1, unused tail and continuation policy; reciprocity of typed incidences does not yield a generative head','S5: the 13 other control bits and bytes +2 through +5 are not determined by this experiment; neither geometry nor strong cross-edition correlation suffices','Mixed shaped pages: catalogue count alone cannot prove which rows carry shapes; no general shaped metric/shape authoring from S10 cardinality','Collapsed short source edges remain logical, do not invent interior points or a nonzero physical length','Ordinary routing-related flags, conditional/via-way semantics, OEM region eligibility and native Siemens opening remain unproven'],'expanded_dated_generation':'No complete S4/S5 contract. Scope expansion of the *new* direct-only S5 masked-word and empty S10 directory emitter is reported per actual parent in FULL-S5-PARTIAL-*-031.json. Those outputs are partial fields/sections only, never complete MP0. Baseline O29 results are not reported as new functionality.','next_discriminating_experiments':['Pair the same changed-page road geometries with independent documented road classification and adjacency, retaining records that disagree despite permuted slots. No values transferred.','Obtain ordinary format documentation or additional temporally independent original editions with independently qualified absence of interior vertices; test where the shared European overview cannot leak across train/holdout.','With independently documented S4/S5 full field choices and complete regional dependencies, build and independently reread exact byte/ID bindings; only then test on a qualified stationary OEM platform.'],'correlation_promoted_to_native':False})
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('private_work',type=Path);p.add_argument('dest',type=Path);a=p.parse_args();finalize(a.private_work,a.dest)
