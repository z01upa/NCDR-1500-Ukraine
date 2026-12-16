"""Read-only alias review: refuse implicit grouping; not an address compiler."""
def witness(key, variants, relations, retained_way_names, label):
    """Return one OSM relation witness or a reason it is not safe even for review.

    relations: iterable of dicts with id, version, kind, street, houses, name,
    name_uk. street is a set of way IDs; houses is a set of (type,id) pairs.
    variants maps the exact OSM names to nonempty sets of retained way IDs.
    """
    ways=set().union(*variants.values())
    rels=[r for r in relations if r['kind'] in ('street','associatedStreet')
          and ways & r['street']]
    full=[r for r in rels if ways <= r['street']]
    if len(full)!=1:return None,'missing_or_competing_full_relation'
    r,=full
    if any(q['id']!=r['id'] for q in rels):
        return None,'competing_partial_relation'
    if not r['houses']:return None,'no_address_members'
    names={r.get('name'),r.get('name_uk')}-{None,''}
    if len(names)!=1 or not names<=variants.keys():
        return None,'relation_name_conflict_or_missing'
    name,=names
    if label(name)!=key:return None,'key_mismatch'
    if any(retained_way_names.get(w) not in variants
           for w in (set(retained_way_names)&r['street'])):
        return None,'foreign_retained_street_member'
    # More ways outside the retained compilation need a separate source review
    # before anyone adopts this relation as an authoritative lookup identity.
    return dict(relation_id=r['id'],relation_version=r['version'],
                canonical_name=name,key=key,way_ids=sorted(ways),
                outside_retained=len(r['street']-retained_way_names.keys()),
                apply=False),'review_only'
