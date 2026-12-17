"""Plan names for verified NavigationRem slots; never generate a ZONE.CFG."""
NAVREM_SUFFIX = {
    0:"RD", 1:"STT", 2:"CNY", 3:"CTY", 6:"AFF", 7:"TYP", 8:"PTP", 15:"FEA",
    18:"ASC", 19:"CL", 20:"CT", 21:"RL", 22:"RT", 23:"IL", 24:"IOF", 26:"PDX",
    27:"PTI", 28:"ABC", 32:"MP0", 40:"MG1", 41:"MG2", 42:"MG3",
}
NAVIDB_SLOTS = (28,3,20,19,0,22,21,23,24,26)


def plan_names(stem, tail, *, slots):
    """Plan only explicitly applicable slots using supplied complete mode data.

    Output case is normalized for catalog comparison, not a physical path.
    Modes 2/3 are accepted grammar for NavigationRem filename generation;
    the independent NaviDB opener is only covered for 1/4 on its used slots.
    """
    if type(stem) is not str or not 1 <= len(stem) <= 4 or not stem.isascii() or not stem.isalpha():
        raise ValueError("not a supported lab stem")
    if type(tail) is not bytes or len(tail) != 50 or any(b not in b"1234" for b in tail):
        raise ValueError("all 50 explicit mode bytes are required")
    if type(slots) is not tuple or not slots or any(type(i) is not int or i not in NAVREM_SUFFIX for i in slots):
        raise ValueError("select only confirmed catalog slots; MG0 is not a confirmed file")
    if len(set(slots)) != len(slots):
        raise ValueError("duplicate slots")
    if any(i in NAVIDB_SLOTS and tail[i] not in b"14" for i in slots):
        raise ValueError("unconfirmed NaviDB opening mode")
    return {i:stem.upper()+("" if tail[i]==ord("4") else "Z")+"."+NAVREM_SUFFIX[i] for i in slots}
