"""Fail-closed FEA authoring gate: separate slot eligibility from draw semantics."""
from dataclasses import dataclass
from typing import Literal

SLOT_BITS=((1,2,4,8),(1,2,4),(1,2),(1,2,4,8))


@dataclass(frozen=True)
class Decision:
    route: str
    eligible_slots: tuple[int,...]
    can_emit_as_road: bool
    reason: str


def decide(kind:int, mask:int, level:int, objective:Literal["road_line","symbol","unknown"])->Decision:
    if type(kind)!=int or not 0<=kind<=255:
        raise ValueError("invalid FEA kind")
    if type(mask)!=int or not 0<=mask<=255:
        raise ValueError("invalid FEA mask byte")
    if type(level)!=int or not 0<=level<4:
        raise ValueError("invalid FEA level")
    if objective not in ("road_line","symbol","unknown"):
        raise ValueError("invalid FEA authoring objective")
    slots=tuple(i for i,bit in enumerate(SLOT_BITS[level]) if mask&bit)
    if 20<=kind<=26:
        route="special_symbol_path"
    elif kind==195:
        route="special_text_point_path"
    else:
        route="unclassified"
    if objective=="road_line" and route!="unclassified":
        return Decision(route,slots,False,"record belongs to special symbol/text path")
    if objective=="road_line":
        return Decision(route,slots,False,"no independently established author source-to-road style mapping")
    return Decision(route,slots,False,"eligibility does not certify rendered output")


def require_road(kind:int,mask:int,level:int):
    result=decide(kind,mask,level,"road_line")
    if not result.can_emit_as_road:
        raise ValueError(result.reason)
    return result


def type26_level_payload(finest:bytes, level:int, *, confirmed_symbol:bool)->bytes | None:
    """Normalize a vetted, caller-owned type-26 symbol, without packing cells.

    This implements a matched logical transformation, not category selection,
    renderer acceptance, or conversion of a road into a symbol.
    """
    from taxonomy import raw_records
    if confirmed_symbol is not True:
        raise ValueError("type-26 classification requires independent provenance")
    if type(level)!=int or not 0<=level<4:
        raise ValueError("invalid FEA level")
    [(kind,flags,sub,n,x,y,mask,_,start,end)]=list(raw_records(finest,1))
    if (kind,flags,sub,n,mask)!=(26,64,0,2,15) or not finest[17:start].rstrip(b"\0 "):
        raise ValueError("type-26 author symbol outside confirmed fine wire profile")
    if level==0:
        return finest
    if level==3:
        return None
    return finest[:16]+bytes([7 if level==1 else 3])+b"  \0"+finest[start:end]
