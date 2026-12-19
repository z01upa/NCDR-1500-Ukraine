"""Pinned ROM, independent static BSC/PTEA and external-area classification."""
import argparse
import hashlib
import json
from pathlib import Path
from struct import unpack_from

BASE = 0x8C1F0000
IMAGE_SHA = "ed2f3546e83130e03e8e8ef713540417e56e4dd7eebd313cba1065408e4d7906"
RENESAS = ("https://www.renesas.com/en/document/mah/"
          "sh7750-sh7750s-sh7750r-group-users-manual-hardware?r=1055166")


def need(test, reason):
    if not test:
        raise ValueError(reason)


def h(v):
    return f"0x{v:08X}"


def sext8(v):
    return (v & 127) - (v & 128)


def run(data):
    import pypcode
    need(hashlib.sha256(data).hexdigest() == IMAGE_SHA, "not the published addressed ROM revision")
    c = pypcode.Context("SuperH4:LE:32:default")

    def word(a):
        return unpack_from("<H", data, a-BASE)[0]

    def literal(a):
        x=word(a)
        need(x>>12 == 13, f"not MOV.L PC literal at {h(a)}")
        return unpack_from("<I",data,((a+4)&~3)+(x&255)*4-BASE)[0]

    def ins(*items):
        out=[]
        for a in items:
            i=c.disassemble(data[a-BASE:a-BASE+2],a).instructions[0]
            need(i.addr.offset==a and i.length==2,"not one SH-4 instruction")
            o={"pc":h(a),"operation":i.mnem,"operands":i.body}
            if word(a)>>12==13:
                o["literal_value"]=h(literal(a))
            out.append(o)
        return out

    def compute_bcr1(sign_pc, add_pc, shift_pc, val_pc):
        a, b, shift, val = [word(i) for i in (sign_pc, add_pc, shift_pc, val_pc)]
        need(a>>12==14 and b>>12==7 and (shift & 0xf0ff)==0x4028 and val>>12==14,
             "unexpected opcode in static computation")
        rr=(a>>8)&15
        need(rr==((b>>8)&15)==((shift>>8)&15),"register changed in address construction")
        addr=((sext8(a)+sext8(b))<<16)&0xffffffff
        return addr,sext8(val)

    # Paths begin from exact stock instructions; never model saved hardware values.
    at_read=0x8c1f4960
    rev_read=0x8c1f4982
    uart_write=0x8c1f4634
    need([word(a) for a in (at_read,rev_read,uart_write)]==[0x6220,0x6331,0x2300],
         "expected byte read, word read, byte write")
    mmucr,ptea=literal(0x8c1f3ece),literal(0x8c1f3ede)
    ptea_written=literal(0x8c1f3ee6)
    need((mmucr,ptea,ptea_written)==(0xff000010,0xff000034,13),"board prelude changed")
    need((word(0x8c1f3ee0),word(0x8c1f3ee8),word(0x8c1f3f2c))==(0x6212,0x2122,0x2212),
         "PTEA directional/register change")
    bcr8,val8=compute_bcr1(0x8c1f496a,0x8c1f4972,0x8c1f4976,0x8c1f497a)
    bcr9,val9=compute_bcr1(0x8c1f497e,0x8c1f498e,0x8c1f4992,0x8c1f4994)
    need((bcr8,bcr9,val8,val9)==(0xff800000,0xff800000,8,9),"BCR1 constants changed")
    need((word(0x8c1f497c),word(0x8c1f4996),word(0x8c1f4998))==(0x2322,0x400b,0x2212),
         "BCR1 write/delay slot changed")
    handler=literal(0x8c1f498c)
    need(handler==0x8c1f4630,"branch target changed")
    need((literal(0x8c1f466c),word(0x8c1f4676),literal(0x8c1f4688))==
         (0x8d4fdba8,0x8901,0xb9a00002),"area-6 conditional access changed")

    def plane(a, width, access, pc, state):
        need(0xa0000000<=a<0xc0000000,"not a P2 alias")
        p=a&0x1fffffff
        return {"p2":h(a),"physical":h(p),"area_a28_a26":p>>26,
                "width_bits":width,"access":access,"pc":h(pc),
                "a56pcm_bit0_at_access":state,
                "ptea_sa_tc_applicable": (p>>26) in (5,6) and state==1}

    def bcr(v,pc):
        return {"p4":h(bcr8),"pc":h(pc),"written":h(v),"width_bits":32,
                "areas_5_6_pcmcia_select_a56pcm":v&1,
                "area_2_3_dramtp":(v>>2)&7,
                "memmpx":(v>>17)&1,"area6_burst":(v>>5)&7}

    return dict(
        scope="pinned static SH-4 access sequence and manual projection; no ROM instruction or board transaction executed",
        addressed_image_sha256=IMAGE_SHA,live_ce=False,release="NO_GO",
        documentary_map={"renesas":RENESAS,"manual_sections":["3.3.1/2; 3.4.1 (SA/TC)","13.1.4/5/6","13.2.1 BCR1"],
                         "P2_physical_projection":"P2 & 0x1fffffff",
                         "area_field":"physical >> 26, i.e. A28:A26 over external 29-bit space"},
        ptea=dict(p4=h(ptea),saved_at_pc=h(0x8c1f3ee0),write_at_pc=h(0x8c1f3ee8),
                  saved_value=None,written=h(ptea_written),restore_at_pc=h(0x8c1f3f2c),
                  pcmcia_sa=(ptea_written>>1)&7,pcmcia_tc=ptea_written&1,
                  sa_meaning_if_pc_mode_valid="8-bit attribute space",
                  tc_meaning_if_pc_mode_valid="area-6 WCR2/PCR timing fields"),
        bcr1=[bcr(val8,0x8c1f497c),bcr(val9,0x8c1f4998)],
        accesses=[plane(literal(0x8c1f495c),8,"read",at_read,None),
                  plane(literal(0x8c1f4980),16,"read",rev_read,0),
                  plane(literal(0x8c1f4630),8,"write",uart_write,1),
                  plane(literal(0x8c1f4688),8,"write_conditional_revision_eq_1",0x8c1f468a,1)],
        operations={
         "board_save_and_ptea":ins(0x8c1f3ece,0x8c1f3ed0,0x8c1f3ed4,0x8c1f3ed8,0x8c1f3ede,
                                     0x8c1f3ee0,0x8c1f3ee6,0x8c1f3ee8),
         "board_and_bcr1":ins(0x8c1f495c,at_read,0x8c1f496a,0x8c1f4972,0x8c1f4976,
                              0x8c1f497a,0x8c1f497c,0x8c1f497e,0x8c1f4980,rev_read,
                              0x8c1f498c,0x8c1f498e,0x8c1f4992,0x8c1f4994,0x8c1f4996,
                              0x8c1f4998),
         "mode_consumers":ins(0x8c1f4630,uart_write,0x8c1f466c,0x8c1f4674,0x8c1f4676,
                               0x8c1f4688,0x8c1f468a,0x8c1f3f2a,0x8c1f3f2c)},
        unknowns=["exact external board data/parts/lane decoding",
                  "AREA4 and AREA6 bus width from prior settings (instruction width not bus width)",
                  "board reset/handoff register and pin/latency state"],
    )


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("addressed_image",type=Path)
    a=p.parse_args()
    print(json.dumps(run(a.addressed_image.read_bytes()),sort_keys=True,indent=2))
