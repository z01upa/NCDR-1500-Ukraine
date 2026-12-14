#!/usr/bin/env python3
"""Merge measured NCDR-220 evidence into a non-promoting dependency graph."""
import argparse
import json
from pathlib import Path
import shutil

def dump(p,r):p.write_text(json.dumps(r,ensure_ascii=False,indent=2)+"\n")

def merge(out,route):
    coverage=json.loads((out/"UKRAINE_SPATIAL_ENCODING_SPEC.json").read_text())
    host=json.loads((out/"UKRAINIAN_COORDINATE_OEM_HARNESS.json").read_text())
    calls=json.loads((out/"oem/OEM_ROUTING_CALL_GRAPH.json").read_text())
    if host["status"]!="HOST_PERTURBATION" or calls["status"]!="STATIC_VERIFIED":
        raise ValueError("Unexpected evidence levels")
    if not all(x["route_vertex_hits"]=={"0":coverage["OSM_route_vertex_count"]} for x in coverage["models"]):
        raise ValueError("Coverage changed; revisit readiness, do not reuse old gate")
    steps=[
        ("gps","Приймання GPS","STATIC_LEAD","NavigationRem CNaviBase::GetGPSPosition / 0x02FDF01C; string xref, no live position",[]),
        ("projection","GPS → внутрішні координати","UNKNOWN","No live GPS conversion trace. Raw anchors only.",[]),
        ("region","Вибір географічного регіону","UNKNOWN","Three donor headers exclude all reference corridor vertices; no OEM registration for Ukraine.",["UKRAINE_SPATIAL_ENCODING_SPEC.json"]),
        ("file","Вибір картографічного файла","UNKNOWN","Static NaviDB resource opens are not pinned to a runtime file and region.",[]),
        ("block","Вибір блока MP0","UNKNOWN","No live selector-to-file/offset/decompressed-block proof for new coverage.",[]),
        ("snap","Найближча дорога","NOT_EXECUTED","Exact point search is not snapping to roads.",[]),
        ("lookup","Точний пошук вузла","OEM_SPATIAL_SEARCH_VERIFIED","HOST_PERTURBATION of 0x0304D6F0 and 0x03019CE4 only; leading authentic control row; not OEM dataset selection.",["UKRAINIAN_COORDINATE_OEM_HARNESS.json"]),
        ("topology","Доступ до топології","STATIC_VERIFIED","Verified route-search to expansion to S4 call targets; no full OEM execution.",["oem/OEM_ROUTING_CALL_GRAPH.json"]),
        ("s4s5","Доступ S4/S5","OEM_EDGE_READ_VERIFIED","Existing OEM donor edges only, NCDR-219 direct ABI experiments; no writable S4[189]+4 guarantee.",[]),
        ("attrs","Навігаційні атрибути","UNKNOWN","Known S6 key is local S5 ordinal, other fields and new records not closed.",[]),
        ("cross","Міжблоковий рух","NOT_EXECUTED","No actual route crossing newly emitted blocks.",[]),
        ("cost","Вартість ребра","UNKNOWN","No independent cost model matched to OEM.",[]),
        ("rules","Повороти та напрямки","STATIC_VERIFIED","Expansion reads transition mask; bit semantics and branch coverage not closed.",["oem/OEM_ROUTING_CALL_GRAPH.json"]),
        ("select","Вибір наступного ребра","UNKNOWN","No OEM trace linking controlled map input to next-edge decision.",[]),
        ("route","Повний маршрут","NOT_EXECUTED","External OSRM result is not OEM.",[]),
        ("turn","Маневри","NOT_EXECUTED","No accepted OEM route to verify.",[]),
        ("voice","Екран і голос","NOT_EXECUTED","Physical HUD, CID and voice not observed.",[])]
    result=[dict(id=i,label=n,status=s,evidence_scope=e,artifacts=a) for i,n,s,e,a in steps]
    req=[dict(source=a[0],target=b[0],kind="RESEARCH_DEPENDENCY_NOT_ASSERTED_OEM_CALL") for a,b in zip(steps,steps[1:])]
    dump(out/"ROUTING_DEPENDENCY_GRAPH.json",dict(nodes=result,dependencies=req,
        exact_static_calls=calls["edges"],oem_route_pass=False,hardware_pass=False,
        bridge_unknown="Input request/GPS → file resource and registered parcel → 0x030718AC execution"))
    dump(out/"MP0_FORMAT_DEPENDENCY_MAP.json",dict(scope="Known profile, no serialization authorization",
        nodes=["MP0","PHYSICAL_INDEX","PARCEL_SELECTION","S0","S1","S2","S4","S5","S6","S7/S8","IOF","RL","IL","RT","FEA","ROUTE"],
        links=[
            ["MP0","PHYSICAL_INDEX","header count and 24-byte descriptors; bounded streams","STRUCTURAL_VERIFIED"],
            ["PHYSICAL_INDEX","PARCEL_SELECTION","OEM regional lookup, index registration and resource identity not tied","UNKNOWN"],
            ["S0","S1","primary coordinate tags indexed explicitly","HOST_PERTURBATION"],
            ["S0","S4","physical ordinal ×10; long continuation records; NCDR-219 consumer","STATIC_VERIFIED"],
            ["S0","S5","primary index (u16 endpoints; selector flags)","STRUCTURAL_VERIFIED"],
            ["S2","S5","independent secondary ordinal domain","STRUCTURAL_VERIFIED"],
            ["S4","S5","existing degree loop, S4 IDs recognized on donor records; unknown field 291 outside tested paths","HOST_PERTURBATION"],
            ["S6","S5","existing first u16 key in NCDR-219; rest partially known","HOST_PERTURBATION"],
            ["S7/S8","S5","existing edge-key domain; no general new row writer","STATIC_VERIFIED"],
            ["S7/S8","IOF","known existing S8 row to name ID; no new search proof","STRUCTURAL_VERIFIED"],
            ["IOF","RL","RL records refer to IOF; existing Žižkova link","STRUCTURAL_VERIFIED"],
            ["IOF","IL","original index groups; new address insertion not verified","STRUCTURAL_VERIFIED"],
            ["RT","ROUTE","container verified, relation to regional routing unknown","UNKNOWN"],
            ["FEA","PARCEL_SELECTION","FEA grid verified on sampled cells but no S0 index linkage","UNKNOWN"],
            ["S5","ROUTE","static consumers only, no OEM route and no full costs","STATIC_VERIFIED"]
        ]))
    t=[
        ("A","Координата України","HOST_PERTURBATION","Three Ukrainian sample points in memory; full region lookup not executed."),
        ("B","Один сегмент","BLOCKED","No geographic parcel acceptance or safe new-edge serialization."),
        ("C","Квартал","OSM_PREFLIGHT_ONLY","Real Dnipro XML parsed and quantized; no OEM block."),
        ("D","Населений пункт","NOT_EXECUTED","No OEM city or street lookup."),
        ("E","Міжблоковий перехід","NOT_EXECUTED","No two emitted blocks."),
        ("F","Харків → Дніпро","OSM_REFERENCE_ONLY","FS road-access and live traffic not verified."),
        ("G","Дніпро → Кривий Ріг","OSM_REFERENCE_ONLY","No OEM route."),
        ("H","Повний маршрут","OSM_REFERENCE_ONLY","Never a substitute for OEM_ROUTE_PASS.")]
    book=json.loads(route.read_text())
    dump(out/"KHARKIV_DNIPRO_KRYVYI_RIH_TEST_DATA.json",dict(test_statuses=[dict(id=a,name=b,status=c,scope=d) for a,b,c,d in t],
         baseline=book,EUZ_sha256=coverage["models"][0]["sha256"],
         source_geometry_sha256=coverage["OSM_sha256"],
         OEM_gates={"accept_dataset":False,"real_coordinates_from_GPS":False,"road_find":False,"road_links":False,"route":False,"instructions":False,"hardware":False}))
    dump(out/"NATIVE_AND_MEDIA_GATES.json",dict(
        native_boot="BLOCKED_NATIVE_BOOT",host_tools={n:shutil.which(n) for n in ("qemu-system-sh4","qemu-sh4","lldb","cdrdao","hdiutil")},
        authentic_missing=["recoverable initialized WinCE scheduler/device/allocator state or a compatible live capture",
                           "live request-to-region-to-file handle and verified parcel load, tied to the same map buffer",
                           "tested map media readback on Siemens NCDR 1500"],
        media_status="NO_VERIFIED_ORIGINAL_DISC_IMAGE_IN_SCOPED_INPUTS",
        no_manufactured_kernel=True,ISO_writer=False,mp0_writer=False,hardware_test=False))

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--out",type=Path,required=True);p.add_argument("--route-report",type=Path,required=True)
    a=p.parse_args();merge(a.out,a.route_report)
