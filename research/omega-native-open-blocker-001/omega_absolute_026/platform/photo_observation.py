"""Measure visible lead rows in the unaltered public specimen photo, not the board nets.
Usage: python photo_observation.py IMG_0887.JPG ; Pillow required. No network or writes.
"""
from argparse import ArgumentParser
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import json


def observe(raw):
    from PIL import Image
    digest = sha256(raw).hexdigest()
    if digest != "91215d82e6fa2d62c66ea6bfb197cb9eb37b1b32efd90e7719c8583813eb5d76":
        raise ValueError("input is not the pinned original JPEG")
    with Image.open(BytesIO(raw)) as im:
        if im.size != (640, 480) or im.format != "JPEG":
            raise ValueError("wrong source geometry or media type")
        gray = im.convert("L")
    def scan(left, top, right, bottom, thresholds):
        # Bounds inclusive; no rotation, smoothing, or super-resolution.
        vec = [sum(gray.getpixel((x,y)) for y in range(top,bottom+1))
               for x in range(left,right+1)]
        def peaks(threshold):
            out = []
            for i in range(2,len(vec)-2):
                if vec[i] < vec[i-1] or vec[i] <= vec[i+1]:
                    continue
                prom = vec[i] - max(min(vec[i-2:i]),min(vec[i+1:i+3]))
                if prom >= threshold * (bottom-top+1):
                    out.append(i+left)
            return out
        return {"inclusive_box":[left,top,right,bottom],
                "peak_x_by_min_prominence":{str(n):peaks(n) for n in thresholds}}
    return {"schema":"omega026.optical-observation.v1","jpeg_bytes":len(raw),"sha256":digest,
            "size":[640,480],"upper":scan(260,19,311,24,[12,16,20]),
            "lower":scan(263,84,315,90,[40,55,70]),
            "actual_devices_in_image":1,"reports_electrical_function":False}


if __name__ == "__main__":
    p=ArgumentParser(description=__doc__)
    p.add_argument("image",type=Path)
    args=p.parse_args()
    try:
        print(json.dumps(observe(args.image.read_bytes()), indent=2, sort_keys=True))
    except (ValueError,OSError) as e:
        p.exit(2,str(e)+"\n")
