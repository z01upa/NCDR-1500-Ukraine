"""Offline Piper renderer for approved, pinned Ukrainian model files. No cloud client."""
import argparse
import base64
import hashlib
import io
import json
from pathlib import Path
import re
import unicodedata
import wave

import voice_tools as v

PIN = re.compile(r"[0-9a-f]{64}\Z")
# IPA letter ranges, combining diacritics, stress and tie marks; no markup.
IPA = re.compile(r"[a-zæçðøŋœɐ-ʯ\u0300-\u036fˈˌːʰʲʷ .]+\Z")
WORD = r"[А-Яа-яІіЇїЄєҐґ’ʼ']"

def read_pin(path, expected, maximum):
    if not PIN.fullmatch(expected):
        raise ValueError("expected a lowercase SHA-256")
    h = hashlib.sha256()
    total = 0
    with Path(path).open("rb") as src:
        while chunk := src.read(1048576):
            total += len(chunk)
            if total > maximum:
                raise ValueError("input too large")
            h.update(chunk)
    if not total or h.hexdigest() != expected:
        raise ValueError("local input does not match its SHA-256")

def mark(text, substitutions, symbols):
    if any(c in text for c in "[]"):
        raise ValueError("raw phoneme syntax in ordinary text")
    if type(substitutions) is not dict:
        raise ValueError("phonemes must be keyed by exact word")
    for word, ipa in substitutions.items():
        if (type(word) is not str or not re.fullmatch(WORD+r"{1,35}", word)
                or type(ipa) is not str or not 1<=len(ipa)<=60 or not IPA.fullmatch(ipa)
                or not ipa.strip() or any(c not in symbols for c in ipa if c != " ")):
            raise ValueError("invalid Ukrainian word or unsupported eSpeak phoneme")
    if not substitutions:
        return text
    pat = re.compile(r"(?<!"+WORD+r")("+"|".join(map(re.escape, substitutions))+r")(?!"+WORD+r")")
    hits = set()
    def change(m):
        word = m.group()
        hits.add(word)
        return "[["+substitutions[word]+"]]"
    result = pat.sub(change, text)
    if hits != set(substitutions):
        raise ValueError("pronunciation override did not match an exact word")
    return result

def render(script, output, model, config, model_sha256, config_sha256,
           rights, accent_json=None, only=None, source='synthetic', *, voice_loader=None):
    if (type(rights) is not str or not 3 <= len(rights.strip()) <= 72
            or any(unicodedata.category(c)[0] == "C" for c in rights)):
        raise ValueError("provide a license/authorization reference, 3–72 characters")
    if source not in ('synthetic','authorized_model','licensed_voice'):
        raise ValueError('unsupported model authorization classification')
    raw = v.read(script, 131072)
    doc = v.loads(raw)
    terms = v.validate(doc)
    keys = list(terms if only is None else only)
    if not keys or len(set(keys)) != len(keys) or not set(keys) <= set(terms):
        raise ValueError("unknown or duplicate author phrase")
    read_pin(model, model_sha256, 1_200_000_000)
    cfg_raw = v.read(config, 2_000_000)
    if not PIN.fullmatch(config_sha256) or hashlib.sha256(cfg_raw).hexdigest() != config_sha256:
        raise ValueError("Piper config pin mismatch")
    cfg = v.loads(cfg_raw)
    if (type(cfg) is not dict or cfg.get("phoneme_type", "espeak") != "espeak"
            or cfg.get("espeak") != {"voice": "uk"}
            or type(cfg.get("phoneme_id_map")) is not dict
            or type(cfg.get("num_speakers")) is not int or cfg["num_speakers"] != 1):
        raise ValueError("only an approved single-speaker Ukrainian eSpeak Piper model is supported")
    accents = v.loads(v.read(accent_json, 131072)) if accent_json is not None else {}
    if type(accents) is not dict or not set(accents) <= set(terms):
        raise ValueError("unknown accent override phrase")
    rendered = {k: mark(text, accents.get(k, {}), cfg["phoneme_id_map"]) for k,text in terms.items()}
    if voice_loader is None:
        try:
            from piper_tts import PiperVoice
        except ImportError:
            from piper import PiperVoice
        voice_loader = PiperVoice.load
    voice = voice_loader(str(model), config_path=str(config), use_cuda=False)
    p = dict(schema=v.PROFILE, name="OMEGA · локальний Piper", version=doc["version"], clips={})
    for k in keys:
        buf = io.BytesIO()
        with wave.open(buf, "wb") as f:
            voice.synthesize_wav(rendered[k], f)
        p["clips"][k] = dict(format="wav", source=source, rights="Piper: "+rights.strip(),
                             base64=base64.b64encode(buf.getvalue()).decode("ascii"))
    return v.make_pack(p, Path(output), preview=len(keys) != len(terms), author_terms=terms,
                       script_sha256=v.digest(raw))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("script", "output", "model", "config"):
        p.add_argument(n, type=Path)
    for n in ("model-sha256", "config-sha256", "rights"):
        p.add_argument("--"+n, required=True)
    p.add_argument("--source", choices=("synthetic","authorized_model","licensed_voice"), default="synthetic")
    p.add_argument("--accent-json", type=Path)
    p.add_argument("--only", action="append")
    x=p.parse_args()
    try:
        out=render(**vars(x))
    except (ValueError, OSError, ImportError) as e:
        p.exit(2, f"{e}\n")
    print(json.dumps(out,ensure_ascii=False,sort_keys=True))

if __name__ == "__main__":
    main()
