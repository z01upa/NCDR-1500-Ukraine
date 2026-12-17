"""Byte-preserving LK841 dictionary overlays. No ROM packaging or OEM assets."""
from dataclasses import dataclass, field
from hashlib import sha256
import re
from xml.parsers import expat
from xml.sax.saxutils import escape

_MAX_BYTES = 2_000_000
_TOKEN = re.compile(r"%(?:%|(?:[0-9]+\$)?[-+#0 ']*[0-9]*(?:\.[0-9]+)?(?:hh|ll|[hlLjzt])?[diouxXfFeEgGaAcspn])|%|\\{1,2}x[0-9a-fA-F]{4}|\[[A-Za-z][^]\r\n]*:[^]\r\n]*\]|\r\n|[\r\n\t\u00a0\u200e\u200f°…Ø“”<>]")
_WORD = re.compile(r"[А-Яа-яҐґЄєІіЇї'’ʼ]+")
_UA = dict(zip("абвгґдежзиійклмнопрстуфхцчшщьюя",
               ("a","b","v","h","g","d","e","zh","z","y","i","i","k","l","m","n","o","p","r","s","t","u","f","kh","ts","ch","sh","shch","","iu","ia")))
_INITIAL = {"є":"ye","ї":"yi","й":"y","ю":"yu","я":"ya"}
_UA.update(є="ie",ї="i", **{"'":"", "’":"", "ʼ":""})


def format_tokens(text):
    """Indices remain positional; do not add, drop or reorder any control."""
    return tuple(m.group() for m in _TOKEN.finditer(text))


def transliterate(text):
    """Lab Ukrainian-to-Latin profile; protect placeholders and line controls."""
    def word(m):
        s=m.group()
        if not any(c.lower() in _UA for c in s if c not in "'’ʼ"):
            return s
        out=[]
        for i,c in enumerate(s):
            lo=c.lower()
            t=(_INITIAL.get(lo) if i == 0 else None) or _UA.get(lo,c)
            if lo in _UA and c.isupper():
                t=t.upper() if s.isupper() else t.title()
            out.append(t)
        return "".join(out)
    parts=[]; cursor=0
    for m in _TOKEN.finditer(text):
        parts.extend((_WORD.sub(word,text[cursor:m.start()]),m.group()))
        cursor=m.end()
    return "".join(parts)+_WORD.sub(word,text[cursor:])


def _parse(blob, expected_count):
    if not isinstance(blob,bytes) or len(blob)>_MAX_BYTES:
        raise ValueError("dictionary must be a bounded UTF-8 XML byte sequence")
    try:
        blob.decode("utf-8-sig")
    except UnicodeDecodeError as ex:
        raise ValueError("only UTF-8 XML is supported") from ex
    p=expat.ParserCreate(encoding="UTF-8")
    path=[]; records=[]; text=[]; span=None

    def forbidden(*_):
        raise ValueError("unsupported XML DTD, nested resource content, or XML construct")

    def tag_end(start):
        quote=None
        for i in range(start,len(blob)):
            c=blob[i]
            if quote is None:
                if c==62: return i
                if c in (34,39): quote=c
            elif c==quote: quote=None
        raise ValueError("unterminated XML start tag")

    def start(name, attrs):
        nonlocal span
        if not path and name=="Dictionary":
            pass
        elif path==["Dictionary"] and name=="V":
            text.clear()
            a=p.CurrentByteIndex
            b=tag_end(a)
            self_closed=blob[b-1:b]==b"/"
            span=(b+1,b-1 if self_closed else None)
        else: forbidden()
        path.append(name)

    def end(name):
        if name=="V":
            begin,self_slash=span
            stop=p.CurrentByteIndex
            records.append(("".join(text),begin,stop,self_slash))
        path.pop()

    def chars(s):
        if path==["Dictionary","V"]:
            text.append(s)
        elif s.strip():
            forbidden()

    def inline_construct(*args):
        if path==["Dictionary","V"]:
            forbidden()

    def xml_decl(version, encoding, standalone):
        if encoding is not None and encoding.lower()!="utf-8":
            raise ValueError("dictionary declaration must be UTF-8")

    p.StartElementHandler=start
    p.EndElementHandler=end
    p.CharacterDataHandler=chars
    p.XmlDeclHandler=xml_decl
    p.StartDoctypeDeclHandler=forbidden
    p.ExternalEntityRefHandler=forbidden
    p.EntityDeclHandler=forbidden
    p.StartCdataSectionHandler=inline_construct
    p.CommentHandler=inline_construct
    p.ProcessingInstructionHandler=inline_construct
    try:
        p.Parse(blob,True)
    except expat.ExpatError as ex:
        raise ValueError(f"invalid dictionary XML: {ex}") from ex
    if len(records)!=expected_count:
        raise ValueError(f"expected {expected_count} positions, got {len(records)}")
    return records


@dataclass(frozen=True)
class Row:
    position: int
    key: str
    source: str


@dataclass(frozen=True)
class Dictionary:
    rows: tuple
    index_sha256: str
    source_sha256: str
    _blob: bytes = field(repr=False)
    _spans: tuple = field(repr=False)

    def validate(self, position, text):
        if (not isinstance(position,int) or isinstance(position,bool)
                or not 0<=position<len(self.rows)):
            raise ValueError("out-of-range position")
        row=self.rows[position]
        if not isinstance(text,str):
            raise ValueError(f"{row.key}: expected Unicode text")
        if any(not (ord(c) in (9,10,13) or 32 <= ord(c) <= 0xD7FF
                    or 0xE000 <= ord(c) <= 0xFFFD or 0x10000 <= ord(c) <= 0x10FFFF) for c in text):
            raise ValueError(f"{row.key}: invalid XML character")
        if bool(row.source.strip()) != bool(text.strip()):
            raise ValueError(f"{row.key}: source and translation differ in emptiness")
        if format_tokens(row.source)!=format_tokens(text):
            raise ValueError(f"{row.key}: formatter, whitespace or special-symbol sequence differs")
        if re.fullmatch(r"\\{1,2}x[0-9a-fA-F]{4}",row.source) and text!=row.source:
            raise ValueError(f"{row.key}: escape-token sentinel must remain literal")

    def export(self, translations, *, allow_partial=False):
        """Only edited V text is rewritten; all markup and untouched bytes remain literal."""
        keys={row.key for row in self.rows}
        if set(translations)-keys:
            raise ValueError("translation contains a key from another index")
        if not allow_partial and any(r.key not in translations and r.source.strip() for r in self.rows):
            raise ValueError("translation has unwritten positions")
        parts=[];cursor=0;expected=[]
        for r,(begin,stop,slash) in zip(self.rows,self._spans,strict=True):
            t=translations.get(r.key,r.source)
            self.validate(r.position,t)
            expected.append(t)
            if t==r.source:
                continue
            if slash is not None:
                raise ValueError(f"{r.key}: cannot add text to a self-closing position")
            parts.append(self._blob[cursor:begin])
            parts.append(escape(t,{"\r":"&#13;"}).encode("utf-8"))
            cursor=stop
        parts.append(self._blob[cursor:])
        result=b"".join(parts)
        if [r[0] for r in _parse(result,len(self.rows))]!=expected:
            raise ValueError("independent XML round-trip differs")
        return result


def load(index_xml, source_xml, expected_count=1344):
    if type(expected_count) is not int or not 1<=expected_count<=10_000:
        raise ValueError("invalid record count")
    idx=_parse(index_xml,expected_count)
    vals=_parse(source_xml,expected_count)
    keys=[r[0] for r in idx]
    if len(set(keys))!=expected_count or any(not k or not k.strip() for k in keys):
        raise ValueError("index keys are empty or not unique")
    rows=tuple(Row(i,k,val[0]) for i,(k,val) in enumerate(zip(keys,vals,strict=True)))
    return Dictionary(rows,sha256(index_xml).hexdigest(),sha256(source_xml).hexdigest(),
                      source_xml,tuple(r[1:] for r in vals))
