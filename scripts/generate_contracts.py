#!/usr/bin/env python3
"""Small, closed IDL pilot. No templated code from untrusted input.
WIT operations and JSON value projections are distinct. Fail on unknown types.
"""
import argparse
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "contracts" / "generated"
MODEL = ROOT / "contracts" / "idl" / "stream.json"
IDENT = re.compile(r"[a-z][a-z0-9]*(?:-[a-z][a-z0-9]*)*\Z")
U64 = "18446744073709551615"

def ident(name):
    if not IDENT.fullmatch(name):
        raise ValueError(f"invalid identifier: {name}")
    return name

def pascal(name):
    return "".join(p.capitalize() for p in name.split("-"))

def snake(name):
    return name.replace("-", "_")

def dump(value):
    return json.dumps(value, indent=2, ensure_ascii=False) + "\n"

def generate(m):
    if m["package"] != "ragbaz:preservation@0.1.0":
        raise ValueError("unexpected package")
    names = {ident(t["name"]) for t in m["types"]}
    resources = {ident(r["name"]) for r in m["resources"]}
    known = names | resources | {"id", "digest", "bytes", "u64"}
    if len(names) != len(m["types"]) or len(resources) != len(m["resources"]) or names & resources:
        raise ValueError("duplicate type")
    def ty(t):
        if t not in known:
            raise ValueError(f"unknown type {t}")
        return t
    def function(o):
        if o["effect"] not in {"constructor", "mutator", "accessor"}:
            raise ValueError("unknown effect")
        args = ", ".join(f"{ident(n)}: {ty(t)}" for n,t in o["params"])
        ret = o["returns"]
        if ret:
            match = re.fullmatch(r"result<([a-z0-9_-]+), ([a-z0-9-]+)>", ret)
            if match:
                for t in match.groups():
                    if t != "_": ty(t)
            else:
                ty(ret)
        if "\n" in o["semantics"] or "\r" in o["semantics"]:
            raise ValueError("invalid comment")
        return f'{ident(o["name"])}: func({args})' + (f" -> {ret}" if ret else "") + ";"
    w = ["// Generated from contracts/idl/stream.json; do not edit.", f'package {m["package"]};', "",
         f'interface {ident(m["interface"])} {{', "    type id = string;",
         "    type digest = string;", "    type bytes = list<u8>;"]
    defs = {
        "id": {"type":"string","pattern":"^[a-f0-9]{32}$","minLength":32,"maxLength":32},
        "digest": {"type":"string","pattern":"^[a-f0-9]{64}$","minLength":64,"maxLength":64},
        # Lexical and length constraints here; exact numeric bound checked by codec.
        "u64": {"type":"string","pattern":"^(0|[1-9][0-9]{0,19})$","maxLength":20,
                "description":"Canonical decimal u64; decoder must reject values above " + U64},
        "bytes": {"type":"string","contentEncoding":"base64",
                  "description":"Canonical RFC 4648 padded base64; decoder validates spelling"}
    }
    def ref(t):
        ty(t)
        if t in resources:
            raise ValueError("resource handles cannot become JSON values")
        return {"$ref":"#/$defs/"+t}
    ts = ["// Generated JSON DTOs; u64 is a checked decimal string, not Number.",
          "export type U64 = string;", "export type Id = string;",
          "export type Digest = string;", "export type Bytes = string;"]
    gl = ["//// Generated JSON DTOs. Validate decimal u64 and base64 at boundaries."]
    def dto(t):
        return {"id":"Id","digest":"Digest","u64":"U64","bytes":"Bytes"}.get(t,pascal(t))
    def gleam(t):
        return "String" if t in {"id","digest","u64","bytes"} else pascal(t)
    for t in m["types"]:
        n, kind = ident(t["name"]),t["kind"]
        w.append(f"    {kind} {n} {{")
        if kind == "record":
            rows = t["fields"]
            if len({k for k,_ in rows}) != len(rows): raise ValueError("duplicate field")
            w.extend(f"        {ident(k)}: {ty(v)}," for k,v in rows)
            defs[n] = {"type":"object","additionalProperties":False,
                       "required":[snake(k) for k,_ in rows],
                       "properties":{snake(k):ref(v) for k,v in rows}}
            ts.append(f"export interface {pascal(n)} {{")
            ts.extend(f"  {snake(k)}: {dto(v)};" for k,v in rows)
            ts.append("}")
            gl.extend([f"pub type {pascal(n)} {{", f"  {pascal(n)}("])
            gl.extend(f"    {snake(k)}: {gleam(v)}," for k,v in rows)
            gl.extend(["  )","}"])
        elif kind == "enum":
            rows = [ident(k) for k in t["cases"]]
            w.extend(f"        {k}," for k in rows)
            defs[n] = {"type":"string","enum":rows}
            ts.append(f"export type {pascal(n)} = "+" | ".join(json.dumps(k) for k in rows)+";")
            gl.append(f"pub type {pascal(n)} {{")
            gl.extend("  "+pascal(n)+pascal(k) for k in rows)
            gl.append("}")
        elif kind == "variant":
            rows = t["cases"]
            w.extend(f"        {ident(k)}"+(f"({ty(v)})" if v else "")+"," for k,v in rows)
            variants = []
            unions = []
            gl.append(f"pub type {pascal(n)} {{")
            for k,v in rows:
                props = {"tag":{"const":k}}
                if v: props["value"] = ref(v)
                variants.append({"type":"object","additionalProperties":False,"required":list(props),"properties":props})
                unions.append("{ tag: "+json.dumps(k)+(f"; value: {dto(v)}" if v else "")+" }")
                gl.append("  "+pascal(n)+pascal(k)+(f"({gleam(v)})" if v else ""))
            gl.append("}")
            defs[n] = {"oneOf":variants}
            ts.append(f"export type {pascal(n)} = "+" | ".join(unions)+";")
        else:
            raise ValueError("unsupported kind")
        w.append("    }")
    for r in m["resources"]:
        w.append(f'    resource {r["name"]} {{')
        for o in r["methods"]:
            w.extend([f'        /// {o["semantics"]}', "        "+function(o)])
        w.append("    }")
    for o in m["operations"]:
        w.extend([f'    /// {o["semantics"]}', "    "+function(o)])
    w.extend(["}", "", f'world {ident(m["world"])} {{', f'    export {m["interface"]};', "}"])
    # The OpenAPI document is an explicitly non-served DTO catalogue.
    # No WIT resource is fabricated as an HTTP URL.
    def http_refs(v):
        if isinstance(v,dict):
            return {k:(x.replace("#/$defs/","#/components/schemas/") if k=="$ref" else http_refs(x)) for k,x in v.items()}
        if isinstance(v,list): return [http_refs(x) for x in v]
        return v
    schemas = {"$schema":"https://json-schema.org/draft/2020-12/schema",
               "$id":"urn:ragbaz:preservation:stream-dto:0.1.0","$defs":defs}
    http = {"openapi":"3.1.0","info":{"title":"RBQ stream DTO catalogue (no HTTP binding)","version":"0.1.0"},
            "paths":{},"components":{"schemas":http_refs(defs)}}
    return {"wit/stream.wit":"\n".join(w)+"\n","stream.schema.json":dump(schemas),
            "openapi.json":dump(http),"stream.ts":"\n".join(ts)+"\n",
            "stream.gleam":"\n".join(gl)+"\n"}

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    outputs = generate(json.loads(MODEL.read_text()))
    for rel, text in outputs.items():
        path = OUT / rel
        if args.check:
            if not path.is_file() or path.read_text() != text:
                raise SystemExit(f"stale generated output: {rel}")
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
if __name__ == "__main__":
    main()
