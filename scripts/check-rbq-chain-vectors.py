#!/usr/bin/env python3
"""Python-stdlib nostoi-v1 / deterministic-CBOR oracle. All fixtures synthetic.
Run without flags to verify committed vectors; --write regenerates them.
"""
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
PATH = ROOT / 'contracts/proposed/rbq-chain-entry.v1.vectors.json'


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')


def head(major, value):
    if value < 24:
        return bytes([(major << 5) | value])
    for tag, size in [(24, 1), (25, 2), (26, 4), (27, 8)]:
        if value < 1 << (size * 8):
            return bytes([(major << 5) | tag]) + value.to_bytes(size, 'big')
    raise ValueError('integer outside u64')


def cbor(value, position='root'):
    if value is None:
        return b'\xf6'
    if isinstance(value, bool):
        return b'\xf5' if value else b'\xf4'
    if isinstance(value, int):
        return head(0, value) if value >= 0 else head(1, -1-value)
    if isinstance(value, str):
        if position == 'digest':
            return head(2, 32) + bytes.fromhex(value)
        raw = value.encode('utf8')
        return head(3, len(raw)) + raw
    if isinstance(value, list):
        return head(4, len(value)) + b''.join(cbor(v, 'digest' if position == 'parents' else 'normal') for v in value)
    if isinstance(value, dict):
        pairs = []
        for k, v in value.items():
            where = k if position == 'root' and k in ('digest', 'parents') else 'normal'
            pairs.append((cbor(k, 'normal'), cbor(v, where)))
        return head(5, len(pairs)) + b''.join(k+v for k, v in sorted(pairs))
    raise ValueError('unsupported value')


def fixtures():
    entries = []
    bodies = [
        {'text': 'Synthetic comment for chain interop.'},
        {'text': 'Synthetic Unicode: å, 雪, 😀\x7f\n', 'nested': {'z': None, 'a': [True, False, -9223372036854775808, 18446744073709551615]}, 'digest': 'ordinary body text'},
        {'field': 'permissions', 'value': {'read': False}, 'revoked': True},
    ]
    for i, body in enumerate(bodies):
        e = dict(schema='rbq.chain-entry.v1', topic='piece:9f3a2c71/comments', author='replica:0123456789abcdef', seq=i+1, lamport=i+1, parents=[] if i == 0 else [entries[-1]['digest']], kind='comment.add' if i < 2 else 'field.set', at='2026-12-26T12:00:00.000Z', body=body)
        e['digest'] = hashlib.sha256(canonical(e)).hexdigest()
        entries.append(e)
    return {'synthetic': True, 'schema': 'rbq.chain-entry.v1.vectors', 'vectors': [dict(name=name, entry=e, canonical_unsigned=canonical({k: v for k, v in e.items() if k != 'digest'}).decode(), json=canonical(e).decode(), cbor_hex=cbor(e).hex(), digest=e['digest']) for name, e in zip(['genesis', 'unicode-and-integer-boundaries', 'revocation'], entries)]}


def main():
    if sys.argv[1:] == ['--write']:
        PATH.write_text(json.dumps(fixtures(), indent=2, ensure_ascii=True) + '\n')
    data = json.loads(PATH.read_text())
    assert data['synthetic'] is True
    for vector in data['vectors']:
        e = vector['entry']
        unsigned = {k: v for k, v in e.items() if k != 'digest'}
        assert canonical(unsigned).decode() == vector['canonical_unsigned']
        assert canonical(e).decode() == vector['json']
        assert hashlib.sha256(canonical(unsigned)).hexdigest() == vector['digest'] == e['digest']
        assert cbor(e).hex() == vector['cbor_hex']
    print(f"PASS: {len(data['vectors'])} synthetic vectors; Python canonical JSON, SHA-256 and deterministic CBOR agree")


if __name__ == '__main__':
    main()
