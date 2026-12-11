#!/usr/bin/env python3
"""Mode-4 packets: one depth-first Merkle multiproof per WHIR tree.

The packet keeps the raw header (mode byte 4), every field and the hash slots
outside the path region, in slot order. Then come the sorted order of every
round's queries, two bytes per position (query number; level where its path
meets the next one's, 0xff for a repeated index), zero padded to whole words,
and the siblings in the order the verifier reads them.

The query indices are the verifier's own: the reference model runs the
approved program, then the WHIR tail's transcript (whir_aot.py) is replayed up
to each round's queries. Every tree's root is recomputed with the verifier's
checks before the packet is returned.

Mode 5 is a mode-4 packet whose fields are sent as the field runs of mode 3
(transport.py): runs of zero fields cost two bytes each.
"""
import argparse
import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from reference import Reference, kh  # noqa: E402
from wire import parse  # noqa: E402
from transport import field_runs  # noqa: E402


def load(fixtures):
    """The compile module and the approved program of a fixture."""
    spec = importlib.util.spec_from_file_location('native_compile', HERE / 'compile.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    manifest = json.loads((fixtures / 'compiled/program.json').read_text())
    return module, manifest, module.Compiler(manifest, (fixtures / 'compiled/program.bin').read_bytes())


def query_indices(c, manifest, raw, output):
    """Every round's sampled query indices, in the tail's transcript order."""
    cfg, _, _, _, p = parse(c.tail)
    ref = Reference(manifest, raw, output)
    ref.run(0, len(manifest['ops']))
    t, get = ref.t, ref.get

    def observe_e(ref_):
        t.observe(get(ref_).to_bytes(20, 'little'))

    def grind(bits, ref_):
        if bits:
            t.observe(get(ref_).to_bytes(4, 'little'))
            if t.word() & ((1 << bits) - 1):
                raise ValueError('grinding witness rejected')

    for row in p['batch']:
        for ref_ in row:
            observe_e(ref_)
    grind(cfg['batchPow'], p['batchPow'])
    t.extension()
    t.extension()
    rounds = cfg['rounds']
    domain_log = cfg['n'] - rounds[0]['fold'] + cfg['startingRate']
    folded = pow_at = 0
    indices = []
    for r, rc in enumerate(rounds):
        last = r + 1 == len(rounds)
        polys = p['finalPolys'] if last else p['roundPolys'][r]
        for j in range(rc['fold']):
            for ref_ in polys[j]:
                observe_e(ref_)
            grind(rc['foldPow'][j], p['foldPow'][pow_at])
            pow_at += 1
            t.extension()
            folded += 1
        if last:
            break
        t.observe(get(p['roots'][r]).to_bytes(32, 'big'))
        rem = cfg['n'] - folded
        for j in range(rc['ood']):
            for _ in range(rem):
                t.extension()
            observe_e(p['roundOod'][r][j])
        grind(rc['queryPow'], p['foldPow'][pow_at])
        pow_at += 1
        indices.append([t.word() & ((1 << domain_log) - 1) for _ in range(rc['queries'])])
        t.extension()
        domain_log = rem - rounds[r + 1]['fold'] + rc['rate']
    for ref_ in p['finalPoly']:
        observe_e(ref_)
    grind(cfg['finalPow'], p['finalPow'])
    indices.append([t.word() & ((1 << domain_log) - 1) for _ in range(cfg['finalQueries'])])
    return indices


def hints(indices, height):
    """Sorted order: (query, level where its path meets the next one's; 0xff for a repeated index)."""
    order = sorted(range(len(indices)), key=lambda q: (indices[q], q))
    out = []
    for i, q in enumerate(order):
        if i + 1 == len(order):
            out.append((q, height))
        elif indices[order[i + 1]] == indices[q]:
            out.append((q, 0xff))
        else:
            out.append((q, (indices[order[i + 1]] ^ indices[q]).bit_length() - 1))
    return out


def walk(hint, indices, leaf_hashes, paths, height):
    """The verifier's walk with its checks: returns (root, siblings read in order)."""
    stack, read, current, seen = [], [], None, set()
    for i, (q, top) in enumerate(hint):
        assert q not in seen
        seen.add(q)
        node, current = indices[q], leaf_hashes[q]
        if i + 1 == len(hint):
            assert top == height
        else:
            nq = hint[i + 1][0]
            if top == 0xff:
                assert indices[nq] == node and nq > q and leaf_hashes[nq] == current
                continue
            assert (indices[nq] ^ node) >> top == 1 and indices[nq] > node
        for h in range(top):
            if stack and stack[-1][1] == h:
                left, _ = stack.pop()
                current = kh(left + current)
            else:
                sibling = paths[q][h]
                read.append(sibling)
                current = kh(sibling + current) if node & 1 else kh(current + sibling)
            node >>= 1
        stack.append((current, top))
    assert seen == set(range(len(indices))) and len(stack) == 1
    return current, read


def encode(module, manifest, c, raw, output):
    """The mode-4 packet of a raw packet, and its shape."""
    cfg, roots, _, _, p = parse(c.tail)
    nf, nh = c.meta['field_count'], c.meta['hash_count']
    if len(raw) != 38 + 4 * nf + 32 * nh or raw[5] != 0:
        raise ValueError('not a raw packet of this profile')
    hashes_at = 38 + 4 * nf

    def slot(ref):
        assert ref & 0xf0000000 == 0x10000000
        index = ref & 0x0fffffff
        return raw[hashes_at + 32 * index:hashes_at + 32 * index + 32]

    per_round = query_indices(c, manifest, raw, output)
    trees, hint_bytes = [], b''
    for r, leaves in enumerate(p['openings']):
        indices = per_round[r]
        hint = hints(indices, len(leaves[0]['path']))
        hint_bytes += b''.join(bytes(pair) for pair in hint)
        if r == 0:
            groups = [(leaves[ri::len(roots)], roots[ri]) for ri in range(len(roots))]
        else:
            groups = [(leaves, p['roots'][r - 1])]
        for group, root_ref in groups:
            assert len(group) == len(indices)
            height = len(group[0]['path'])
            leaf_hashes, paths = [], []
            for leaf in group:
                refs = [v for row in leaf['values'] for v in row]
                first = refs[0] & 0x0fffffff
                leaf_hashes.append(kh(raw[38 + 4 * first:38 + 4 * first + 4 * len(refs)]))
                paths.append([slot(ref) for ref in leaf['path']])
            root, read = walk(hint, indices, leaf_hashes, paths, height)
            if root != slot(root_ref):
                raise ValueError(f'round {r}: recomputed root differs')
            trees.append({'round': r, 'height': height, 'queries': len(indices),
                          'distinct': len(set(indices)), 'siblings': len(read), 'read': read})
    first, count, runs = module.dfs_path_layout(c)
    kept = b''.join(raw[hashes_at + 32 * start:hashes_at + 32 * (start + n)] for start, n in runs)
    stream = hint_bytes + bytes(-len(hint_bytes) % 32) + b''.join(s for tree in trees for s in tree['read'])
    assert len(stream) // 32 <= count - 1
    packet = raw[:5] + b'\x04' + raw[6:hashes_at] + kept + stream
    shape = {'raw_bytes': len(raw), 'packet_bytes': len(packet), 'raw_path_slots': count,
             'hint_bytes': len(hint_bytes), 'siblings': sum(tree['siblings'] for tree in trees),
             'trees': [{k: v for k, v in tree.items() if k != 'read'} for tree in trees]}
    return packet, shape


def with_field_runs(packet, fields, minimum=8):
    """The mode-5 packet of a mode-4 packet."""
    if len(packet) < 38 + 4 * fields or packet[5] != 4:
        raise ValueError('not a mode-4 packet')
    return packet[:5] + b'\x05' + packet[6:38] + field_runs(packet, fields, minimum) + packet[38 + 4 * fields:]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--fixtures', type=Path, required=True)
    ap.add_argument('--out', type=Path, required=True)
    ap.add_argument('--zero-runs', action='store_true', help='write mode 5: the fields as field runs')
    a = ap.parse_args()
    module, manifest, c = load(a.fixtures)
    raw = (a.fixtures / 'raw.bin').read_bytes()
    output = bytes.fromhex(json.loads((a.fixtures / 'compiled/statement.json').read_text())['output_digest'][2:])
    packet, shape = encode(module, manifest, c, raw, output)
    if a.zero_runs:
        packet = with_field_runs(packet, c.meta['field_count'])
        shape['packet_bytes'] = len(packet)
    a.out.write_bytes(packet)
    print(json.dumps(shape))


if __name__ == '__main__':
    main()
