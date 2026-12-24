#!/usr/bin/env python3
"""Explicit-state mirror of ZTSession.tla and ZTReplay.tla. This is NOT TLC.

The mirror is hand-written; equivalence with the TLA+ text is not proven.
Evidence predicates are grouped as auth / policy / gateway, because the
model only ever tests each group with AllTrue (FALSE and UNKNOWN both deny).
Run from anywhere: python3 zt_aef_verify.py   (exit code 0 = as expected)
"""
import hashlib, json, sys
from collections import deque, namedtuple
from itertools import product
from pathlib import Path

HERE = Path(__file__).resolve().parent
NONCES, FLOWS, REPLICAS, PROOFS = (0, 1), (0, 1), (0, 1), (0, 1)

S = namedtuple('S', 'phase nonce presented auth policy gateway consumed accepts '
                    'lease revoked pep partition flows')
S0 = S('OFFLINE', None, None, False, False, False, frozenset(), (0, 0),
       False, False, False, False, frozenset())

def session(s, off):
    r = s._replace
    if s.phase == 'OFFLINE':
        for n in NONCES:
            if n not in s.consumed or 'issue_unused' in off:
                yield 'IssueChallenge', r(phase='CHALLENGE', nonce=n)
    if s.phase == 'CHALLENGE':
        for n, a, p, g in product(NONCES, *[(False, True)] * 3):
            yield 'Submit', r(phase='EVIDENCE', presented=n, auth=a, policy=p, gateway=g)
    if s.phase == 'EVIDENCE':
        ok = (s.auth and ('match' in off or s.presented == s.nonce)
              and ('unused' in off or s.presented not in s.consumed))
        burned = s.consumed | {s.nonce}
        if ok:
            acc = list(s.accepts)
            acc[s.presented] = min(acc[s.presented] + 1, 2)   # 2 = "more than once"
            yield 'Verify', r(phase='VERIFIED', accepts=tuple(acc), consumed=burned)
        else:
            yield 'Verify', r(phase='DENIED', consumed=burned)
    if s.phase == 'VERIFIED':
        yield 'EvaluatePolicy', r(phase='POLICY' if s.policy else 'DENIED')
    if s.phase == 'POLICY' and not s.revoked and not s.partition:
        yield 'IssueCapability', r(phase='CAPABILITY', lease=True)
    if s.phase == 'CAPABILITY':
        ok = s.gateway and s.lease and not s.pep
        yield 'EstablishChannel', r(phase='ACTIVE' if ok else 'DENIED')
    if s.phase == 'ACTIVE' and ('open_guard' in off or (s.lease and not s.pep)):
        for f in FLOWS:
            if f not in s.flows:
                yield 'OpenFlow', r(flows=s.flows | {f})
    if not s.revoked:
        yield 'Revoke', r(revoked=True)
    if s.revoked and not s.partition and not s.pep:
        yield 'LearnRevocation', r(pep=True)
    yield 'TogglePartition', r(partition=not s.partition)
    if s.lease and 'expiry' not in off:
        yield 'ExpireLease', r(lease=False)
    if s.phase == 'ACTIVE' and (not s.lease or s.pep):
        yield 'Terminate', r(phase='TERMINATED', flows=frozenset())
    if s.phase in ('DENIED', 'TERMINATED'):
        yield 'Reset', S0._replace(consumed=s.consumed, accepts=s.accepts, revoked=s.revoked,
                                   pep=s.pep, partition=s.partition, flows=s.flows)

def replay(s, mode):
    shared, local, pending, acc = s
    bump = lambda p: tuple(min(v + (i == p), 2) for i, v in enumerate(acc))
    put = lambda t, i, v: t[:i] + (v,) + t[i + 1:]
    for r in REPLICAS:
        if mode == 'split' and pending[r] is not None:
            p = pending[r]
            yield f'Commit(r{r+1})', (shared | {p}, local, put(pending, r, None), bump(p))
        for p in PROOFS:
            if mode == 'atomic' and p not in shared:
                yield f'AtomicAccept(r{r+1},p{p+1})', (shared | {p}, local, pending, bump(p))
            if mode == 'split' and pending[r] is None and p not in shared:
                yield f'Check(r{r+1},p{p+1})', (shared, local, put(pending, r, p), acc)
            if mode == 'local' and p not in local[r]:
                yield f'LocalAccept(r{r+1},p{p+1})', (shared, put(local, r, local[r] | {p}), pending, bump(p))

def explore(init, step):
    """Breadth-first, so parent links give shortest traces."""
    edges, parent, q = {}, {init: None}, deque([init])
    while q:
        s = q.popleft()
        edges[s] = list(step(s))
        for a, t in edges[s]:
            if t not in parent:
                parent[t] = (s, a)
                q.append(t)
    return edges, parent

def trace(parent, s):
    out = []
    while parent[s]:
        s, a = parent[s]
        out.append(a)
    return out[::-1]

def sccs(adj):
    idx, low, stack, on, out = {}, {}, [], set(), []
    for root in adj:
        if root in idx:
            continue
        work = [(root, iter(adj[root]))]
        idx[root] = low[root] = len(idx); stack.append(root); on.add(root)
        while work:
            v, it = work[-1]
            w = next(it, None)
            if w is None:
                work.pop()
                if work:
                    low[work[-1][0]] = min(low[work[-1][0]], low[v])
                if low[v] == idx[v]:
                    comp = set()
                    while v not in comp:
                        comp.add(stack.pop())
                    on -= comp
                    out.append(comp)
            elif w not in idx:
                idx[w] = low[w] = len(idx); stack.append(w); on.add(w)
                work.append((w, iter(adj[w])))
            elif w in on:
                low[v] = min(low[v], idx[w])
    return out

def liveness_ok(edges):
    """revoked ~> flows = {} under weak fairness of ExpireLease and Terminate.
    Every state may also stutter, so single-state components count."""
    bad = {s for s in edges if s.revoked and s.flows}
    for c in sccs({s: [t for _, t in edges[s] if t in bad] for s in bad}):
        unfair = any(
            all(any(a == act for a, _ in edges[s]) for s in c)
            and not any(a == act and t in c for s in c for a, t in edges[s])
            for act in ('ExpireLease', 'Terminate'))
        if not unfair:
            return False
    return True

def check_session(off=()):
    edges, parent = explore(S0, lambda s: session(s, off))
    failed = set()
    for s in edges:
        if s.phase == 'ACTIVE' and not (s.auth and s.policy and s.gateway):
            failed.add('AcceptedMeansAllTrue')
        if max(s.accepts) > 1:
            failed.add('ChallengeAcceptedAtMostOnce')
        if s.flows and s.phase != 'ACTIVE':
            failed.add('FlowsOnlyInSession')
        for _, t in edges[s]:
            if t.flows - s.flows and not (s.lease and not s.pep):
                failed.add('NoNewFlowWhenBarred')
    if not liveness_ok(edges):
        failed.add('RevokedFlowsEventuallyClose')
    return {'states': len(edges), 'violated': sorted(failed),
            'flow_reachable': any(s.flows for s in edges)}

def check_replay(mode):
    empty = frozenset()
    init = (empty, (empty, empty), (None, None), (0, 0))
    edges, parent = explore(init, lambda s: replay(s, mode))
    bad = next((s for s in parent if max(s[3]) > 1), None)   # parent is in BFS order
    return {'states': len(edges), 'violated': ['ProofAcceptedAtMostOnce'] if bad else [],
            'trace': trace(parent, bad) if bad else None}

def main():
    results, ok = {'checker': 'Python explicit-state mirror, not TLC'}, True
    def record(group, name, res, expected):
        nonlocal ok
        res['expected'] = sorted(expected)
        res['as_expected'] = res['violated'] == res['expected']
        ok &= res['as_expected']
        results.setdefault(group, {})[name] = res
        print(f"{group:8} {name:28} states={res['states']:<6} violated={res['violated'] or 'none'}"
              f"{'' if res['as_expected'] else '   <-- UNEXPECTED'}")
    record('session', 'as written', check_session(), [])
    once = ['ChallengeAcceptedAtMostOnce']
    for name, off, exp in [
            ('without nonce match', ('match',), once),
            ('without unused check', ('unused',), []),
            ('without both', ('match', 'unused'), once),
            ('without lease expiry', ('expiry',), ['RevokedFlowsEventuallyClose']),
            ('without OpenFlow guard', ('open_guard',), ['NoNewFlowWhenBarred'])]:
        record('session', name, check_session(off), exp)
    for mode, exp in [('atomic', []), ('split', ['ProofAcceptedAtMostOnce']),
                      ('local', ['ProofAcceptedAtMostOnce'])]:
        record('replay', mode, check_replay(mode), exp)
    results['sha256'] = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                         for p in sorted(HERE.glob('*.tla'))}
    (HERE / 'results.json').write_text(json.dumps(results, indent=2) + '\n')
    return 0 if ok else 1

if __name__ == '__main__':
    sys.exit(main())
