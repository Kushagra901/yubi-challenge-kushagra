"""Hopcroft DFA partition refinement minimization."""

from __future__ import annotations

from collections import deque

from aegis.automata.dfa import DFA


def minimize_dfa(dfa: DFA) -> DFA:
    """Minimize DFA via unreachable pruning + Hopcroft's partition refinement."""
    num_classes = dfa.num_classes
    trans = dfa.transitions

    # 1. Find reachable states from start (plus ensure dead state stays represented if needed).
    reachable: set[int] = {dfa.start}
    bfs: deque[int] = deque([dfa.start])
    while bfs:
        st = bfs.popleft()
        for cid in range(num_classes):
            nxt = trans[st][cid]
            if nxt not in reachable:
                reachable.add(nxt)
                bfs.append(nxt)

    # 2. Initial partition: accepting vs non-accepting among reachable states.
    acc = frozenset(st for st in reachable if st in dfa.accept)
    non_acc = frozenset(st for st in reachable if st not in dfa.accept)
    partitions: list[set[int]] = []
    if acc:
        partitions.append(set(acc))
    if non_acc:
        partitions.append(set(non_acc))

    state_to_part: dict[int, int] = {}
    for pid, block in enumerate(partitions):
        for st in block:
            state_to_part[st] = pid

    # Inverse transition index over reachable states: inv[target][cid] -> set[src]
    inv: dict[int, list[set[int]]] = {
        st: [set() for _ in range(num_classes)] for st in reachable
    }
    for st in reachable:
        for cid in range(num_classes):
            inv[trans[st][cid]][cid].add(st)

    worklist: deque[int] = deque()
    if len(partitions) == 2:
        smaller = 0 if len(partitions[0]) <= len(partitions[1]) else 1
        worklist.append(smaller)
    elif partitions:
        worklist.append(0)

    while worklist:
        splitter_id = worklist.popleft()
        splitter = partitions[splitter_id]
        for cid in range(num_classes):
            x_set: set[int] = set()
            for target in splitter:
                x_set.update(inv[target][cid])
            if not x_set:
                continue

            # Identify affected partitions first before mutating partitions list.
            affected: dict[int, set[int]] = {}
            for src in x_set:
                pid = state_to_part[src]
                affected.setdefault(pid, set()).add(src)

            for pid, inter in affected.items():
                block = partitions[pid]
                if len(inter) == len(block):
                    continue
                diff = block - inter
                # Keep larger half in pid, assign smaller half new_pid.
                if len(inter) <= len(diff):
                    partitions[pid] = diff
                    new_block = inter
                else:
                    partitions[pid] = inter
                    new_block = diff
                new_pid = len(partitions)
                partitions.append(new_block)
                for st in new_block:
                    state_to_part[st] = new_pid
                if pid in worklist:
                    worklist.append(new_pid)
                else:
                    worklist.append(new_pid if len(new_block) <= len(partitions[pid]) else pid)

    # 3. Canonical BFS renumbering starting from 0 = start block.
    start_pid = state_to_part[dfa.start]
    pid_to_new: dict[int, int] = {start_pid: 0}
    order: list[int] = [start_pid]
    q: deque[int] = deque([start_pid])
    while q:
        pid = q.popleft()
        rep = next(iter(partitions[pid]))
        for cid in range(num_classes):
            dst_pid = state_to_part[trans[rep][cid]]
            if dst_pid not in pid_to_new:
                pid_to_new[dst_pid] = len(order)
                order.append(dst_pid)
                q.append(dst_pid)

    new_rows: list[tuple[int, ...]] = []
    new_accept: set[int] = set()
    for new_id, pid in enumerate(order):
        rep = next(iter(partitions[pid]))
        if rep in dfa.accept:
            new_accept.add(new_id)
        row = tuple(pid_to_new[state_to_part[trans[rep][cid]]] for cid in range(num_classes))
        new_rows.append(row)

    # Identify explicit dead sink state if reachable, else synthesize one only if not exceeded.
    new_dead = -1
    for new_id, row in enumerate(new_rows):
        if new_id not in new_accept and all(dst == new_id for dst in row):
            new_dead = new_id
            break
    if new_dead == -1:
        # Only add explicit sink if unminimized had an unreachable dead state; keep <= num_states.
        new_dead = len(new_rows)
        if new_dead < dfa.num_states:
            new_rows.append(tuple([new_dead] * num_classes))
        else:
            # No sink state exists in complete language (e.g. accept-all); mark sentinel -1.
            new_dead = -1

    return DFA(
        start=0,
        dead=new_dead,
        accept=frozenset(new_accept),
        bounds=dfa.bounds,
        transitions=tuple(new_rows),
        ascii_map=dfa.ascii_map,
    )
