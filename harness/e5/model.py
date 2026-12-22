"""Independent plaintext state machine. No scene labels, cryptography or verifier output."""

from collections import Counter, defaultdict


from harness.e5.plaintext import numbers, vec, topology, slot_owner


def predict(x):
    k, f, d, split = (x[key] for key in ("k", "f", "domains", "split"))
    paths, grants, _, limits = topology(x)
    occupied = set()
    counts = Counter()
    used = Counter()
    high = defaultdict(lambda: [0] * x["l"])
    opened = defaultdict(set)
    blocked, revoked, registered, pending = set(), set(), set(), set()
    receipts = []
    # Root version and internal/leaf roles are fixed by the first admission.
    roots, internal, parents = {}, set(), {}

    def evaluate(j, t, values):
        path = paths[j]
        failures = {}
        if path[0][:2] in revoked:
            failures["root_revoked"] = "State"
        if any(
            node in blocked or (parent, node) in pending
            for parent, node in zip(path, path[1:])
        ):
            failures["edge_revoked"] = "State"
        if len(values) != x["l"] or any(not 0 <= v < 2**32 for v in values):
            raise ValueError("invalid dimensions")
        if t == x["unused_tool"] and values[-1]:
            failures["unused_dimension"] = "Encoding"
        for node in path:
            q, upper, width = grants[node]
            if counts[j] % x["block"] == 0:
                block = counts[j] // x["block"]
                if (node, slot_owner(x, j, node[2], block)) in occupied and used[
                    node
                ] < q:
                    failures["occupied_slot"] = "State"
            if not 0 <= t < width:
                failures["tool"] = "Tool"
            for dim, v in enumerate(values):
                if v > upper:
                    failures[f"upper.{dim+1}"] = "RangeProof"
            if used[node] >= q:
                # Multiple exhausted witnesses of one leaf constraint count once.
                if (
                    node[2] < split
                    and f > 1
                    and q
                    < sum(limits[j0] for j0, other in enumerate(paths) if node in other)
                ):
                    name = "ancestor." + str(node[2] + 1)
                else:
                    name = "quota"
                failures[name] = "State" if counts[j] % x["block"] == 0 else "Policy"
        return failures

    def admit(j, t, values):
        if evaluate(j, t, values):
            raise ValueError("invalid prefix")
        roots.setdefault(paths[j][0][:2], 0)
        internal.update(paths[j][:-1])
        parents.update(zip(paths[j][1:], paths[j]))
        registered.update(paths[j])
        used.update(paths[j])
        if counts[j] % x["block"] == 0:
            for node in paths[j]:
                occupied.add((node, slot_owner(x, j, node[2], counts[j] // x["block"])))
        counts[j] += 1
        high[j] = list(map(max, high[j], values))
        opened[j].add(t)

    ops = [] if x["prefix"] == "-" else x["prefix"].split(";")
    closed = set()
    for op in ops:
        name, index, *args = op.split("/")
        j = int(index)
        path = paths[j]
        code = "Ok"
        if name == "call":
            if j in closed or args[2:] not in ([], ["lost"], ["wrong"], ["error"]):
                raise ValueError("invalid client event")
            admit(j, int(args[0]), numbers(args[1]))
            if args[2:] in (["lost"], ["wrong"]):
                closed.add(j)
            code = "-"
        elif name == "probe":
            failed = evaluate(j, 1, [0] * x["l"])
            if failed != {"root_revoked": "State"}:
                raise ValueError("unexpected local revocation state")
            code = "State"
        elif name in ("root", "badroot"):
            if name == "badroot":
                code = "BadSignature"
            elif path[0][:2] in revoked:
                code = "AlreadyRevoked"
            else:
                revoked.add(path[0][:2])
        elif name in ("sub", "reserve", "mismatch"):
            parent = path[split - 1]
            child = (
                ("unused", int(args[0]))
                if name == "reserve"
                else path[split + int(name == "mismatch")]
            )
            edge = (parent, child)
            if parent not in internal:
                code = "ParentUnregistered"
            elif child in registered and parents.get(child) != parent:
                code = "ParentMismatch"
            elif child in blocked or edge in pending:
                code = "AlreadyRevoked"
            elif child in registered:
                blocked.add(child)
            elif sum(a == parent for a, _ in pending) >= x["max_quota"]:
                code = "CapExceeded"
            else:
                pending.add(edge)
        else:
            raise ValueError(op)
        receipts.append(code)

    j, t, v = x["leaf"], x["tool"], numbers(x["values"])
    path = paths[j]
    mode = x["mode"]
    c = counts[j]
    seq = 1 if mode in ("register", "repeat") else c + 1 + x["gap"]
    mask = sum(1 << a for a, b in enumerate(v) if b > high[j][a])
    # The request still contains every submitted value. Presentation material
    # only covers dimensions enabled for this tool. evaluate checks the raw input.
    enabled = x["l"] - int(t == x["unused_tool"])
    proof_mask = mask & ((1 << enabled) - 1)
    claimed = {"missing_mask": 0, "extra_mask": 1}.get(mode, proof_mask)
    failures = evaluate(j, t, v)
    if not x["trusted"]:
        failures["trust"] = "Trust"
    if x["destination"] != j % d:
        failures["domain"] = "Domain"
    if x["depth"] < k - 1:
        failures["depth"] = "Depth"
    if x["ts"] > x["expiry"]:
        failures["expired"] = "Time"
    for name in ("now", "commit"):
        if abs(x[name] - x["ts"]) > x["freshness"]:
            failures["freshness"] = "Time"
            break
    if seq != c + 1:
        failures["sequence"] = "State"
    if mode == "repeat":
        claimed = sum(1 << a for a, b in enumerate(high[j]) if b > 0)
    elif claimed != proof_mask:
        failures["mask"] = "RangeProof"
    needs_opening = t not in opened[j]
    supplied = {"missing_tool": False, "extra_tool": True}.get(mode, needs_opening)
    if supplied != needs_opening:
        failures["tool_opening"] = "Tool"
    presented = path[:-1] if mode == "role" else path
    root = presented[0][:2]
    version = int(mode == "prefix_root")
    if presented[-1] in internal:
        failures["role"] = "State"
    if root in roots and roots[root] != version:
        failures["prefix_root"] = "State"
    leaf_expiry = x["expiry"] + int(mode == "expiry_order")
    if leaf_expiry > x["expiry"]:
        failures["expiry_order"] = "Time"
    if mode == "slot":
        if not c % x["block"] or not 0 <= x["slot"] < len(path):
            raise ValueError("expected an existing in-block cursor")
        failures["slot_link"] = "Policy"
    if mode in ("signature", "hop_signature"):
        failures["signature"] = "Signature"
    if mode in ("cut", "race"):
        if failures:
            raise ValueError("interleaving requires an initially valid call")
        if mode == "race":
            admit(j, t, v)
        else:
            revoked.add(root)
        # Re-evaluate against the winning operation's committed state.
        failures.update(evaluate(j, t, v))
        if seq != counts[j] + 1:
            failures["sequence"] = "State"
        receipts.append("Ok" if mode == "cut" else "-")
        ops.append("interleave")
    ok = not failures
    if ok:
        admit(j, t, v)
    return dict(
        prefix_steps=len(ops),
        receipts=":".join(receipts) or "-",
        expected="accept" if ok else "reject",
        seq=seq,
        mask=mask,
        claimed=claimed,
        reasons=":".join(dict.fromkeys(failures.values())) or "-",
        violations=":".join(failures) or "-",
        violation_count=len(failures),
        kind="control" if ok else "single" if len(failures) == 1 else "combined",
        counts=vec(counts[i] for i in range(len(paths))),
        path_used=vec(used[p] for p in presented),
        delta=(
            (
                f"{'register' if not c else 'advance'}/{seq}/{vec(high[j])}/"
                f"{vec(sorted(opened[j]))}/{k}"
            )
            if ok
            else "unchanged"
        ),
    )
