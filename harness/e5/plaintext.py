def numbers(value):
    return list(map(int, value.split(":")))


def vec(values):
    return ":".join(map(str, values))


def topology(x):
    f, d, k, split = (x[key] for key in ("f", "domains", "k", "split"))
    limits, trunk = numbers(x["quotas"]), numbers(x["trunk"])
    if not (
        1 <= split < k
        and 1 <= d <= f
        and len(limits) == f * x["roots"]
        and len(trunk) == split
        and all(0 < q <= x["max_quota"] for q in trunk + limits)
    ):
        raise ValueError("invalid fixture geometry")
    paths, grants = [], {}
    for j, budget in enumerate(limits):
        path = []
        for h in range(k):
            node = (j % d, j // f, h, None if h < split else j)
            quota = trunk[h] if h < split else budget
            width = x["tools"] if h >= x["restrict"] else x["tools"] + 1
            upper = x["upper"]
            if h == k - 1:
                width, upper = x["leaf_tools"], x["leaf_upper"]
            grants[node] = (quota, upper, width)
            path.append(node)
        paths.append(path)
    return paths, grants, trunk, limits


def slot_owner(x, j, h, block):
    # Labels denote logical allocations. Physical positions remain private to Rust.
    if x["collision"] and j == x["leaf"] and h + 1 == x["split"] and block == 1:
        return (0, 0)
    return j, block
