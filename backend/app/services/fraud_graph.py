"""Explain existing direct evidence and select bounded chronological review paths.

No inferred edge, actor, attack stage, loss, or new membership. A path is a
sequence of reported observations with a direct match between every adjacent pair.
"""
from collections import defaultdict
from hashlib import sha256

from app.models.fraud_graph import (
    FraudGraphAssessment, GraphComponent, GraphHop, GraphMatchPath,
    GraphNode, GraphStage, NearbyReport, ReviewPath, SeparateObservation,
)

PATH_WINDOW = 3600
MAX_PATH_EVENTS = 6
MAX_PATHS = 8
ATTENTION_CODES = {"sensitive_request", "reported_disclosure", "reported_install_request"}
STAGES = {
    "reported_link": "link_reported",
    "mail_auth_anomaly": "mail_auth_anomaly",
    "sensitive_request": "sensitive_request",
    "reported_disclosure": "reported_disclosure",
    "reported_payment_request": "payment_request",
    "reported_install_request": "installation_request",
    "reported_transaction_status": "transaction_status",
}


def _key(ids):
    return sha256("|".join(map(str, ids)).encode()).hexdigest()[:20]


def _span(a, b, by_id):
    return (by_id[b].occurred_at - by_id[a].occurred_at).total_seconds()


def _reachable(start, neighbors, excluded=None):
    reached, todo = set(), [start]
    while todo:
        node = todo.pop()
        if node == excluded or node in reached:
            continue
        reached.add(node)
        todo.extend(neighbors[node] - reached)
    return reached


def _representative_paths(group, forward, by_id, order, attention):
    """One best cue-containing path per start, then cover distinct direct hops.

    Dynamic programming retains at most one path per (end, cue-present) per
    length and start. This is a deterministic representative selection, not
    exhaustive enumeration or a probability/risk ranking.
    """
    def rank(path):
        return (-len(path), -len({by_id[e].event_type for e in path}),
                -sum(e in attention for e in path), _span(path[0], path[-1], by_id),
                tuple(order[e] for e in path))

    representatives = []
    for start in group:
        states = {(start, start in attention): (start,)}
        best = None
        for _ in range(1, MAX_PATH_EVENTS):
            next_states = {}
            for (last, has_attention), path in states.items():
                for nxt in forward.get(last, ()):
                    if _span(start, nxt, by_id) > PATH_WINDOW:
                        continue
                    candidate = (*path, nxt)
                    key = (nxt, has_attention or nxt in attention)
                    if key not in next_states or rank(candidate) < rank(next_states[key]):
                        next_states[key] = candidate
            if not next_states:
                break
            for (_, has_attention), path in next_states.items():
                if has_attention and (best is None or rank(path) < rank(best)):
                    best = path
            states = next_states
        if best:
            representatives.append(best)
    # Select representative branches with at least one new adjacent edge.
    selected, covered = [], set()
    for path in sorted(representatives, key=rank):
        edges = set(zip(path, path[1:]))
        if edges - covered and len(selected) < MAX_PATHS:
            selected.append(path)
            covered.update(edges)
    return selected, len(representatives) - len(selected)


def assess_fraud_graph(events, detections, links, attack_sense):
    by_id = {e.event_id: e for e in events}
    order = {e.event_id: i for i, e in enumerate(events)}
    attention = {d.event_id for d in detections if any(f.code in ATTENTION_CODES for f in d.findings)}
    hypotheses = defaultdict(list)
    for h in attack_sense.hypotheses:
        hypotheses[h.anchor.event_id].append(h.hypothesis_id)
    nodes = []
    for d in detections:
        event = by_id[d.event_id]
        stages = [GraphStage(code="website_report", evidence_fields=["source.url"])] if event.event_type == "web" else []
        stages.extend(GraphStage(code=STAGES[f.code], finding_code=f.code, evidence_fields=f.evidence_fields)
                      for f in d.findings if f.code in STAGES)
        if not stages:
            stages.append(GraphStage(code="channel_report", evidence_fields=["source.channel"]))
        nodes.append(GraphNode(event_id=event.event_id, channel=event.event_type,
                               occurred_at=event.occurred_at, stages=stages,
                               hypothesis_ids=hypotheses[event.event_id]))

    neighbors, forward, edge_map = defaultdict(set), defaultdict(list), {}
    for link in links:
        a, b = link.left_event_id, link.right_event_id
        neighbors[a].add(b)
        neighbors[b].add(a)
        edge_map[(a, b)] = link
        # CE-04 sorts by occurrence time then ID. Equal times provide no order.
        if _span(a, b, by_id) > 0:
            forward[a].append(b)

    components = []
    remaining = set(neighbors)
    while remaining:
        root = min(remaining, key=lambda i: order[i])
        member_set = _reachable(root, neighbors)
        remaining -= member_set
        group = sorted(member_set, key=lambda i: order[i])
        edges = [l for l in links if l.left_event_id in member_set and l.right_event_id in member_set]
        bridge_nodes = []
        for node in group:
            other = next(e for e in group if e != node)
            if len(_reachable(other, neighbors, excluded=node)) < len(group) - 1:
                bridge_nodes.append(node)
        paths, omitted = _representative_paths(group, forward, by_id, order, attention)
        reviews = []
        for path in paths:
            hops = []
            for a, b in zip(path, path[1:]):
                link = edge_map[(a, b)]
                hops.append(GraphHop(from_event_id=a, to_event_id=b, gap_seconds=link.gap_seconds,
                                     matches=[GraphMatchPath(kind=m.kind, from_field=m.left.field_path,
                                                             to_field=m.right.field_path) for m in link.matches]))
            reviews.append(ReviewPath(path_id=_key(path), event_ids=list(path), hops=hops,
                                      span_seconds=_span(path[0], path[-1], by_id),
                                      attention_event_ids=[e for e in path if e in attention],
                                      channel_count=len({by_id[e].event_type for e in path})))
        span = _span(group[0], group[-1], by_id)
        components.append(GraphComponent(
            component_key=_key(group), event_ids=group, direct_edge_count=len(edges),
            non_direct_pair_count=len(group)*(len(group)-1)//2-len(edges),
            equal_time_edge_count=sum(1 for l in edges if l.gap_seconds == 0),
            span_seconds=span, spans_path_window=span > PATH_WINDOW,
            bridge_event_ids=bridge_nodes, review_paths=reviews, omitted_representative_count=omitted,
        ))

    separate = []
    for event in events:
        if event.event_id in neighbors:
            continue
        # Only show nearby preceding attention reports for otherwise separate
        # transaction observations. The recorded time gap is not a graph edge.
        nearby = []
        if event.event_type == "transaction":
            for prior in events:
                gap = _span(prior.event_id, event.event_id, by_id)
                if prior.event_id in attention and prior.event_type != "transaction" and 0 < gap <= 1800:
                    nearby.append(NearbyReport(event_id=prior.event_id, gap_seconds=gap))
            nearby.sort(key=lambda item: (item.gap_seconds, order[item.event_id]))
        separate.append(SeparateObservation(event_id=event.event_id, preceding_attention_reports=nearby[:5],
                                            omitted_preceding_count=max(0, len(nearby)-5)))

    return FraudGraphAssessment(nodes=nodes, components=components, separate_observations=separate,
                                limitations=[
        "Components group existing direct matches only; membership does not establish a common attacker, fraud or confirmed incident.",
        "Review paths show strictly increasing reported times, at most six reports in sixty minutes, with a direct match at each hop and a reported attention cue. They are representative, not exhaustive, causal or inferred attack stages.",
        "Equal-time direct matches cannot establish chronological order. Indirect pairs are not new edges.",
        "Bridge reports and long-span components merit review; shared or spoofed identifiers may be benign or misleading.",
        "Nearby separate transactions remain disconnected; timing alone does not establish an authorized or unauthorized payment, loss or a link.",
        "No scoring, protective alert changes, external lookups, new identity attribution or AI model inference.",
    ])
