"""Reconcile evidence-backed candidate cases; never invent transitive edges."""
from datetime import datetime, timezone
from uuid import uuid4

from app.models.event import EventRecord
from app.models.workspace import Incident, Workspace
from app.services.investigation import assess
from app.intelligence.runtime import RuntimeCatalog


def append_event(workspace: Workspace, event: EventRecord, intelligence: RuntimeCatalog | None = None) -> Workspace:
    if len(workspace.events) >= 50:
        raise ValueError("Workspace limit reached")
    records = [*workspace.events, event]
    result = assess(records, intelligence)
    by_id = {e.event_id: e for e in records}
    # Each connected component is a candidate grouping of direct edges only.
    neighbors = {}
    for link in result.candidate_links:
        neighbors.setdefault(link.left_event_id, set()).add(link.right_event_id)
        neighbors.setdefault(link.right_event_id, set()).add(link.left_event_id)
    groups = []
    remaining = set(neighbors)
    while remaining:
        root = min(remaining, key=str)
        group, frontier = set(), [root]
        while frontier:
            node = frontier.pop()
            if node not in group:
                group.add(node)
                frontier.extend(neighbors[node] - group)
        remaining -= group
        groups.append([i for i in result.event_ids if i in group])

    now = datetime.now(timezone.utc)
    incidents = []
    for group in groups:
        prior = sorted(
            [case for case in workspace.incidents if set(case.event_ids).intersection(group)],
            key=lambda c: (c.created_at, str(c.incident_id)),
        )
        if prior and set(prior[0].event_ids) == set(group):
            # A new unrelated event must not alter the existing case.
            incidents.append(prior[0])
            continue
        winner = prior[0] if prior else None
        lineage = {i for case in prior for i in case.superseded_ids}
        lineage.update(case.incident_id for case in prior[1:])
        incidents.append(Incident(
            incident_id=winner.incident_id if winner else uuid4(),
            created_at=winner.created_at if winner else now,
            updated_at=now, event_ids=group,
            priority=assess([by_id[i] for i in group]).priority,
            # New evidence reopens a reviewed/closed case for review.
            status="candidate", superseded_ids=sorted(lineage, key=str),
        ))
    incidents.sort(key=lambda case: (case.created_at, str(case.incident_id)))
    return workspace.model_copy(update={
        "revision": workspace.revision + 1,
        "events": records, "assessment": result, "incidents": incidents,
    })
