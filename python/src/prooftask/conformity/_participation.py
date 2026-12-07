"""The record modules `participation` and `obligations` (TypeScript: participation.ts).

Participation: a general party list (each party with a side and a function) and the agreed rule for who confirms the agreement,
who may deliver and whose decisions count. Obligations: milestones or periods between the specification and the deliveries,
each with its own criteria, window and delivery thread. Mechanical rules the parties agreed; nothing here weighs a verdict.
"""
import re

SIDE_ROLE = {"DELIVERING": "FIRST_PARTY", "RECEIVING": "SECOND_PARTY", "NEITHER": "THIRD_PARTY"}
WINDOW_DAYS, TERM_DAYS, MAX_OBLIGATIONS = 180, 1827, 120
_DAY = 86400000
_FUNCTION = re.compile(r"^[A-Z][A-Z0-9_]{0,63}\Z")
_OBLIGATION_ID = re.compile(r"^[a-z][a-z0-9_-]{0,63}(#[0-9]{4}-[0-9]{2}-[0-9]{2})?\Z")
_KINDS = ("AGREEMENT", "DELIVERY", "DECISION", "EVALUATION")


def selected(selector):
    return selector["allOf"] if "allOf" in selector else selector["anyOf"]


def participation_rule(spec, parties, demand):
    """The agreed participation rule, or None for a record without the participation module (two parties by role)."""
    p = spec.get("participation")
    if p is None:
        demand(not any("side" in x or "function" in x for x in spec["parties"]), "INVALID_PARTY")
        return None
    for x in spec["parties"]:
        demand(x.get("side") in SIDE_ROLE and SIDE_ROLE[x["side"]] == x["role"] and isinstance(x.get("function"), str)
               and _FUNCTION.match(x["function"]) is not None, "INVALID_PARTY")

    def side(name):
        return [x for x in spec["parties"] if x.get("side") == name]
    for name in ("DELIVERING", "RECEIVING"):
        demand(len([x for x in side(name) if x["function"] == "LEAD"]) == 1, "INVALID_PARTICIPATION")

    def id_list(ids, role=None):
        demand(isinstance(ids, list) and len(ids) > 0 and len(set(ids)) == len(ids), "INVALID_PARTICIPATION")
        for i in ids:
            demand(i in parties, "ACT_PARTY_UNKNOWN")
            demand(role is None or parties[i] == role, "INVALID_PARTICIPATION")
        return set(ids)

    def selector(s, role):
        demand(isinstance(s, dict) and len(s) == 1, "INVALID_PARTICIPATION")
        return {"all": "allOf" in s, "ids": id_list(selected(s), role)}
    confirm_by = id_list(p["agreement"]["confirmBy"])
    for name in ("DELIVERING", "RECEIVING"):
        demand(next(x for x in side(name) if x["function"] == "LEAD")["id"] in confirm_by, "INVALID_PARTICIPATION")
    return {"confirmBy": confirm_by, "submitBy": selector(p["delivery"]["submitBy"], "FIRST_PARTY"),
            "decideBy": selector(p["decision"]["decideBy"], "SECOND_PARTY"), "selector": selector}


def obligation_rules(spec, criteria, rule, demand, require_time, epoch_ms):
    """The agreed obligations, or None without the obligations module. Every criterion belongs to at least one obligation."""
    items = spec.get("obligations")
    if items is None:
        return None
    demand(isinstance(items, list) and 0 < len(items) <= MAX_OBLIGATIONS and len({o["id"] for o in items}) == len(items), "INVALID_OBLIGATIONS")
    out, covered, first, last = {}, set(), "", ""
    for o in items:
        demand(_OBLIGATION_ID.match(o["id"]) is not None and (o["kind"] == "PERIOD") == ("#" in o["id"]) and isinstance(o["criteria"], list)
               and len(o["criteria"]) > 0 and len(set(o["criteria"])) == len(o["criteria"]) and all(c in criteria for c in o["criteria"]), "INVALID_OBLIGATIONS")
        w = o["window"]
        for t in (w["notBefore"], w["dueAt"], w["reviewBy"]):
            require_time(t)
        demand(w["notBefore"] < w["dueAt"] <= w["reviewBy"] and epoch_ms(w["dueAt"]) - epoch_ms(w["notBefore"]) <= WINDOW_DAYS * _DAY
               and epoch_ms(w["reviewBy"]) - epoch_ms(w["dueAt"]) <= WINDOW_DAYS * _DAY, "OBLIGATION_OUTSIDE_TERM")
        if not first or w["notBefore"] < first:
            first = w["notBefore"]
        if w["reviewBy"] > last:
            last = w["reviewBy"]
        submit_by = rule["selector"](o["submitBy"], "FIRST_PARTY")["ids"] if "submitBy" in o and rule is not None else None
        demand("submitBy" not in o or rule is not None, "INVALID_OBLIGATIONS")
        covered.update(o["criteria"])
        out[o["id"]] = {"criteria": set(o["criteria"]), "window": w, "submitBy": submit_by}
    demand(len(covered) == len(criteria) and epoch_ms(last) - epoch_ms(first) <= TERM_DAYS * _DAY,
           "OBLIGATION_OUTSIDE_TERM" if len(covered) == len(criteria) else "INVALID_OBLIGATIONS")
    return out


def check_delivery_party(d, rule, obligations, demand):
    demand(("obligation" not in d) == (obligations is None) and (obligations is None or d["obligation"] in obligations), "OBLIGATION_UNKNOWN")
    allowed = obligations[d["obligation"]]["submitBy"] if obligations is not None else None
    if allowed is None and rule is not None:
        allowed = rule["submitBy"]["ids"]
    if allowed is not None:
        demand(d["actor"]["partyId"] in allowed, "PARTICIPATION_RULE_UNSATISFIED")


def check_decision_party(d, delivery, rule, obligations, demand):
    demand(("obligation" not in d) == (obligations is None) and d.get("obligation") == delivery.get("obligation"), "OBLIGATION_UNKNOWN")
    evaluation = d.get("purpose") == "EVALUATION"
    if rule is not None and not evaluation:
        demand(d["actor"]["partyId"] in rule["decideBy"]["ids"], "PARTICIPATION_RULE_UNSATISFIED")
    if obligations is not None:
        scope, ids = obligations[d["obligation"]]["criteria"], [c["criterionId"] for c in d["criteria"]]
        demand(all(i in scope for i in ids) if evaluation else len(ids) == len(scope) and set(ids) == scope, "CRITERION_NOT_IN_OBLIGATION")


def issue_parties_ok(issue, parties, rule):
    """Known issues of a participation record name the responsible parties as a list; the role value BOTH is not used."""
    if rule is None:
        return "responsibleParties" not in issue and issue.get("responsibleParty") in ("FIRST_PARTY", "SECOND_PARTY", "BOTH")
    ids = issue.get("responsibleParties")
    return "responsibleParty" not in issue and isinstance(ids, list) and len(ids) > 0 and len(set(ids)) == len(ids) and all(i in parties for i in ids)


def threaded_history(record, rule, obligations, deliveries, decisions, demand):
    """The history machine of a record with either module (TypeScript: threadedHistory)."""
    threads = {}
    for key in (list(obligations) if obligations is not None else [""]):
        threads[key] = {"state": "OPEN", "deliveryId": None, "decisionId": None, "closedBy": None, "accepted": set()}
    agreed, roles = set(), {p["id"]: p["role"] for p in record["specification"]["parties"]}
    required = rule["confirmBy"] if rule is not None else {"FIRST_PARTY", "SECOND_PARTY"}
    state, barrier, delivery_id, decision_id = "OPEN", False, None, None
    for e in record["history"]:
        if e["kind"] not in _KINDS:
            barrier = True
            continue
        if barrier:
            continue
        if e["kind"] == "AGREEMENT":
            a = next(a for a in record["agreements"] if a["id"] == e["objectId"])
            key = a["actor"]["partyId"] if rule is not None else a["party"]
            demand(state == "OPEN" and key not in agreed and (rule is None or (key in rule["confirmBy"] and roles.get(key) == a["party"])),
                   "PARTICIPATION_RULE_UNSATISFIED" if rule is not None and key not in rule["confirmBy"] else "AGREEMENT_SEQUENCE_INVALID")
            agreed.add(key)
            if all(p in agreed for p in required):
                state = "AGREED"
            continue
        delivery = deliveries[e["objectId"]] if e["kind"] == "DELIVERY" else deliveries[decisions[e["objectId"]]["deliveryId"]]
        t = threads[delivery.get("obligation", "")]
        if e["kind"] == "DELIVERY":
            demand(state == "AGREED" and t["state"] in ("OPEN", "SUBMITTED", "CHANGES_REQUESTED", "AWAITING_EVIDENCE"), "DELIVERY_SEQUENCE_INVALID")
            demand(delivery["previousDeliveryId"] == t["deliveryId"] and delivery["respondsToDecisionId"] == t["closedBy"], "DELIVERY_RESPONSE_MISMATCH")
            t.update({"state": "SUBMITTED", "deliveryId": e["objectId"], "accepted": set()})
            delivery_id = e["objectId"]
            continue
        d = decisions[e["objectId"]]
        demand(state == "AGREED" and t["state"] == "SUBMITTED" and d["deliveryId"] == t["deliveryId"],
               "EVALUATION_SEQUENCE_INVALID" if e["kind"] == "EVALUATION" else "DECISION_SEQUENCE_INVALID")
        if e["kind"] == "EVALUATION":
            continue
        demand(d["actor"]["partyId"] not in t["accepted"], "DECISION_SEQUENCE_INVALID")
        t["decisionId"] = decision_id = e["objectId"]
        if d["action"] == "ACCEPT":
            t["accepted"].add(d["actor"]["partyId"])
            if rule is None or not rule["decideBy"]["all"] or all(p in t["accepted"] for p in rule["decideBy"]["ids"]):
                t["state"], t["closedBy"] = "CONFORM", e["objectId"]
        else:
            nxt = {"REJECT": "NONCONFORM", "REQUEST_CHANGES": "CHANGES_REQUESTED", "REQUEST_EVIDENCE": "AWAITING_EVIDENCE"}.get(d["action"])
            demand(nxt, "INVALID_DECISION_ACTION")
            t["state"], t["closedBy"] = nxt, e["objectId"]
    values = list(threads.values())
    closed = all(t["state"] in ("CONFORM", "NONCONFORM") for t in values)
    if barrier:
        current = "INDETERMINATE"
    elif state == "OPEN":
        current = "OPEN"
    elif obligations is not None:
        current = ("CONFORM" if all(t["state"] == "CONFORM" for t in values) else "NONCONFORM") if closed else "AGREED"
    else:
        current = "AGREED" if values[0]["state"] == "OPEN" else values[0]["state"]
    statuses = [{"obligation": k, "state": t["state"], "deliveryId": t["deliveryId"], "decisionId": t["decisionId"]} for k, t in threads.items()] if obligations is not None else []
    pending = []
    if rule is not None and rule["decideBy"]["all"]:
        # The decide-by order is the specification's selector order (TypeScript iterates the Set in insertion order).
        order = selected(record["specification"]["participation"]["decision"]["decideBy"])
        for k, t in threads.items():
            if t["state"] == "SUBMITTED" and t["accepted"]:
                row = {"deliveryId": t["deliveryId"]}
                if obligations is not None:
                    row["obligation"] = k
                row["missing"] = [p for p in order if p not in t["accepted"]]
                pending.append(row)
    return {"state": current, "deliveryId": delivery_id, "decisionId": decision_id, "agreed": not barrier and state != "OPEN",
            "statuses": statuses, "pending": pending, "threads": threads}
