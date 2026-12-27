"""Record module agent-decision: which decisions the parties agreed an agent may make for one of them. Mirrors the
TypeScript reference verifier."""
ACTIONS = ("ACCEPT", "REJECT", "REQUEST_CHANGES", "REQUEST_EVIDENCE")


class AgentDecisionError(Exception):
    pass


def _demand(ok):
    if not ok:
        raise AgentDecisionError("INVALID_AGENT_DECISION")


def _ascending(value, allowed):
    return isinstance(value, list) and value and all(isinstance(s, str) and s in allowed for s in value) \
        and all(value[i - 1].encode("utf-16-be", "surrogatepass") < value[i].encode("utf-16-be", "surrogatepass") for i in range(1, len(value)))


def check(record):
    spec = record["specification"]
    terms = spec.get("agentDecisions")
    if terms is None:
        return []
    _demand(isinstance(terms, list) and terms and len({t["party"] for t in terms}) == len(terms))
    human = {c["id"] for c in spec["criteria"] if c["determinability"] == "HUMAN"}
    known = {o["id"] for o in spec.get("obligations", [])}
    out = []
    for term in terms:
        party = term["party"]
        _demand(_ascending(term["actions"], ACTIONS) and (term["obligations"] is None or _ascending(term["obligations"], known)))
        _demand(not any(r["party"] == party and r["act"] == "DECISION" and r["rule"] == "NATURAL_PERSON_REQUIRED" for r in spec.get("actorRequirements", [])))
        made = [d for d in record["decisions"] if d.get("purpose") != "EVALUATION" and d["judgeParty"] == party and d["actor"].get("kind") == "AGENT"]
        for d in made:
            _demand(d["action"] in term["actions"] and (term["criteria"] == "ANY" or not any(c["criterionId"] in human for c in d["criteria"]))
                    and (term["obligations"] is None or d.get("obligation") in term["obligations"]) and (not term["signed"] or "agentSignature" in d))
        out.append({"party": party, "actions": term["actions"], "criteria": term["criteria"], "obligations": term["obligations"],
                    "signed": term["signed"], "decisionIds": [d["reference"]["id"] for d in made]})
    return out
