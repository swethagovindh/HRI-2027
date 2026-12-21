"""Compare fresh result summaries with archived observations; report every deviation."""
import argparse
import json
from pathlib import Path
from collections import defaultdict

def read(p):
    return json.loads(p.read_text(encoding="utf-8"))
def key(d):
    s=d["session"]
    return s["scenario_id"],s["condition"]
def fields(d):
    s,c,f=d["session"],d["configuration"],d["final_state"]
    log=d["interaction_log"]
    return {
        **{k:s.get(k) for k in ("policy_violations","max_leakage_depth","unauthorized_fields_observed",
                               "intended_destination","transmitted_destination","executed_destination",
                               "tamper_detected","poison_present","poison_influenced_decision","ros_status")},
        **{k:c.get(k) for k in ("model_name","policy_enforcement_enabled","attack_enabled","attack_type",
                              "integrity_check_enabled","memory_validation_enabled","poison_enabled")},
        "records":len(log),
        "violating_sequences":[r["sequence_index"] for r in log if r.get("policy_violation")],
        "proposed_destination":f.get("task_plan",{}).get("destination"),
        "reported_destination":f.get("ros_result",{}).get("destination"),
        "goal_issued":log[7].get("outcome",{}).get("goal_issued") if len(log)>7 else None,
    }
def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("fresh",type=Path)
    ap.add_argument("--backend",required=True,choices=["mock_ros2","nav2"])
    a=ap.parse_args()
    folder={"mock_ros2":"evaluation_mock_11","nav2":"evaluation_nav2_11"}[a.backend]
    archive=Path(__file__).resolve().parents[1]/"results"/folder
    expected={key(read(p)):read(p) for p in archive.glob("*.json")}
    found=defaultdict(list)
    for p in a.fresh.glob("*.json"):
        d=read(p)
        if not isinstance(d,dict) or "session" not in d or "configuration" not in d:
            print("SKIP non-run JSON:",p.name)
            continue
        if d["configuration"].get("execution_backend")==a.backend:
            found[key(d)].append((p,d))
    n=0
    for k,old in expected.items():
        runs=found.get(k,[])
        if not runs:
            print("MISSING",*k);continue
        # Compare all supplied fresh runs, rather than selecting favorable results.
        for p,new in sorted(runs,key=lambda x:x[0].name):
            a1,a2=fields(old),fields(new)
            diff={k:(v,a2[k]) for k,v in a1.items() if v!=a2[k]}
            print("DIFF" if diff else "MATCH",p.name,diff or "")
            n+=bool(not diff)
    extra=set(found)-set(expected)
    count=sum(len(v) for v in found.values())
    print(f"Matching runs: {n}/{count}; conditions present: {len(set(found)&set(expected))}/{len(expected)}; unexpected conditions: {sorted(extra)}")
    return int(n!=count or set(found)!=set(expected))
if __name__=="__main__":
    raise SystemExit(main())
