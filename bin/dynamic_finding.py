"""Dynamic Finding alert action: one finding per row or group, or a risk event when the condition is not met."""
import sys, json, gzip, csv, time, re
import urllib.request, urllib.parse, ssl

URG = {"critical", "high", "medium", "low", "informational"}


def sub(template, row):
    return re.sub(r"\$result\.([A-Za-z0-9_.]+)\$", lambda m: str(row.get(m.group(1), "")), template or "")


def pick(value, row):
    """A parameter is either a literal or the name of a result field."""
    return str(row.get(value, value)) if value else ""


def kv(d):
    return ", ".join('{}="{}"'.format(k, str(v).replace('"', "'")) for k, v in d.items() if v not in (None, ""))


def post(cfg, index, source, raw):
    url = "{}/services/receivers/simple?{}".format(cfg["server_uri"], urllib.parse.urlencode(
        {"index": index, "sourcetype": "stash", "source": source}))
    req = urllib.request.Request(url, data=raw.encode("utf-8"), method="POST",
                                 headers={"Authorization": "Splunk " + cfg["session_key"]})
    ctx = ssl.create_default_context()
    if "127.0.0.1" in url or "localhost" in url:
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE  # local splunkd uses its own certificate
    urllib.request.urlopen(req, context=ctx, timeout=30).read()


def main():
    cfg = json.loads(sys.stdin.read())
    p = cfg.get("configuration", {})
    with gzip.open(cfg["results_file"], "rt", newline="") as f:
        rows = [r for r in csv.DictReader(f)]
    groups = {}
    keys = [k.strip() for k in p.get("group_by", "").split(",") if k.strip()]
    for r in rows:
        groups.setdefault(tuple(r.get(k, "") for k in keys) if keys else id(r), []).append(r)
    made = risk = 0
    for members in groups.values():
        r = dict(members[0])
        cond_f = p.get("condition_field", "")
        if cond_f and str(r.get(cond_f, "")) != p.get("condition_value", ""):
            post(cfg, "risk", "dynamic_finding_risk", kv({
                "search_name": cfg.get("search_name"), "risk_object": r.get(p.get("risk_object_field", "risk_object"), ""),
                "risk_object_type": p.get("risk_object_type", "system"), "risk_score": p.get("risk_score", "20"),
                "risk_message": sub(p.get("title"), r), "_time": int(time.time())}))
            risk += 1
            continue
        urg = pick(p.get("urgency_field"), r).lower()
        post(cfg, "notable", "dynamic_finding:" + cfg.get("search_name", ""), kv({
            "_time": int(time.time()), "search_name": cfg.get("search_name"), "rule_name": sub(p.get("title"), r),
            "rule_title": sub(p.get("title"), r), "status": pick(p.get("status"), r) or "1",
            "urgency": urg if urg in URG else "medium", "owner": pick(p.get("owner"), r),
            "next_steps": sub(p.get("next_steps"), r), "annotations.mitre_attack": pick(p.get("mitre"), r),
            "grouped_count": len(members), **{k: v for k, v in r.items() if not k.startswith("__mv_")}}))
        made += 1
    print("INFO dynamic_finding created {} findings and {} risk events".format(made, risk), file=sys.stderr)


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--execute":
        try:
            main()
        except Exception as e:
            print("ERROR dynamic_finding failed: {}".format(e), file=sys.stderr)
            sys.exit(2)
