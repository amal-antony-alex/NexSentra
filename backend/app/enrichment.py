from concurrent.futures import ThreadPoolExecutor
from datetime import datetime,timedelta
from ipaddress import ip_address
import os
import requests
from app.models.workflow import Evidence
from app.models.alert import Alert
from app.models.threat_intelligence import ThreatIntelligence
from sqlalchemy import func
from app.reference import lookup, GROUPS
from app.services.ioc_extraction_service import extract_iocs
from app.services.threat_intelligence_service import (enrich_ip_reputation, enrich_domain_reputation,
    enrich_hash_reputation, enrich_url_reputation)

pool = ThreadPoolExecutor(max_workers=8)


def fetch(kind, value):
    try:
        if kind=="context":
            url=os.getenv("CONTEXT_URL","")
            if not url.startswith("https://") or not os.getenv("CONTEXT_TOKEN"):
                return {"provider":"unconfigured"}
            res=requests.post(url,json=value,headers={"Authorization":"Bearer "+os.environ["CONTEXT_TOKEN"]},
                              timeout=5,allow_redirects=False)
            if res.status_code==200 and isinstance(res.json(),dict):
                return {**res.json(),"provider":"connected"}
            return {"provider":"unavailable"}
        if kind=="ips" and not ip_address(value).is_global:
            return {"ioc_type":"ip","ioc_value":value,"source":"Internal","reputation":"unknown"}
        if kind=="urls" and ("?" in value or "@" in value or "#" in value):
            return {"ioc_type":"url","ioc_value":value,"source":"Local only","reputation":"unknown"}
        return {"ips":enrich_ip_reputation,"domains":enrich_domain_reputation,
                "hashes":enrich_hash_reputation,"urls":enrich_url_reputation}[kind](value)
    except (requests.RequestException,KeyError,TypeError,ValueError):
        return {"provider":"unavailable"} if kind=="context" else {
            "ioc_type":kind[:-1],"ioc_value":value,"source":"Unavailable","reputation":"unknown"}


def enrich(db, entity, event, payload):
    iocs=extract_iocs(event["raw_log"][:32768])
    valid=set()
    for ip in [event["source_ip"],event["destination_ip"],*iocs["ips"]]:
        try:
            valid.add(str(ip_address(ip)))
        except ValueError:
            continue
    iocs["ips"]=sorted(valid)
    iocs["hashes"]=sorted({h.lower() for h in iocs["hashes"]})
    history=db.query(Evidence).join(Alert,Alert.id==Evidence.id).filter(
        Evidence.entity==entity,Alert.created_at>=datetime.utcnow()-timedelta(days=30)).order_by(Alert.id.desc()).limit(100).all()
    fields=payload.get("attributes",{})
    if not isinstance(fields,dict):
        fields={}
    related=dict(db.query(ThreatIntelligence.ioc_value,func.count(func.distinct(Evidence.entity))).join(
        Evidence,Evidence.id==ThreatIntelligence.alert_id).filter(
        ThreatIntelligence.ioc_value.in_([v for group in iocs.values() for v in group[:4]]),
        ThreatIntelligence.enriched_at>=datetime.utcnow()-timedelta(days=30)
    ).group_by(ThreatIntelligence.ioc_value).all())
    future=pool.submit(fetch,"context",{"entity":entity,"source_ip":event["source_ip"],"event_type":event["event_type"],"indicators":{k:v[:4] for k,v in iocs.items()}})
    jobs=[(k,pool.submit(fetch,k,v)) for k,values in iocs.items() for v in values[:4] if len(v.encode())<=900]
    assets,hits=lookup(db,entity,iocs)
    intel={k:[] for k in iocs}
    for k,job in jobs:
        intel[k].append(job.result())
    for hit in hits:
        group=hit["category"]
        intel[group].append(dict(ioc_type=GROUPS[group],ioc_value=hit["value"],
            reputation=hit["reputation"],source=hit["source"],confidence_score=0))
    provider=future.result()
    ctx={**fields,**provider}
    ctx["automation_authorized"]=(provider.get("automation_authorized") is True
        and provider.get("entity")==entity and provider.get("source_ip")==event["source_ip"]
        and provider.get("event_type")==event["event_type"]
        and fields.get("criticality","low")=="low" and fields.get("privilege","standard")=="standard") and all(
        k in provider for k in ("criticality","privilege","verdict")) and all(
        provider.get(k)==ctx.get(k) for k in ("message_ids","sender","affected_users","geo_anomaly","mfa","clicked"))
    ctx["benign_confirmed"]=(provider.get("verdict")=="benign" and provider.get("criticality")=="low"
        and provider.get("privilege")=="standard" and provider.get("entity")==entity
        and provider.get("event_type")==event["event_type"] and provider.get("source_ip")==event["source_ip"]
        and fields.get("criticality","low")=="low" and fields.get("privilege","standard")=="standard")
    ctx["trusted_verdict"]=provider.get("verdict") if provider.get("provider")=="connected" else None
    ctx["breach_suspected"] = (provider.get("provider") == "connected"
        and provider.get("breach_suspected") is True and provider.get("entity") == entity
        and provider.get("event_type") == event["event_type"] and provider.get("source_ip") == event["source_ip"])
    ctx["prevalence_30d"]=related
    ctx["inventory"]=assets
    ctx["feed_hits"]=hits
    for field,important in (("criticality","production"),("privilege","admin")):
        if any(str(item.get(field,"")).lower()==important for item in [fields,provider,*assets]):
            ctx[field]=important
    ctx["production_admin"]=ctx.get("criticality")=="production" and ctx.get("privilege")=="admin"
    if any(a["criticality"]!="low" or a["privilege"]!="standard" for a in assets):
        ctx["automation_authorized"]=ctx["benign_confirmed"]=False
    ctx["previous_alerts"]=[e.id for e in history]
    ctx["locations"]=sorted({str(e.context["location"]) for e in history if e.context.get("location")})
    ctx["new_location"]=bool(ctx.get("location") and ctx["locations"] and str(ctx["location"]) not in ctx["locations"])
    ctx["malicious"]=ctx["trusted_verdict"]=="malicious" or any(x["reputation"]=="malicious" for group in intel.values() for x in group) or ctx.get("sandbox_verdict")=="malicious"
    ctx["limited"]=sum(map(len,iocs.values()))>len(jobs) or len(event["raw_log"])>32768
    return ctx,intel
