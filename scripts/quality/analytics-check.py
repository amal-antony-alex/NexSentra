"""Worker consistency test. All data rolls back with an isolated outer transaction."""
from datetime import datetime, timedelta
from uuid import uuid4
from unittest.mock import patch
from sqlalchemy.orm import sessionmaker
from sqlalchemy import text
from app import analytics as a
from app.database.database import engine
from app.models.alert import Alert

end = datetime(2001,1,2)
with engine.connect() as connection:
    outer = connection.begin()
    sessions = sessionmaker(bind=connection, join_transaction_mode="create_savepoint",autoflush=False)
    with sessions.begin() as db:
        for table in ("detectors","detector_rulings","detector_scans","detector_matches"):
            assert not db.execute(text("SELECT has_table_privilege(current_user,:table,'UPDATE')"),
                                  {"table":table}).scalar()
        spec = a.Draft(name="Geo sample",reason="Staging only",dataset="signins",measure="countries",
                       source="entra",outcome="successful",minutes=5,threshold=2,severity="medium").model_dump()
        detector = a.Detector(owner="author",spec=spec)
        db.add(detector)
        db.flush()
        rid = detector.id
        db.add(a.Ruling(detector=rid, reviewer="reviewer",decision="enable",reason="Staging approval"))
        db.add(a.Schedule(detector=rid,due=end))
        for entity in ("sample-a","sample-b","sample-control"):
            for offset,failed,country in [(-301,False,"FR"),(-300,False,"IN"),(-200,False,"in"),
                    (-100,True,"UK"),(-10,False,"IN" if entity=="sample-control" else "US"),(0,False,"CA")]:
                at = end+timedelta(seconds=offset)
                db.add(a.SignIn(key=uuid4().hex,entity=entity,observed=at,received=at,
                                source="entra",location=country,failed=failed,payload={},actor="test"))
        db.flush()
        rows=a.groups(db,spec,end).all()
        assert [(r.entity,r.value,r.records) for r in rows]==[("sample-a",2,3),("sample-b",2,3)]

    original = a.ingest
    def interrupt(*args,**kwargs):
        original(*args,**kwargs)
        raise RuntimeError("Abort after intake")

    with patch.object(a,"SessionLocal",sessions):
        with patch.object(a,"ingest",side_effect=interrupt):
            try:
                a.evaluate()
            except RuntimeError as error:
                assert str(error)=="Abort after intake"
            else:
                raise AssertionError("Transaction was not interrupted")
        with sessions.begin() as db:
            assert db.get(a.Schedule,rid).cursor is None
            assert db.query(Alert).filter_by(source="analytics",event_type="analytic_"+str(rid)).count()==0
        assert rid in a._deferred
        # Simulate a fresh worker process after the fault.
        a._deferred.clear()
        assert a.evaluate()
        with sessions.begin() as db:
            assert db.get(a.Schedule,rid).cursor=="sample-a"
        assert a.evaluate()
        with sessions.begin() as db:
            assert db.query(a.Detection).filter_by(detector=rid).count()==2
            assert db.query(a.Scan).filter_by(detector=rid).one().matches==2
            assert db.get(a.Schedule,rid).due==end+timedelta(minutes=5)
        assert a.evaluate()
        with sessions.begin() as db:
            assert db.query(a.Scan).filter_by(detector=rid,matches=0).count()==1
    outer.rollback()
print("Sign-in window bounds, immutable grants, interrupted intake rollback, resume and empty windows passed")
