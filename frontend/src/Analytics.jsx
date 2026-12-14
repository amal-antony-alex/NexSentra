import { useState, useEffect } from 'react'

const utc=s=>s?new Date(s+'Z').toLocaleString():'—'
const names={records:'Records',countries:'Distinct countries',sources:'Distinct sources',event_types:'Distinct event types'}
const states={enable:'Active',disable:'Disabled',reject:'Rejected',pending:'Pending review'}

function Builder({save}){
  const [dataset,choose]=useState('alerts')
  const [measure,setMeasure]=useState('records')
  const alerts=dataset!=='signins'
  return <form onSubmit={async e=>{
    e.preventDefault()
    const form=e.currentTarget
    const d=Object.fromEntries(new FormData(form))
    const ok=await save('/analytics',{...d,threshold:Number(d.threshold),minutes:Number(d.minutes),
      excluded:d.excluded.split(',').map(v=>v.trim()).filter(Boolean)})
    if(ok){form.reset();choose('alerts');setMeasure('records')}
  }}>
    <h3>Propose a scheduled rule</h3>
    <p>Group by entity and count matching records received during each interval. Leave filters blank to match all values.</p>
    <div className="bar">
      <label>Rule name <input name="name" minLength={3} maxLength={100} required/></label>
      <label>Dataset <select name="dataset" value={dataset} onChange={e=>{choose(e.target.value);setMeasure('records')}}>
        <option value="alerts">Alerts</option><option value="events">Provider events</option><option value="signins">Sign-ins</option></select></label>
      <label>Count <select name="measure" value={measure} onChange={e=>setMeasure(e.target.value)}>
        {['records','sources',alerts?'event_types':'countries'].map(k=><option key={k} value={k}>{names[k]}</option>)}
      </select></label>
      <label>At least <input type="number" name="threshold" min={2} max={100000} defaultValue={3} required/></label>
      <label>Interval <select name="minutes">{[5,10,15,30,60].map(m=><option value={m} key={m}>{m} min</option>)}</select></label>
      <label>Severity <select name="severity" defaultValue="medium">{['low','medium','high','critical'].map(s=><option key={s}>{s}</option>)}</select></label>
    </div>
    <div className="bar">
      {measure!=='sources'&&<label>Source {alerts?<input name="source" pattern="[a-z0-9_.\-]*"/>:
        <select name="source"><option value="">All</option><option>entra</option><option>cloudtrail</option></select>}</label>}
      {alerts?(measure!=='event_types'&&<label>Event type <input name="event_type" pattern="[a-z0-9_.\-]*"/></label>):
        <label>Outcome <select name="outcome"><option>all</option><option>successful</option><option>failed</option></select></label>}
      {dataset==='events'&&<label>Account or log scope <input name="scope" maxLength={250}/></label>}
      <label>Excluded entities <input name="excluded" placeholder="Comma-separated"/></label>
      <label>Reason <input required name="reason" minLength={5} maxLength={500}/></label>
      <button className="primary">Submit detector</button>
    </div>
  </form>
}

function Rule({data,call,save,role,Table,open}){
  const {rule:r,reviews,schedule,output}=data
  const [result,set]=useState()
  const [error,fail]=useState('')
  const s=r.spec
  const state=reviews.at(-1)?.decision||'pending'
  const path='/analytics/'+r.id
  async function load(part){
    try{fail('');set(await call(path+'/'+part))}catch(e){fail(e.message)}
  }
  return <div className="card">
    <div className="bar"><h3>#{r.id} {s.name} · {states[state]}</h3>
      <button onClick={()=>load('preview')}>Preview matches</button>
      <button onClick={()=>load('history')}>Run history</button></div>
    <p>{s.dataset} · {names[s.measure]} ≥ {s.threshold} per entity in {s.minutes} min · {s.severity}</p>
    <p>Source {s.source||'any'} · {s.dataset!=='signins'?'Event '+(s.event_type||'any'):'Outcome '+s.outcome} · Scope {s.scope||'any'} · Excluded {s.excluded.join(', ')||'none'}</p>
    <p>Routing source <code>analytics</code> · Event <code>{output}</code>{schedule?.due?' · Next window ends '+utc(schedule.due):''}</p>
    <p>{r.owner} · {s.reason}</p>
    {reviews.map(v=><p key={v.id}>{utc(v.created)} · {v.reviewer} · {v.decision} · {v.reason}</p>)}
    {error&&<p role="alert">{error}</p>}
    {result?.rows&&<><h4>Preview through {utc(result.until)}</h4>
      <Table rows={result.rows.map(v=>({...v,earliest:utc(v.earliest)}))} cols={['entity','value','records','earliest']}/>
      {result.more&&<p>First 25 matching entities shown.</p>}</>}
    {result?.scans&&<><h4>Recent windows</h4>
      <Table rows={result.scans.map(v=>({...v,until:utc(v.until),finished:utc(v.finished)}))} cols={['until','finished','matches','status']}/>
      <h4>Latest matches</h4><Table rows={result.matches.map(v=>({...v,until:utc(v.until)}))}
        cols={['case','alert','entity','value','until']} open={r=>open(r.case)}/></>}
    {role==='contributor'&&['pending','enable'].includes(state)&&<form key={state} onSubmit={e=>{
      e.preventDefault()
      save(path+'/reviews',Object.fromEntries(new FormData(e.currentTarget)))
    }}>
      <div className="bar"><select name="decision" aria-label="Detector decision" required defaultValue="">
        <option value="" disabled>Choose decision</option>
        {(state==='pending'?['enable','reject']:['disable']).map(d=><option key={d}>{d}</option>)}</select>
        <input name="reason" placeholder="Detector review rationale" minLength={5} required/>
        <button>Record detector decision</button></div>
    </form>}
  </div>
}

export default function Analytics({call,role,Table,open}){
  const [rows,setRows]=useState([])
  const [offset,page]=useState(0)
  const [error,fail]=useState('')
  const [epoch,reload]=useState(0)
  useEffect(()=>{
    let active=true
    call('/analytics?offset='+offset).then(v=>{if(active)setRows(v)}).catch(e=>{if(active)fail(e.message)})
    return ()=>{active=false}
  },[call,offset,epoch])
  async function save(path,payload){
    try{await call(path,payload);fail('');if(path==='/analytics')page(0);reload(v=>v+1);return true}
    catch(e){fail(e.message);return false}
  }
  return <>
    <div className="bar"><h2>Scheduled detections</h2><button onClick={()=>reload(v=>v+1)}>Refresh detectors</button></div>
    <p>Preview the last interval before enabling a rule. The first scan includes the interval before approval. Manage response routing separately under Playbooks.</p>
    {role==='owner'&&<Builder save={save}/>}
    {error&&<p role="alert">{error}</p>}
    {!rows.length&&<p>No detectors on this page.</p>}
    {rows.map(data=><Rule key={data.rule.id} {...{data,call,save,role,Table,open}}/>)}
    <div className="bar"><button disabled={!offset} onClick={()=>page(offset-25)}>Previous detectors</button>
      <button disabled={rows.length<25} onClick={()=>page(offset+25)}>More detectors</button></div>
  </>
}
