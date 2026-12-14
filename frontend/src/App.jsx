import {Admin,Brand,Login,Overview} from './Console.jsx'
import { useEffect, useState } from 'react'
import './App.css'
import Events,{SourceRecord} from './Events.jsx'
import Behavior from './Behavior.jsx'
import Analytics from './Analytics.jsx'
import Reviews from './Reviews.jsx'
import Performance from './Performance.jsx'
import Rules from './Rules.jsx'
import Intelligence from './Intelligence.jsx'

const api = import.meta.env.VITE_API_BASE || 'http://127.0.0.1:8000/api'
const pages = ['Incidents','Alerts','Approvals','Events','Behavior','Analytics','Intelligence','Playbooks','Audit log','Delivery','Performance','Reviews']
const label = s => s?.replaceAll('_',' ')
const date = s => s ? new Date(s+'Z').toLocaleString() : '—'

async function call(path,body){
  const response=await fetch(api+path,{headers:{...(sessionStorage.keyValue?{Authorization:'Bearer '+sessionStorage.keyValue}:{'X-NexSentra':'console'}),'Content-Type':'application/json'},
    method:body?'POST':'GET',body:body?JSON.stringify(body):undefined})
  if(!response.ok){
    const d=await response.json().catch(()=>({}))
    if(response.status===401) throw new Error('Sign in to continue')
    throw new Error(typeof d.detail==='string'?d.detail:('Request failed · '+response.status))
  }
  return path.endsWith('/report')?response.blob():response.json()
}

function Table({rows,cols,open}){
  if(!rows.length)return <p className="empty">No matching records</p>
  return <div className="scroll"><table><thead><tr>{cols.map(k=><th key={k}>{label(k)}</th>)}</tr></thead>
  <tbody>{rows.map((r,i)=><tr key={i}>{cols.map((k,j)=><td key={k}>{j===0&&open?
  <button className="link" onClick={()=>open(r)}>{r[k]}</button>:k==='priority'?<b className={r[k]}>{r[k]}</b>:String(r[k]??'—')}</td>)}</tr>)}</tbody></table></div>
}

function Investigation({evidence,open}){
  const [selected,setSelected]=useState('')
  const [raw,setRaw]=useState(null)
  const snapshots=evidence.filter(e=>Array.isArray(e.context?.investigation?.shared)
    &&Array.isArray(e.context.investigation.previous)&&Array.isArray(e.context.investigation.signins)
    &&Array.isArray(e.context.investigation.authentication)).sort((a,b)=>b.id-a.id)
  const item=snapshots.find(e=>String(e.id)===selected)||snapshots[0]
  if(!item)return null
  const s=item.context.investigation
  const links=(rows,more,cols)=>rows.length?<><Table rows={rows.map(r=>({...r,last_seen:date(r.last_seen)}))}
    cols={cols} open={r=>open(r.case)}/>{more&&<p>Showing the ten most recent matches.</p>}</>:<p>No matching cases.</p>
  async function inspect(row){
    try{
      if(!/^[a-f0-9]{64}$/.test(row.key))throw new Error('Invalid sign-in reference')
      const result=await call('/signins/'+row.key)
      setRaw({id:item.id,value:result.payload})
    }catch(e){setRaw({id:item.id,value:e.message})}
  }
  return <div className="card">
    <div className="bar"><b>Investigation context</b>
      <select aria-label="Evidence snapshot" value={item.id} onChange={e=>{setSelected(e.target.value);setRaw(null)}}>
        {snapshots.map(e=><option key={e.id} value={e.id}>Alert #{e.id}</option>)}
      </select></div>
    <p>{item.entity} · {s.mode} · Captured {date(s.captured)}</p>
    <details open={s.shared.length>0}><summary>Other entities sharing indicators</summary>
      <p>Matching cases received in the preceding 30 days. A shared indicator alone does not establish compromise.</p>
      {links(s.shared,s.shared_more,['case','entity','indicator','stage','last_seen'])}</details>
    <details><summary>Earlier cases for this entity</summary>
      <p>Same response mode, preceding 30 days. Stages reflect the snapshot time.</p>
      {links(s.previous,s.previous_more,['case','stage','last_seen'])}</details>
    <details><summary>Sign-in activity</summary>
      <p>Forwarded sign-ins for this identifier during the 30 days before {date(s.observed)}.</p>
      {s.authentication.length?<><Table rows={s.authentication} cols={['source','outcome','count']}/>
        <p>Select a time to inspect one of the ten most recent records.</p>
        <Table rows={s.signins.map(r=>({...r,observed:date(r.observed)}))} cols={['observed','source','outcome','location']} open={inspect}/>
        {raw?.id===item.id&&<pre>{JSON.stringify(raw.value,null,2)}</pre>}</>:<p>No matching sign-ins.</p>}
    </details>
  </div>
}

function Case({record,refresh,close,role,templates,open}){
  const {incident:i,flow:f,alerts,evidence,intelligence,timeline,jobs,steps}=record
  const [error,setError]=useState('')
  const [busy,setBusy]=useState(false)
  const [comment,setComment]=useState('')
  const [actionId,setActionId]=useState('')
  const [template,setTemplate]=useState('')
  const [classification,setClassification]=useState('true_positive')
  const canDecide=['analyst','ciso','admin'].includes(role)
  const actions={pending:['approve','reject','escalate'],investigating:['review','escalate'],escalated:['review'],isolated:['remediate'],remediation:['recover'],recovery_review:['close','escalate'],failed:['retry']}
  async function act(action){
    setBusy(true)
    try{
      await call('/cases/'+i.id+'/decisions',{action,revision:f.revision,comment,classification,template:template||null,provider_action_id:actionId||null})
      await refresh()
      setComment('')
      setError('')
    }catch(e){setError(e.message)}finally{setBusy(false)}
  }
  async function download(){
    try{
      const a=document.createElement('a')
      a.href=URL.createObjectURL(await call('/incidents/'+i.id+'/report'))
      a.download='incident-'+i.id+'.md'
      a.click()
      setTimeout(()=>URL.revokeObjectURL(a.href),2000)
    }catch(e){setError(e.message)}
  }
  return <div className="shade"><article role="dialog" aria-label="Investigation">
    <header><b>INC-{i.id} / {i.priority}</b><button onClick={download}>Report ↓</button><button onClick={refresh}>Refresh</button><button onClick={close}>Close panel ×</button></header>
    <h2>{i.title}</h2><p>{i.description} · Risk {i.risk_score}/100</p>
    {f&&<><h3>{label(f.stage)} · {f.owner}</h3>
    <p>{f.policy.name} v{f.policy.version} · {f.policy.mode} · {f.policy.approval} approval</p>
    <p>{f.policy.actions.map(label).join(' → ')}</p>
    {f.policy.provider==='defender'&&<div className="card"><b>Live Microsoft Defender action</b>
      <p>Device {f.policy.entity} · Tenant {f.policy.tenant}</p>
      {f.stage==='failed'&&role==='ciso'&&<><p>Check the original case marker in Defender. To resume status polling, enter the matching machine action ID.</p>
      <input value={actionId} onChange={e=>setActionId(e.target.value)} placeholder="Machine action UUID"/></>}
    </div>}
    {f.policy.review_inventory&&<details open><summary>Inventory changed since intake</summary>
      <pre>{JSON.stringify(f.policy.review_inventory,null,2)}</pre></details>}
    {f.review_after&&<p>Monitoring until {date(f.review_after)}</p>}
    {f.classification?<p>{label(f.classification)}</p>:<>
    {(canDecide||role==='operator')&&<textarea value={comment} onChange={e=>setComment(e.target.value)} placeholder="Decision rationale, review findings or new owner"/>}
    {role==='operator'&&f.stage==='investigating'&&!f.policy.actions.length&&<div className="bar">
      <select aria-label="Manual playbook" value={template} onChange={e=>setTemplate(e.target.value)}>
        <option value="">Select playbook</option>
        {templates.map(r=><option key={r.name}>{r.name}</option>)}
      </select>
      <button disabled={busy||!template||comment.trim().length<2} onClick={()=>act('run')}>Request approval</button>
    </div>}
    {canDecide&&i.priority==='P1'&&!jobs.some(j=>j.kind==='teams_legal')&&<details>
      <summary>Suspected data breach</summary>
      <p>Record a rationale above. This flags the incident for Legal and queues a Teams notice when live routing is configured.</p>
      <button disabled={busy||comment.trim().length<2} onClick={()=>act('flag_breach')}>Flag breach for Legal</button>
    </details>}
    {canDecide&&f.stage==='recovery_review'&&<select value={classification} onChange={e=>setClassification(e.target.value)}>
    {['true_positive','benign_positive','false_positive'].map(c=><option value={c} key={c}>{label(c)}</option>)}</select>}
    <div className="bar">{(canDecide?[...(actions[f.stage]||[]),'assign','note']:role==='operator'&&f.stage==='failed'?['retry']:[]).filter(a=>!((['approve','recover'].includes(a)||(a==='retry'&&f.policy.provider==='defender'))&&f.policy.approval==='ciso'&&role!=='ciso')).map(a=><button key={a} disabled={busy||comment.trim().length<2} onClick={()=>act(a)}>{a}</button>)}</div></>}</>}
    {error&&<p role="alert">{error}</p>}
    {canDecide&&alerts.filter(a=>a.source==='analytics').map(a=>{
      const payload=evidence.find(e=>e.id===a.id)?.payload
      if(payload?.definition?.dataset!=='events'||!Array.isArray(payload.input_keys))return null
      return <details key={a.id}><summary>Source events for alert #{a.id}</summary>
        <p>{payload.records} input events · {payload.truncated?'First 100 references':'All references'}</p>
        <SourceRecord call={call} keys={payload.input_keys}/>
      </details>
    })}
    <Investigation evidence={evidence} open={open}/>
    <h3>Evidence</h3>{alerts.map(a=><details key={a.id}><summary>#{a.id} · {a.event_type} · {a.source}</summary><pre>{JSON.stringify(evidence.find(e=>e.id===a.id)||a,null,2)}</pre></details>)}
    <Table rows={intelligence} cols={['ioc_value','reputation','source']}/>
    <h3>Delivery</h3><Table rows={jobs} cols={['kind','state','attempts','receipt']}/>
    <details><summary>Playbook steps</summary><Table rows={steps} cols={['execution_id','action','status']}/></details>
    <h3>Timeline</h3>{timeline.slice().reverse().map(t=><details key={t.id}><summary>{date(t.at)} · {t.actor} · {t.event}</summary><pre>{t.detail}</pre></details>)}
  </article></div>
}

export default function App(){
  const [data,setData]=useState()
  const [selectedPage,setPage]=useState(null)
  const page=selectedPage||(data?.role==='admin'?'Administration':'Incidents')
  const [record,setRecord]=useState()
  const [error,setError]=useState('')
  const [offset,setOffset]=useState(0)
  const [query,setQuery]=useState('')
  const [epoch,setEpoch]=useState(0)
  const [adding,setAdding]=useState(false)
  const [metrics,setMetrics]=useState({})
  const [month,setMonth]=useState(new Date().toISOString().slice(0,7))
  const [mode,setMode]=useState('all')
  const [options,setOptions]=useState({})
  useEffect(()=>{
    fetch(api+'/auth/options').then(r=>r.json()).then(o=>{
      if(o.required)delete sessionStorage.keyValue
      setOptions(o)
      if(o.required)setEpoch(n=>n+1)
    }).catch(()=>setError('Could not load sign-in settings'))
  },[])
  async function signout(){
    try{
      const r=await fetch(api+'/auth/logout',{method:'POST',headers:{'X-NexSentra':'console'}})
      if(!r.ok)throw new Error('Sign-out failed')
      delete sessionStorage.keyValue
      location.reload()
    }catch{setError('Sign-out failed. Retry before leaving the console.')}
  }
  const authenticated=Boolean(data)
  const refresh=()=>setEpoch(n=>n+1)
  useEffect(()=>{
    let active=true
    async function load(){
      try{
        const params=new URLSearchParams({q:page==='Incidents'?query:'',stage:page==='Approvals'?'pending':'',offset})
        const d=await call('/workspace?'+params)
        const stats=page==='Performance'?await call('/metrics?'+new URLSearchParams(month?{month,mode}:{mode})):null
        if(active){setData(d);setError('');if(stats)setMetrics(stats)}
      }catch(e){if(active){setError(e.message);setData(null);setRecord(null);setPage(null);setAdding(false);setQuery('');setOffset(0);setMetrics({})}}
    }
    load()
    const timer=authenticated?setInterval(load,15000):null
    return ()=>{active=false;clearInterval(timer)}
  },[page,offset,query,epoch,month,mode,authenticated])
  async function open(id){
    try{setRecord(await call('/cases/'+id));location.hash='case-'+id}catch(e){setError(e.message)}
  }
  useEffect(()=>{
    const match=location.hash.match(/^#case-(\d+)$/)
    if(data&&match&&!record){
      let active=true
      call('/cases/'+match[1]).then(value=>{if(active)setRecord(value)}).catch(e=>{if(active)setError(e.message)})
      return ()=>{active=false}
    }
  },[data,record])
  function navigate(p){setOffset(0);setPage(p);setQuery('')}
  if(!data)return <Login api={api} options={options} refresh={refresh} error={error}/>
  const navigation=data.role==='admin'?['Administration',...pages]:pages
  const rows=data.cases.map(({incident:i,flow:f})=>({case:i.id,incident:i.title,priority:i.priority,stage:label(f?.stage||i.status),owner:f?.owner,risk:i.risk_score,updated:date(i.updated_at)}))
  return <div className="layout">
    <div className="top"><Brand/><div className="account"><span className="avatar">{data.actor[0].toUpperCase()}</span><span>{data.actor}<small>{data.role}</small></span><button onClick={signout}>Sign out</button></div>
    <nav aria-label="Operations">{navigation.map(p=><button key={p} aria-current={page===p?'page':undefined} className={page===p?'active':''} onClick={()=>navigate(p)}>{p}</button>)}</nav></div>
    <main><header><span>Security operations / {page}</span><b>{data.mode}</b><button onClick={refresh}>Refresh</button>
    {['admin','analyst','ciso'].includes(data.role)&&<button className="primary" onClick={()=>setAdding(!adding)}>+ Ingest event</button>}</header>
    {error&&<p role="alert">{error}</p>}
    {adding&&<form onSubmit={async e=>{
      e.preventDefault()
      try{const result=await call('/telemetry',{timestamp:new Date().toISOString(),...JSON.parse(e.target.payload.value)})
      setAdding(false);refresh();await open(result.incident.incident_id)}catch(err){setError(err.message)}
    }}><h3>New telemetry · JSON</h3><textarea name="payload" defaultValue={JSON.stringify({source:'lab',event_type:'phishing_detected',severity:'high',entity:'mailbox-01',raw_log:'Reported message',attributes:{subject:'Invoice'}},null,2)}/><button>Submit event</button></form>}
    <Overview data={data} navigate={navigate}/>
    <div className="workspace">
    <div className="bar"><h1>{page}</h1>{page==='Incidents'&&<input type="search" placeholder="Search cases, assets, owners" value={query} onChange={e=>{setQuery(e.target.value);setOffset(0)}}/>}</div>
    {page==='Administration'&&data.role==='admin'&&<Admin call={call} data={data} navigate={navigate}/>}
    {['Approvals','Incidents'].includes(page)&&<Table rows={rows} cols={['case','incident','priority','stage','owner','risk','updated']} open={r=>open(r.case)}/>}
    {page==='Alerts'&&<Table rows={data.alerts} cols={['id','source','event_type','severity','priority','status']} open={a=>open(a.incident_id)}/>}
    {page==='Audit log'&&<Table rows={data.audit} cols={['case_id','at','actor','event','detail']} open={r=>open(r.case_id)}/>}
    {page==='Behavior'&&<Behavior call={call} Table={Table} open={open}/>}
    {page==='Events'&&<Events call={call} role={data.role} Table={Table}/>}
    {page==='Analytics'&&<Analytics role={data.role} call={call} open={open} Table={Table}/>}
    {page==='Intelligence'&&<Intelligence call={call} Table={Table} open={open} role={data.role}/>}
    {page==='Intelligence'&&<Table rows={data.intelligence} cols={['ioc_type','ioc_value','reputation','confidence_score','source']}/>}
    {page==='Delivery'&&<>
    <h3>Connector configuration</h3>
    <Table rows={Object.entries(data.connectors).map(([connector,ready])=>({connector,configuration:ready?'Configured':'Disabled'}))} cols={['connector','configuration']}/>
    <h3>Job totals</h3><Table rows={Object.entries(data.jobs).map(([state,count])=>({state,count}))} cols={['state','count']}/>
    <h3>Failed jobs</h3>
    <Table rows={data.failures} cols={['case','job','kind','attempts','error']} open={r=>open(r.case)}/>
    {['admin','operator'].includes(data.role)&&data.failures.filter(r=>['ticket','notify','teams_it','teams_ciso','teams_legal'].includes(r.kind)).map(r=><form key={r.job} onSubmit={async e=>{
      e.preventDefault()
      try{await call('/deliveries/'+r.job+'/retry',{reason:e.target.reason.value});refresh()}catch(err){setError(err.message)}
    }}><input name="reason" required minLength={3} placeholder="Replay justification"/><button>Retry {r.kind} #{r.job}</button></form>)}
    </>}
    {page==='Playbooks'&&data.rules.rules.map(r=><div className="card" key={r.name}><h3>{r.name} · {r.team}</h3><p>{r.events.join(' / ')}</p>{r.actions.map(label).join(' → ')} · {r.hours}h monitoring</div>)}
    {page==='Playbooks'&&<Rules call={call} role={data.role} templates={data.rules.rules}/>}
    {page==='Performance'&&<Performance metrics={metrics} month={month} mode={mode} setMonth={setMonth} setMode={setMode} Table={Table}/>}
    {page==='Reviews'&&<Reviews epoch={epoch} actor={data.actor} role={data.role} open={open} call={call}/>}
    {!['Administration','Events','Behavior','Analytics','Performance','Playbooks','Reviews'].includes(page)&&<footer><button disabled={!offset} onClick={()=>setOffset(offset-50)}>Previous</button> Page {1+offset/50} <button disabled={(page==='Delivery'?data.failures:page==='Alerts'?data.alerts:page==='Audit log'?data.audit:page==='Intelligence'?data.intelligence:rows).length<50} onClick={()=>setOffset(offset+50)}>Next</button></footer>}
    </div></main>{record&&<Case open={open} role={data.role} templates={data.rules.rules} key={record.incident.id} record={record} refresh={async()=>{await open(record.incident.id);refresh()}} close={()=>{location.hash='';setRecord(null)}}/>}</div>
}
