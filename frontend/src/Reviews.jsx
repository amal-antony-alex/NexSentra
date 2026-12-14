import {useEffect, useState} from 'react'

function Form({item,role,actor,call,refresh}){
  const [busy,setBusy]=useState(false)
  const [error,setError]=useState('')
  const [resolution,setResolution]=useState('retain')
  const last=item.history.at(-1)
  const submitted=item.state==='submitted'
  if(item.state==='verified')return <p>Independent review complete</p>
  if(submitted&&(!['contributor','ciso'].includes(role)||last.actor===actor))return <p>Waiting for independent verification</p>
  if(!submitted&&!['analyst','admin','ciso','owner'].includes(role))return null
  async function submit(event){
    event.preventDefault()
    const data=Object.fromEntries(new FormData(event.currentTarget))
    if(!data.proposal_id)delete data.proposal_id
    if(!data.change_ref)delete data.change_ref
    setBusy(true)
    try{
      await call('/reviews/'+item.case_id,{...data,latest:last?.id||0,decision:event.nativeEvent.submitter.value})
      refresh()
    }catch(e){setError(e.message)}finally{setBusy(false)}
  }
  return <form className="review" onSubmit={submit}>
    <label>{submitted?'Verification note':'Timeline summary and contributing factors'}
      <textarea name="findings" minLength={8} maxLength={3000} required/>
    </label>
    {!submitted&&<>
      <label>Business impact<input name="impact" minLength={3} required/></label>
      <label>Detection or response gap<input name="gap" minLength={3} required/></label>
      <label>Corrective action<input name="follow_up" minLength={3} required/></label>
      <label>Responsible owner<input name="owner" minLength={2} required/></label>
      <label>Rule recommendation<select name="disposition" value={resolution} onChange={e=>setResolution(e.target.value)}>
        <option value="retain">Keep current rule</option>
        <option value="tune">Tune detection</option>
        <option value="new_rule">Introduce a new rule</option>
      </select></label>
      {resolution!=='retain'&&<><p>Link a matching proposal or enter the change reference.</p>
        <label>Playbook proposal ID<input type="number" min={1} name="proposal_id"/></label>
        <label>Change reference<input name="change_ref" placeholder="Change ticket or reviewed commit"/></label></>}
    </>}
    {error&&<p role="alert">{error}</p>}
    {submitted?<div className="bar"><button value="return" disabled={busy}>Request changes</button><button value="verify" disabled={busy}>Verify findings</button></div>
      :<button value="submit" disabled={busy}>Submit findings</button>}
  </form>
}

export default function Reviews({call,actor,role,open,epoch}){
  const [state,setState]=useState('open')
  const [offset,setOffset]=useState(0)
  const [version,update]=useState(0)
  const [data,setData]=useState({rows:[]})
  const [error,setError]=useState('')
  const refresh=()=>update(v=>v+1)
  useEffect(()=>{
    let active=true
    call('/reviews?'+new URLSearchParams({state,offset})).then(result=>{
      if(active){setData(result);setError('')}
    }).catch(e=>{if(active)setError(e.message)})
    return ()=>{active=false}
  },[call,state,offset,version,epoch])
  return <>
    <p>Review closed P1 and P2 incidents, false positives, missed detections and disagreements with automated predictions.</p>
    <div className="bar"><select aria-label="Review status" value={state} onChange={e=>{setOffset(0);setState(e.target.value)}}>
      <option value="open">Outstanding</option><option value="verified">Verified</option><option value="all">All reviews</option>
    </select><b>{data.total??'…'} cases</b></div>
    {error&&<p role="alert">{error}</p>}
    {data.rows.map(item=><details key={item.case_id}>
      <summary>#{item.case_id} · {item.priority} · {item.title} · {item.state}</summary>
      <p>{item.playbook} · {item.classification.replaceAll('_',' ')} · {new Date(item.closed+'Z').toLocaleString()}</p>
      <p>{item.detections.map(d=>d.source+' / '+d.event_type).join(', ')}</p>
      <button onClick={()=>open(item.case_id)}>Inspect incident timeline</button>
      {item.history.map(entry=><div className="card" key={entry.id}>
        <strong>{entry.actor} · {entry.decision} · {new Date(entry.recorded+'Z').toLocaleString()}</strong>
        {Object.entries(entry.details).map(([k,v])=><p key={k}><b>{k.replaceAll('_',' ')}</b> {v}</p>)}
      </div>)}
      <Form key={item.history.length} item={item} call={call} role={role} actor={actor} refresh={refresh}/>
    </details>)}
    <footer><button disabled={offset===0} onClick={()=>setOffset(offset-25)}>Previous reviews</button>
      <span>Page {1+offset/25}</span><button disabled={offset+25>=data.total} onClick={()=>setOffset(offset+25)}>More reviews</button></footer>
  </>
}
