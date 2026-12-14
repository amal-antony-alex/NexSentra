import { useEffect, useState } from 'react'

export default function Behavior({call,Table,open}){
  const [rows,setRows]=useState([])
  const [entity,setEntity]=useState('')
  const [status,setStatus]=useState('all')
  const [before,setBefore]=useState()
  const [error,fail]=useState('')
  useEffect(()=>{
    let active=true
    const params=new URLSearchParams({status})
    if(entity)params.set('entity',entity)
    if(before)params.set('before',before)
    call('/behavior?'+params).then(v=>{if(active){setRows(v.rows);fail('')}})
      .catch(e=>{if(active)fail(e.message)})
    return ()=>{active=false}
  },[call,entity,status,before])
  return <>
    <div className="bar"><h2>Identity behavior</h2>
      <input aria-label="Filter identity" value={entity} maxLength={200}
        onChange={e=>{setEntity(e.target.value);setBefore(undefined)}}/>
      <select aria-label="Behavior status" value={status} onChange={e=>setStatus(e.target.value)}>
        <option value="all">All scored sign-ins</option><option value="flagged">Flagged only</option>
        <option value="scored">Baseline scored</option>
      </select>
    </div>
    <p>Explainable sign-in risk from prior activity, unfamiliar apps and devices, country, network and login time. Scores need 20 eligible samples on at least five separate days. Network blocks are approximate. Travel is a review signal, not proof of compromise.</p>
    {error&&<p role="alert">{error}</p>}
    <Table rows={rows.map(r=>({...r,observed:new Date(r.observed+'Z').toLocaleString(),
      summary:r.details.reasons.join(', ')|| (r.details.score===null?'Insufficient baseline':'Baseline consistent'),
      score:r.details.score===null?'—':r.details.score,
      threshold:r.details.threshold===null?'—':r.details.threshold,
      prior:r.details.successes+' sign-ins / '+r.details.days+' days',
      travel:r.details.travel?r.details.travel.speed_kmh+' km/h':'—'}))}
      cols={['entity','source','observed','summary','score','threshold','prior','travel']}
      open={r=>r.case&&open(r.case)}/>
    <footer><button disabled={rows.length<50} onClick={()=>setBefore(rows.at(-1)?.id)}>More sign-ins</button></footer>
  </>
}
