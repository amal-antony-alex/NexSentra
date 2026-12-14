import { useEffect, useState } from 'react'

export function SourceRecord({call,keys}){
  const [record,setRecord]=useState()
  const [error,fail]=useState('')
  async function inspect(key){
    try{
      if(!/^[0-9a-f]{64}$/.test(key))throw new Error('Invalid event key')
      setRecord(null)
      fail('')
      setRecord(await call('/events/'+key))
    }catch(e){fail(e.message)}
  }
  return <>
    <div className="bar">
      {keys.map((key,index)=><button key={key} onClick={()=>inspect(key)}>Record {index+1}</button>)}
    </div>
    {error&&<p role="alert">{error}</p>}
    {record&&<div className="card">
      <div className="bar"><b>Original {record.source} event #{record.id}</b>
        <button onClick={()=>setRecord(null)}>Hide record</button></div>
      <p>Received via {record.actor} · SHA-256</p><pre>{record.checksum}</pre>
      <pre>{JSON.stringify(record.payload,null,2)}</pre>
    </div>}
  </>
}

export default function Events({call,role,Table}){
  const [result,set]=useState()
  const [error,fail]=useState('')
  const [filters,search]=useState({})
  const [pages,page]=useState([0])
  const [selected,select]=useState()
  const inspect=['admin','analyst','ciso'].includes(role)
  useEffect(()=>{
    let active=true
    const params=new URLSearchParams(filters)
    if(pages.at(-1))params.set('before',pages.at(-1))
    call('/events?'+params).then(v=>{if(active){set(v);fail('')}})
      .catch(e=>{if(active){set(null);fail(e.message)}})
    return ()=>{active=false}
  },[filters,pages,call])
  function move(p){page(p);select(null)}
  return <>
    <h2>Provider events</h2>
    <p>Search raw activity received from collectors. Times below use your local time zone. Filters match exact values.</p>
    <form onSubmit={e=>{
      e.preventDefault()
      const fields=Object.fromEntries(new FormData(e.currentTarget))
      for(const k of Object.keys(fields)){
        if(!fields[k])delete fields[k]
        else if(['start','end'].includes(k))fields[k]=new Date(fields[k]).toISOString()
      }
      search(fields);move([0])
    }}>
      <div className="bar">
        <label>Provider <select name="source"><option value="">All providers</option>
          <option value="m365">Microsoft 365</option><option value="gcp">Google Cloud</option>
          <option value="cloudtrail">AWS CloudTrail</option><option value="cef">CEF</option></select></label>
        <label>Entity <input name="entity" maxLength={200}/></label>
        <label>Event type <input name="event_type" maxLength={100}/></label>
        <label>Source IP <input name="ip" maxLength={45}/></label>
        <label>Scope <input name="scope" maxLength={250}/></label>
        <label>From <input type="datetime-local" name="start"/></label>
        <label>Until <input type="datetime-local" name="end"/></label>
        <button className="primary">Search events</button>
        <button type="reset" onClick={()=>{search({});move([0])}}>Reset</button>
      </div>
    </form>
    {error&&<p role="alert">{error}</p>}
    {selected&&<div className="card"><div className="bar"><h3>Event #{selected.id}</h3>
      <button onClick={()=>select(null)}>Close event</button></div>
      <p>{selected.service} · {selected.scope} · Received {new Date(selected.received+'Z').toLocaleString()}</p>
      {inspect?<SourceRecord key={selected.id} keys={[selected.fingerprint]} call={call}/>:<p>Original event access requires an investigator.</p>}
    </div>}
    {result&&<><Table rows={result.rows.map(r=>({...r,observed:new Date(r.observed+'Z').toLocaleString()}))}
      cols={['id','observed','source','entity','event_type','outcome','address']} open={select}/>
      <footer><button disabled={pages.length===1} onClick={()=>move(pages.slice(0,-1))}>Previous events</button>
      <button disabled={!result.more} onClick={()=>move([...pages,result.rows.at(-1).id])}>More events</button></footer></>}
  </>
}
