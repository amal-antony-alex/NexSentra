import { useEffect, useState } from 'react'

export default function Rules({call,role,templates}) {
  const [rows,setRows]=useState([])
  const [error,setError]=useState('')
  const [version,setVersion]=useState(0)
  const [pages,setPages]=useState([0])
  useEffect(()=>{
    let active=true
    const before=pages.at(-1)
    call('/rules'+(before?'?before='+before:'')).then(data=>{
      if(active)setRows(data)
    }).catch(e=>{if(active)setError(e.message)})
    return ()=>{active=false}
  },[call,pages,version])
  async function submit(e,path){
    e.preventDefault()
    const form=e.currentTarget
    const payload=Object.fromEntries(new FormData(form))
    try{
      await call(path,payload)
      form.reset()
      setError('')
      setPages([0])
      setVersion(v=>v+1)
    }catch(err){setError(err.message)}
  }
  return <>
    <div className="bar"><h2>Custom event rules</h2><button onClick={()=>setVersion(v=>v+1)}>Refresh rules</button></div>
    {role==='owner'&&<form onSubmit={e=>submit(e,'/rules')}>
      <p>Propose a routing rule for independent review. Existing event types are reserved.</p>
      <div className="bar">{['source','event_type','team'].map(name=><input key={name} name={name} placeholder={name} required/>)}
      <select name="template" aria-label="Playbook">{templates.map(t=><option key={t.name}>{t.name}</option>)}</select>
      <input name="reason" required minLength={5} placeholder="Change reference and reason"/><button>Propose rule</button></div>
    </form>}
    {error&&<p role="alert">{error}</p>}
    {!rows.length&&<p>No custom rules on this page</p>}
    {rows.map(({proposal:p,state,reviews})=><div className="card" key={p.id}>
      <h3>#{p.id} {p.source} / {p.event_type} · {state==='attach'?'active':state}</h3>
      <p>{p.definition.rule.name} v{p.definition.version} · {p.definition.team} · {p.definition.rule.hours}h</p>
      <p>{p.definition.rule.actions.join(' → ')}</p>
      <p>{p.owner} · {p.reason}</p>
      {reviews.map(r=><p key={r.id}>{r.reviewer} · {r.decision} · {r.reason}</p>)}
      {role==='contributor'&&(state==='pending'||reviews.at(-1)?.decision==='attach')&&
        <form onSubmit={e=>submit(e,'/rules/'+p.id+'/reviews')}>
          <select name="decision" aria-label="Review decision" required defaultValue="">
            <option disabled value="">Choose decision</option>
            {(state==='pending'?['attach','reject']:['detach']).map(v=><option key={v}>{v}</option>)}
          </select>
          <input required minLength={5} name="reason" placeholder="Review rationale"/>
          <button>Record decision</button>
        </form>}
    </div>)}
    <div className="bar"><button disabled={pages.length<2} onClick={()=>setPages(pages.slice(0,-1))}>Previous rules</button>
    <button disabled={rows.length<50} onClick={()=>setPages([...pages,rows.at(-1).proposal.id])}>More rules</button></div>
  </>
}
