import {useEffect,useState} from 'react'

export function Brand(){
  return <span className="brand"><svg width="30" height="30" viewBox="0 0 32 32" fill="none" aria-hidden="true"><path d="M4 24V10L9 5L23 23L28 18V5M4 27L13 18M19 14L28 5" stroke="currentColor" strokeWidth="3.6" strokeLinecap="round" strokeLinejoin="round"/></svg>NexSentra</span>
}

export function Login({options,api,refresh,error}){
  const [keyMode,setKeyMode]=useState(false)
  const [busy,setBusy]=useState(false)
  const [message,setMessage]=useState('')
  const [show,setShow]=useState(false)
  async function submit(e){
    e.preventDefault()
    const fields=new FormData(e.currentTarget)
    setBusy(true)
    setMessage('')
    delete sessionStorage.keyValue
    try{
      if(keyMode)sessionStorage.keyValue=fields.get('secret').trim()
      else{
        const res=await fetch(api+'/auth/password',{method:'POST',headers:{'Content-Type':'application/json','X-NexSentra':'console'},body:JSON.stringify(Object.fromEntries(fields))})
        if(!res.ok)throw new Error(res.status===401?'Invalid username or password.':res.status===429?'Too many attempts. Wait a minute and try again.':'Unable to sign in. Check the console address.')
      }
      refresh()
    }catch(err){setMessage(err.message)}finally{setBusy(false)}
  }
  return <main className="login"><form onSubmit={submit}>
    <h1><Brand/></h1><p>Next-generation security operations and centralized threat response.</p>
    {!options.required&&<>
      {keyMode?<label>API key<input name="secret" type="password" required autoComplete="off"/></label>:<>
        <label>Username<input name="username" autoComplete="username" required maxLength={64} placeholder="Enter username"/></label>
        <label htmlFor="password">Password</label><div className="password"><input id="password" name="password" type={show?'text':'password'} autoComplete="current-password" required maxLength={256} placeholder="Enter password"/><button type="button" onClick={()=>setShow(!show)}>{show?'Hide':'Show'}</button></div>
      </>}
      <button className="primary" disabled={busy}>{busy?'Signing in…':'Sign in'}</button>
      <button type="button" className="text" onClick={()=>{setKeyMode(!keyMode);setMessage('');setShow(false)}}>{keyMode?'Use username and password':'Use API key'}</button>
    </>}
    {options.oidc&&<button type="button" onClick={()=>{delete sessionStorage.keyValue;location.assign(api+'/auth/login')}}>Sign in with SSO</button>}
    {(message||error&&error!=='Sign in to continue')&&<div role="alert">{message||error}</div>}
  </form></main>
}

export function Overview({data,navigate}){
  const levels=['critical','high','medium','low','informational']
  const counts=levels.map(level=>Object.entries(data.severity).reduce((n,[k,v])=>n+(k.toLowerCase()===level?v:0),0))
  return <div className="overview">
    <section>{[['Awaiting approval',data.stages.pending,'Approvals'],['Investigating',data.stages.investigating,'Incidents'],['Escalated',data.stages.escalated,'Incidents'],['Failed jobs',data.jobs.failed,'Delivery']].map(([k,v,p])=><button key={k} onClick={()=>navigate(p)}>{k}<strong>{v||0}</strong></button>)}</section>
    <div className="spectrum" aria-label="Alert totals by severity">{levels.map((k,i)=><div key={k} style={{'--tone':['#fe8888','#ffbd72','#b9a0ff','#71dacc','#92abff'][i]}}><span>{k}</span> <b>{counts[i]}</b><div className="meter"><div style={{width:100*counts[i]/Math.max(1,...counts)+'%'}}/></div></div>)}</div>
  </div>
}

export function Admin({call,data,navigate}){
  const [users,setUsers]=useState([])
  const [notice,setNotice]=useState('')
  const [busy,setBusy]=useState(false)
  useEffect(()=>{
    let current=true
    call('/admin/accounts').then(rows=>{if(current)setUsers(rows)}).catch(e=>{if(current)setNotice(e.message)})
    return ()=>{current=false}
  },[call,data])
  async function change(username,action){
    if(!confirm(({disable:'Disable access for ',enable:'Enable access for ',revoke:'End all sessions for '})[action]+username+'?'))return
    setBusy(true)
    try{
      await call('/admin/accounts/'+encodeURIComponent(username),{action})
      setUsers(await call('/admin/accounts'))
      setNotice(username+' · '+({disable:'Access disabled',enable:'Access enabled',revoke:'Sessions ended'})[action])
    }catch(e){setNotice(e.message)}finally{setBusy(false)}
  }
  return <div className="adminGrid">
    <div className="card"><div className="bar"><h3>Console access</h3><small>{users.length} accounts</small></div>
    {users.map(u=><div className="person" key={u.username}>
      <span className="avatar">{u.username.slice(0,1).toUpperCase()}{u.username.slice(-1).replace(/\D/,'')}</span>
      <div><b>{u.username}</b><div>{u.role} · {u.enabled?'Enabled':'Disabled'} · {u.sessions} active</div>
      <small>Last sign-in {u.last_login?new Date(u.last_login*1000).toLocaleString():'—'}</small></div>
      {u.role==='analyst'&&<div className="actions"><button disabled={busy||!u.sessions} onClick={()=>change(u.username,'revoke')}>End sessions</button>
      <button disabled={busy} onClick={()=>change(u.username,u.enabled?'disable':'enable')}>{u.enabled?'Disable':'Enable'}</button></div>}</div>)}
    {!users.length&&<p>No local accounts to display.</p>}<p role="status">{notice}</p></div>
    <div className="card"><div className="bar"><h3>Integration status</h3><button className="primary" onClick={()=>navigate('Delivery')}>Manage delivery ↗</button></div>
      {Object.entries(data.connectors).map(([name,ready])=><div key={name} className="connector">{name}<span className={ready?'online':''}>{ready?'Configured':'Disabled'}</span></div>)}
    </div>
  </div>
}
