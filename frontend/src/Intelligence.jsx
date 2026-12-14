import { useEffect, useState } from 'react'

export default function Intelligence({call,Table,open,role}){
  const [rows,setRows]=useState([])
  const [hits,setHits]=useState(null)
  const [value,setValue]=useState('')
  const [feedPage,setFeedPage]=useState([0])
  const [failure,setFailure]=useState('')
  const [kind,setKind]=useState('indicators')
  useEffect(()=>{
    let active=true
    const before=feedPage.at(-1)
    call('/reference'+(before?'?before='+before:'')).then(result=>{
      if(active)setRows(result.map(r=>({...r,expires:new Date(r.expires+'Z').toLocaleString()})))
    }).catch(e=>{if(active)setFailure(e.message)})
    return ()=>{active=false}
  },[call,feedPage])
  async function hunt(indicator,before){
    try{
      const params=new URLSearchParams({value:indicator})
      if(before)params.set('before',before)
      const data=await call('/reference/hunt?'+params)
      setHits(before?[...hits,...data]:data)
      setValue(indicator)
      setFailure('')
    }catch(e){setFailure(e.message)}
  }
  async function upload(e){
    e.preventDefault()
    const form=e.currentTarget
    try{
      const file=form.elements.snapshot.files[0]
      if(!file || !/\.json$/i.test(file.name) || (file.type && file.type!=='application/json'))throw new Error('Choose a JSON snapshot')
      if(file.size>1048576)throw new Error('Snapshot exceeds 1 MiB')
      await call('/reference/'+kind,JSON.parse(await file.text()))
      form.reset()
      setKind('indicators')
      setFeedPage([0])
      setFailure('')
    }catch(err){setFailure(err.message)}
  }
  return <>
    <form className="bar" onSubmit={e=>{e.preventDefault();hunt(e.target.elements.term.value.trim())}}>
      <input required name="term" maxLength={900} aria-label="Exact indicator or entity" placeholder="Exact indicator or entity"/>
      <button>Search history</button>
    </form>
    {failure&&<p role="alert">{failure}</p>}
    {hits&&<><h3>Historical matches for {value}</h3>
      <Table rows={hits} cols={['case','alert','entity','event','priority','observed']} open={r=>open(r.case)}/>
      {hits.length>0&&hits.length%50===0&&<button onClick={()=>hunt(value,hits.at(-1).alert)}>Load older matches</button>}
    </>}
    <h3>Feed history</h3>
    {role==='admin'&&<details><summary>Import a JSON snapshot</summary>
      <form onSubmit={upload}>
        <p>Each new version replaces all active entries for the same source and feed type.</p>
        <div className="bar">
          <select aria-label="Feed type" value={kind} onChange={e=>setKind(e.target.value)}>
            <option value="indicators">Indicator list</option><option value="misp">MISP event</option>
            <option value="stix">STIX 2.1 bundle</option><option value="assets">Asset inventory</option>
          </select>
          <input name="snapshot" type="file" accept=".json" required/>
          <button>Import snapshot</button>
        </div>
      </form>
    </details>}
    <Table rows={rows} cols={['source','kind','version','count','actor','active','expires']}/>
    <div className="bar">
      <button disabled={feedPage.length<2} onClick={()=>setFeedPage(feedPage.slice(0,-1))}>Newer feeds</button>
      <button disabled={rows.length<50} onClick={()=>setFeedPage([...feedPage,rows.at(-1).id])}>Older feeds</button>
    </div>
    <h3>Recent indicators</h3>
  </>
}
