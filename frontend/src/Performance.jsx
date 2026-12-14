const targets={
  detection_delay_min:['<',15],P1_MTTR_min:['<',120],P2_MTTR_min:['<',480],false_positive_pct:['<',15],
  P1_approval_min:['<',5],P1_coverage_pct:['=',100],P1_auto_contained_pct:['>',30],P3_auto_contained_pct:['>',60],
  live_playbook_success_pct:['>',95]
}

export default function Performance({metrics,month,setMonth,mode,setMode,Table}){
  const {disagreement=[],quarter,...stats}=metrics
  const rows=Object.entries(stats).map(([key,value])=>{
    const [op,threshold]=targets[key]||[]
    const good=op==='<'?value<threshold:op==='>'?value>threshold:value===threshold
    return {metric:key.replaceAll('_',' '),value,target:op?op+' '+threshold:null,
      result:!op||value==null?null:good?'Met':'Review'}
  })
  return <>
    <div className="bar">
      <input aria-label="Reporting month" type="month" value={month} onChange={e=>setMonth(e.target.value)}/>
      <select aria-label="Response mode" value={mode} onChange={e=>setMode(e.target.value)}>
        <option value="all">All response modes</option><option value="live">Live only</option><option value="simulation">Simulation only</option>
      </select>
    </div>
    <p>UTC reporting month. Times are in minutes. Detection delay uses event time to intake. Empty samples show a dash.</p>
    <Table rows={rows} cols={['metric','value','target','result']}/>
    <h2>{quarter} · Classification review</h2>
    <p>Human classifications only. More than 15% disagreement calls for review.</p>
    <Table rows={disagreement.map(d=>({...d,review_required:d.review_required?'Review':'Within target'}))}
      cols={['playbook','samples','disagreements','percent','review_required']}/>
  </>
}
