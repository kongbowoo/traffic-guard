'use strict'
function opCard(root,label,value){
  const box=document.createElement('div'),b=document.createElement('b')
  box.textContent=label;b.textContent=value??'—';box.append(b);root.append(box)
}
const incidentView=(()=>{
  const e=id=>$('#i-'+id)
  let active=false,timer,serial=0,offset=0,view,selected
  const states={active:'持续观察',quiet:'已恢复',interrupted:'采集不连续'}
  const causes={rate_hits:'限速',acl_hits:'静态黑名单',block_hits:'临时黑名单',tcp_hits:'TCP 会话',protocol_hits:'协议规则丢弃',state_miss:'状态资源不足'}
  const featureNames={tcp_syn:'TCP SYN',tcp_syn_ack:'TCP SYN-ACK',tcp_ack_only:'TCP 无载荷 ACK',tcp_other:'其他 TCP',tcp_malformed:'TCP 畸形',tcp_frag:'TCP 分片',dns_query:'DNS Query 特征',dns_reply:'DNS Reply 特征',dns_short:'DNS 短报文',udp_443:'UDP/443 端口特征',udp_frag:'UDP 分片',udp_other:'其他 UDP',icmp:'ICMP',other:'其他 IP'}
  const percent=n=>n==null?'—':(100*n).toFixed(1)+'%'
  function evidence(r){
    const a=r.analysis||{available:false,label:'证据不足'}
    e('analysis-summary').replaceChildren()
    opCard(e('analysis-summary'),'疑似攻击类型',a.label)
    opCard(e('analysis-summary'),'类型证据覆盖率',a.available&&r.hits?percent(a.covered_hits/r.hits):'—')
    opCard(e('analysis-summary'),'限速 / TCP 防御证据',a.available?fmt(a.diagnostic_hits)+' 包':'—')
    opCard(e('analysis-summary'),'策略命中流量（已采集）',a.available?fmt(a.hit_bytes/1e6)+' MB':'—')
    e('evidence-note').textContent=r.adaptive?.length&&!r.hits?
      '该事件来自全量对象流量异常，未触发静态防护。没有策略命中包的源证据，不推断攻击者或自动封禁。':a.available?
      (r.protocol_hits?'协议规则命中单独计数，不参与 Flood 诊断。':'')+'仅按命中报文的协议特征判别。至少 32 条同类限速或 TCP 防御命中，占诊断命中 ≥60%，才标记主类型；不是攻击确认或置信概率。DNS 仅固定头特征，UDP/443 不等同 QUIC。':
      '该事件没有新版报文特征数据，历史采样无法补推攻击源或攻击类型。'
    table('#i-features',['报文特征','全部命中 · 包','限速 / TCP 证据 · 包'],(a.features||[]).map(f=>[featureNames[f.kind]||f.kind,fmt(f.hits),fmt(f.diagnostic)]))
    e('coverage').textContent=a.available?'Top 10 保守覆盖率 '+percent(a.source_coverage):'暂无源证据'
    dashBars(e('source-bars'),(a.sources||[]).map(x=>[x.ip+' · 命中下界',x.hits,'bar-warn']),'暂无源地址证据')
    table('#i-sources',['排名','源 IPv4','至少命中 · 包','至少命中 · MB','实际丢包下界','占事件命中下界'],(a.sources||[]).map((x,i)=>[i+1,x.ip,fmt(x.hits),fmt(x.bytes/1e6),fmt(x.drops),percent(x.share)]))
  }
  function detail(r){
    selected=r.id;e('detail').hidden=false
    e('title').textContent=r.name+' · '+r.cidr
    e('info').replaceChildren();e('causes').replaceChildren()
    for(const [k,v] of [['事件状态',states[r.status]],['处置模式',r.mode==='enforce'?'执行':'观察'],['首次窗口起点',stamp(r.started)],['最后异常窗口',stamp(r.last_hit)],['峰值带宽 Mbps',fmt(r.peak_bps/1e6)],['峰值包速率 pps',fmt(r.peak_pps)],['策略命中 · 包',fmt(r.hits)],['实际丢包 · 包',fmt(r.drops)],['异常窗口数',fmt(r.windows)],['异常窗口入方向报文',fmt(r.packets)],['异常窗口入方向 MB',fmt(r.bytes/1e6)],['最后采样',stamp(r.last_seen)]])opCard(e('info'),k,v)
    for(const [k,v] of Object.entries(causes))opCard(e('causes'),v,fmt(r[k]))
    evidence(r)
    const signals=r.adaptive||[]
    e('adaptive').hidden=!signals.length
    const format=(n,u)=>u==='share'?(100*n).toFixed(1)+'%':u==='bps'?fmt(n/1e6)+' Mbps':fmt(n)+' pps'
    table('#i-adaptive-table',['检测指标','峰值','当时基线','当时阈值','异常窗口','配置版本'],signals.map(s=>[
      s.name,format(s.value,s.unit),format(s.baseline,s.unit),format(s.threshold,s.unit),fmt(s.windows),s.revision
    ]))
    e('ack-text').textContent=r.ack_at?'已研判 · '+r.ack_by+' · '+stamp(r.ack_at)+' · '+r.ack_note:'尚未人工研判'
    e('ack').hidden=!!r.ack_at||state.user.role!=='admin'
  }
  function render(){
    const key=e('object').value
    e('object').replaceChildren(new Option('全部对象',''),...view.objects.map(o=>new Option(o.name,o.id)))
    e('object').value=key
    e('summary').textContent='符合筛选条件 '+fmt(view.summary.total)+' 条 · 每页 50 条 · 异常事件不等于确认攻击'
    const summary=view.summary
    dashCards(e('overview'),[['事件数',fmt(summary.total)],['持续观察',fmt(summary.counts.active)],['采集不连续',fmt(summary.counts.interrupted)],['已研判',fmt(summary.reviewed)]])
    const types={}
    for(const r of view.rows){const name=r.analysis?.label||'证据不足';types[name]=(types[name]||0)+1}
    dashBars(e('types'),Object.entries(types).sort((a,b)=>b[1]-a[1]).map(([name,count])=>[name,count,'bar-warn']),'暂无符合条件的事件')
    drawTrend()
    table('#i-list',['对象','疑似类型','状态','首次窗口','最后异常','峰值 Mbps','命中 / 丢包','研判','详情'],view.rows.map(r=>[
      r.name+' · '+r.cidr,r.analysis?.label||'证据不足',states[r.status],stamp(r.started),stamp(r.last_hit),fmt(r.peak_bps/1e6),
      fmt(r.hits)+' / '+fmt(r.drops),r.ack_at?'已研判':'未研判',[['查看',()=>{detail(r);e('detail').scrollIntoView({block:'start'})}]]
    ]))
    e('prev').disabled=offset===0;e('next').disabled=!view.more;e('page').textContent='第 '+(offset/50+1)+' 页'
    const row=view.rows.find(r=>r.id===selected)
    if(row)detail(row)
    else {selected=null;e('detail').hidden=true}
  }
  function drawTrend(){
    if(active&&view)dashPlot(e('trend'),view.summary.trend,view.summary.end,view.span,[{key:'n',color:dashColors.event}],{step:view.summary.step})
  }
  window.addEventListener('resize',drawTrend)
  async function refresh(){
    clearTimeout(timer);const id=++serial
    try{
      const r=await api('incidents',{object:e('object').value,status:e('status').value,span:Number(e('span').value),offset})
      if(!active||id!==serial)return
      view=r;render()
    }catch(err){if(active&&id===serial)e('summary').textContent=err.message}
    if(active&&id===serial)timer=setTimeout(refresh,Math.max(15,state?.settings.refresh||5)*1000)
  }
  e('refresh').onclick=refresh
  for(const k of ['object','status','span'])e(k).onchange=()=>{offset=0;refresh()}
  e('prev').onclick=()=>{offset=Math.max(0,offset-50);refresh()}
  e('next').onclick=()=>{offset+=50;refresh()}
  e('close').onclick=()=>{selected=null;e('detail').hidden=true}
  e('ack').onsubmit=async ev=>{
    ev.preventDefault()
    try{await api('incidents/ack',{id:selected,note:e('ack').elements.note.value});e('ack').reset();await refresh();notice('研判已记录')}
    catch(err){notice(err.message)}
  }
  return {open(){active=true;refresh()},close(){active=false;clearTimeout(timer);serial++}}
})()
const releaseView=(()=>{
  const e=id=>$('#r-'+id)
  let active=false,timer,serial=0,view,target
  const labels={offline:'未连接或状态过期',idle:'已启动，尚无在线版本',pending:'工作核切换中',applied:'全部工作核已确认',restart_required:'配置不兼容，须重新部署',invalid_rate:'限速不适合实际工作核数',invalid:'配置解析失败',persist_failed:'可靠持久化失败，未切换',stale:'旧版本被拒绝',stopped:'进程已停止'}
  function render(){
    e('cards').replaceChildren()
    const v=view,r=v.runtime,admin=state.user.role==='admin'
    for(const [k,val] of [['草稿版本',v.draft],['最新发布版本',v.revision||'未发布'],['控制面文件版本',v.published??'未发布'],['数据面确认版本',r.state==='offline'||r.state==='stopped'?'未知':r.active||'启动配置']])opCard(e('cards'),k,val)
    e('runtime').textContent=labels[r.state]+' · 请求版本 '+(r.requested??'—')+' · 实际 RX 工作核 '+(r.lanes??'—')+(r.t?' · '+stamp(r.t):'')
    e('form').hidden=!admin
    const input=e('form').elements.lanes
    if(!input.dataset.edited && r.lanes)input.value=r.lanes
    table('#r-history',['版本','草稿版本','时间','操作者','原因','操作'],v.history.map(h=>[
      h.revision+(h.rollback_of?'（回滚 '+h.rollback_of+'）':''),h.catalog_revision,stamp(h.created),h.actor,h.reason,
      admin?[['回滚至此版本',()=>{target=h.revision;e('target').textContent='回滚至版本 '+target;e('rollback').reset();e('dialog').showModal()}]]:'只读'
    ]))
  }
  async function refresh(){
    clearTimeout(timer);const id=++serial
    try{const r=await api('defense/releases',{});if(!active||id!==serial)return;view=r;render()}
    catch(err){if(active&&id===serial)e('runtime').textContent=err.message}
    if(active&&id===serial)timer=setTimeout(refresh,(state?.settings.refresh||5)*1000)
  }
  e('refresh').onclick=refresh
  e('form').elements.lanes.oninput=ev=>ev.target.dataset.edited='1'
  e('form').onsubmit=async ev=>{
    ev.preventDefault()
    if(!view||!confirm('发布草稿版本 '+view.draft+'？数据面校验通过后会影响实际流量。'))return
    try{await api('defense/release',{op:'publish',revision:view.revision,draft:view.draft,lanes:Number(e('form').elements.lanes.value),reason:e('form').elements.reason.value});e('form').elements.reason.value='';await refresh();notice('已创建发布版本，等待数据面确认')}
    catch(err){notice(err.message)}
  }
  e('cancel').onclick=()=>e('dialog').close()
  e('rollback').onsubmit=async ev=>{
    ev.preventDefault()
    try{await api('defense/release',{op:'rollback',revision:view.revision,target,reason:e('rollback').elements.reason.value});e('dialog').close();await refresh();notice('已提交回滚，等待数据面确认')}
    catch(err){notice(err.message)}
  }
  return {open(){active=true;refresh()},close(){active=false;clearTimeout(timer);serial++}}
})()
