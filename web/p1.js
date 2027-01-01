'use strict'
const effectView=(()=>{
  const e=id=>document.getElementById('v-'+id)
  let active=false,serial=0,view
  const rate=(n,dt)=>dt?fmt(n/dt):'—'
  const pct=(n,d)=>d?fmt(100*n/d)+'%':'—'
  const ratioText=(w)=>w.totals.dt?fmt(w.totals.dt)+' / '+fmt(w.end-w.start)+' 秒 · '+fmt(100*w.totals.coverage)+'%':'暂无有效采样'
  function draw(){
    if(!active||!view?.evaluation)return
    const p=view.evaluation,tracks=[{key:'hit_rate',color:dashColors.hit},{key:'drop_rate',color:dashColors.drop}]
    for(const k of ['before','after']){
      const w=p[k]
      dashPlot(e(k),w.series.map(r=>({...r,hit_rate:r.dt?r.hits/r.dt:null,drop_rate:r.dt?r.drops/r.dt:null})),w.end,Math.max(1,w.end-w.start),tracks,{step:p.step,lines:true})
    }
  }
  function render(r){
    const versions=r.history.map(x=>new Option('版本 '+x.revision+(x.rollback_of?'（回滚 '+x.rollback_of+'）':'')+' · '+stamp(x.created),String(x.revision)))
    e('version').replaceChildren(...(versions.length?versions:[new Option('暂无版本','')]))
    if(r.revision&&!r.history.some(x=>x.revision===r.revision))e('version').append(new Option('版本 '+r.revision,String(r.revision)))
    e('version').value=r.revision??''
    e('object').replaceChildren(...(r.objects.length?r.objects.map(o=>new Option(o.name+' · '+o.cidr,JSON.stringify([o.id,o.cidr]))):[new Option('暂无对象','')]))
    if(r.selected)e('object').value=JSON.stringify([r.selected.id,r.selected.cidr])
    e('content').hidden=!r.evaluation
    if(!r.evaluation){e('status').textContent=r.revision?'该版本没有可评估的对象。':'暂无历史发布版本，请先保存并发布策略。';return}
    const p=r.evaluation,b=p.before,a=p.after,x=b.totals,y=a.totals
    e('status').textContent=p.anchor_kind==='confirmation'?'已记录全部工作核确认，按变更时点对照。':'未记录数据面确认，以下仅为发布时间对照，不能视为已生效。'
    dashCards(e('cards'),[['版本 / 模式',r.revision+' · '+dashModes[r.mode]],['发布时间',stamp(p.published)],['首次观察确认',p.confirmed?stamp(p.confirmed):'未记录'],['后续发布截断',p.next_publication&&p.next_publication<p.anchor+r.span?stamp(p.next_publication):'无']])
    const values=[
      ['观测区间',stamp(b.start)+' ～ '+stamp(b.end),stamp(a.start)+' ～ '+stamp(a.end)],
      ['有效采样与覆盖率',ratioText(b),ratioText(a)],
      ['入方向平均带宽 Mbps',rate(x.bytes*8/1e6,x.dt),rate(y.bytes*8/1e6,y.dt)],
      ['入方向平均包速率 pps',rate(x.packets,x.dt),rate(y.packets,y.dt)],
      ['策略命中包数',x.dt?fmt(x.hits):'—',y.dt?fmt(y.hits):'—'],
      ['平均命中 pps',rate(x.hits,x.dt),rate(y.hits,y.dt)],
      ['命中占入方向报文',x.dt?pct(x.hits,x.packets):'—',y.dt?pct(y.hits,y.packets):'—'],
      ['实际策略丢包',x.dt?fmt(x.drops):'—',y.dt?fmt(y.drops):'—'],
      ['平均实际丢包 pps',rate(x.drops,x.dt),rate(y.drops,y.dt)],
      ['实际丢包占命中',x.dt?pct(x.drops,x.hits):'—',y.dt?pct(y.drops,y.hits):'—'],
      ['状态资源不足',x.dt?fmt(x.state_miss):'—',y.dt?fmt(y.state_miss):'—']
    ]
    for(const [key,label] of Object.entries(dashCauses))if(key!=='state_miss')
      values.push([label+'命中 · 包',x.dt?fmt(x[key]):'—',y.dt?fmt(y[key]):'—'])
    table('#v-comparison',['指标','发布前','发布 / 确认后'],values)
    e('rule-note').textContent='与'+(r.previous_revision?'上一发布版本 '+r.previous_revision:'无历史配置')+'对比；仅比较相同对象 / CIDR 的规则。类别计数可能重叠，未实现同类逐规则历史计数。'
    const ruleLabels={acl:'源 IP 名单',limit:'流量限速',discard:'协议丢弃',tcp_session:'TCP 会话',tcp_new:'新建连接限制',tcp_concurrent:'并发连接限制',tcp_half_open:'半连接限制',tcp_proxy:'SYN Proxy / 源认证',tcp_slow:'客户端进展超时',tcp_retransmit:'异常重传限制',tcp_session_check:'严格会话检查'}
    const value=v=>v==null?'—':v.join(' / ')
    table('#v-rules',['类型','匹配项','变更前','变更后'],r.rule_changes.map(x=>[ruleLabels[x.rule]||x.rule,x.match||'整个对象',value(x.before),value(x.after)]))
    draw()
  }
  async function refresh(revision){
    const id=++serial
    const [object,cidr]=JSON.parse(e('object').value||'["",""]')
    const selected=revision??(Number(e('version').value)||null)
    e('status').textContent='正在读取历史采样…'
    try{
      const r=await api('defense/effectiveness',{revision:selected,span:Number(e('span').value),mode:e('mode').value,object,cidr})
      if(active&&id===serial){view=r;render(r)}
    }catch(err){if(active&&id===serial){e('content').hidden=true;e('status').textContent=err.message}}
  }
  e('refresh').onclick=()=>refresh()
  for(const k of ['version','object','span','mode'])e(k).onchange=()=>refresh()
  window.addEventListener('resize',draw)
  return {open(context){active=true;refresh(context?.revision)},close(){active=false;serial++}}
})()
const auditView=(()=>{
  const e=id=>document.getElementById('au-'+id)
  const labels={'object.save':'保存对象草稿','object.delete':'删除对象','template.save':'保存模板','template.delete':'删除模板',
    'release.publish':'策略发布','release.rollback':'策略回滚','block.add':'添加临时封禁','block.remove':'解除临时封禁',
    'incident.review':'事件研判','adaptive.change':'自适应配置','rule.save':'保存节点告警','rule.remove':'删除节点告警',
    'settings.change':'修改系统参数','user.change':'用户配置'}
  for(const [k,v] of Object.entries(labels))e('action').append(new Option(v,k))
  let active=false,serial=0,offset=0
  function detail(r){
    e('detail').hidden=false
    dashCards(e('cards'),[['操作者',r.actor],['操作',labels[r.action]],['目标',r.target],['关联事件',r.event_id||'—']])
    e('json').textContent=JSON.stringify(r.detail,null,2)
    e('detail').scrollIntoView({block:'start'})
  }
  async function refresh(){
    const id=++serial
    e('detail').hidden=true;e('status').textContent='正在读取审计记录…'
    try{
      const r=await api('audit',{span:Number(e('span').value),action:e('action').value,actor:e('actor').value.trim(),event:e('event').value.trim(),offset})
      if(!active||serial!==id)return
      table('#au-list',['时间','操作者','操作','变更对象','关联事件','详情'],r.rows.map(row=>[
        stamp(row.t),row.actor,labels[row.action]||row.action,row.target,row.event_id?'已关联':'—',[['查看详情',()=>detail(row)]]
      ]))
      e('status').textContent=r.rows.length?'本页 '+r.rows.length+' 条记录':'暂无符合筛选条件的审计记录'
      e('page').textContent='第 '+(offset/50+1)+' 页';e('prev').disabled=offset===0;e('next').disabled=!r.more
    }catch(err){if(active&&id===serial)e('status').textContent=err.message}
  }
  e('refresh').onclick=()=>{offset=0;refresh()}
  e('clear').onclick=()=>{e('span').value='86400';e('action').value='';e('actor').value='';e('event').value='';offset=0;refresh()}
  e('prev').onclick=()=>{offset=Math.max(0,offset-50);refresh()}
  e('next').onclick=()=>{offset+=50;refresh()}
  e('close').onclick=()=>e('detail').hidden=true
  return {open(context){active=true;offset=0;if(context?.event){e('event').value=context.event;e('span').value='7776000';e('action').value='';e('actor').value=''}refresh()},close(){active=false;serial++}}
})()
