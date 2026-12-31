'use strict'
// Shared compact charts: data only, no CDN and no interpolated zeros.
const dashColors={hit:'#b97317',drop:'#b13d42',cpu:'#087b92',memory:'#637ab4',disk:'#63788c',event:'#087b92'}
const dashModes={monitor:'观察',enforce:'直路执行'}
const dashCauses={rate_hits:'限速',acl_hits:'静态黑名单',block_hits:'临时黑名单',tcp_hits:'TCP 会话',protocol_hits:'协议规则丢弃',state_miss:'状态资源不足'}
const dashStates={active:'持续观察',quiet:'已恢复',interrupted:'采集不连续'}
const dashRuntime={offline:'未连接 / 状态过期',idle:'启动配置',pending:'切换中',applied:'已确认',restart_required:'需重新部署',invalid_rate:'限速参数无效',invalid:'配置无效',persist_failed:'持久化失败',stale:'旧版本被拒绝',stopped:'已停止'}
const dashFmt=n=>n==null?'—':fmt(n)
const dashPct=n=>n==null?'—':n.toFixed(1)+'%'
const ratio=(used,total)=>used==null||!total?null:100*used/total
const gib=n=>n==null?'—':(n/1073741824).toFixed(2)+' GiB'
const current=(row,now,age)=>row&&row.t<=now&&now-row.t<=age
const rowTime=t=>t==null?'等待上报':stamp(t)
function dashCards(root,items){
  root.replaceChildren()
  for(const [label,value] of items)opCard(root,label,value)
}
function dashBars(root,items,empty='暂无统计'){
  root.replaceChildren()
  if(!items.length){const p=document.createElement('p');p.className='empty-table';p.textContent=empty;TGIcons.decorate(p,'inbox');root.append(p);return}
  const max=Math.max(1,...items.map(x=>x[1]||0))
  for(const [name,count,color] of items){
    const row=document.createElement('div'),label=document.createElement('div'),value=document.createElement('span'),progress=document.createElement('progress')
    row.className='dash-bar';label.className='protocol-label';label.textContent=name;value.textContent=dashFmt(count);label.append(value)
    progress.max=max;progress.value=count||0;progress.setAttribute('aria-label',name+' '+dashFmt(count))
    progress.className=color||'';row.append(label,progress);root.append(row)
  }
}
function dashPlot(canvas,rows,end,span,tracks,options={}){
  const w=canvas.clientWidth,h=canvas.clientHeight||210
  if(!w)return
  const scale=Math.min(2,window.devicePixelRatio||1);canvas.width=Math.round(w*scale);canvas.height=Math.round(h*scale)
  const ctx=canvas.getContext('2d');ctx.scale(scale,scale);ctx.font='11px system-ui, sans-serif'
  const points=rows.flatMap(r=>tracks.map(t=>r[t.key])).filter(x=>x!=null&&Number.isFinite(x))
  ctx.fillStyle='#526881'
  if(!points.length){ctx.textAlign='center';ctx.fillText('暂无采样记录',w/2,h/2);return}
  const max=options.max||Math.max(1,...points),left=w<360?45:58,right=w-12,top=13,bottom=h-28
  const y=n=>bottom-(bottom-top)*Math.min(1,Math.max(0,n/max))
  const x=t=>left+(right-left)*Math.min(1,Math.max(0,(t-end+span)/span))
  for(let i=0;i<=4;i++){
    const val=max*(4-i)/4,py=y(val)
    ctx.fillStyle='#526881';ctx.fillText(options.max?val.toFixed(0)+'%':Intl.NumberFormat('zh-CN',{notation:'compact',maximumFractionDigits:1}).format(val),0,py+4,left-4)
    ctx.strokeStyle='#e0e8ef';ctx.beginPath();ctx.moveTo(left,py);ctx.lineTo(right,py);ctx.stroke()
  }
  const bw=Math.max(1,Math.min(13,(right-left)*(options.step||span/60)/span/tracks.length-1))
  tracks.forEach((t,i)=>{
    ctx.strokeStyle=t.color;ctx.fillStyle=t.color;ctx.lineWidth=1.6
    let prev=null
    for(const r of rows){
      const v=r[t.key];if(v==null||!Number.isFinite(v)){prev=null;continue}
      if(options.lines){
        if(prev&&r.t-prev.t<=2*(options.step||15)){ctx.beginPath();ctx.moveTo(x(prev.t),y(prev.v));ctx.lineTo(x(r.t),y(v));ctx.stroke()}
        ctx.beginPath();ctx.arc(x(r.t),y(v),1.7,0,2*Math.PI);ctx.fill();prev={t:r.t,v}
      }else if(v>0)ctx.fillRect(Math.max(left,Math.min(right-bw,x(r.t)+(i-(tracks.length-1)/2)*bw-bw/2)), y(v),bw,Math.max(1,bottom-y(v)))
    }
  })
  ctx.fillStyle='#526881';const label=t=>new Date(t*1000).toLocaleString('zh-CN',{month:'numeric',day:'numeric',hour:'2-digit',minute:'2-digit',hour12:false})
  ctx.fillText(label(end-span),left,h-7);ctx.textAlign='right';ctx.fillText(label(end),right,h-7)
}
function dashHealth(root,items){
  root.replaceChildren()
  for(const [label,value,kind] of items){
    const entry=document.createElement('div'),name=document.createElement('span'),status=document.createElement('strong')
    name.textContent=label;status.textContent=value;status.className=kind||'';entry.append(name,status);root.append(entry)
  }
}
const hitTracks=[{key:'hits',color:dashColors.hit},{key:'drops',color:dashColors.drop}]
function makeStatsView(prefix,render){
  const e=id=>document.getElementById(prefix+'-'+id)
  let active=false,serial=0,timer,view
  function draw(){if(active&&view)dashPlot(e('trend'),view.series,view.end,view.span,hitTracks,{step:view.step})}
  async function refresh(){
    clearTimeout(timer);const id=++serial
    e('status').textContent='正在刷新统计…'
    try{
      const [object,cidr]=JSON.parse(e('object')?.value||'["",""]')
      const r=await api('dashboard',{span:Number(e('span').value),mode:e('mode')?.value||'all',object,cidr})
      if(!active||id!==serial)return
      view=r
      if(r.timescale&&!e('span').querySelector('[value="86400"]'))e('span').append(new Option('最近 24 小时','86400'))
      if(e('object')){
        const key=e('object').value
        e('object').replaceChildren(new Option('全部对象',''),...r.objects.map(o=>new Option(o.name+' · '+o.cidr,JSON.stringify([o.id,o.cidr]))))
        e('object').value=key
      }
      render(r,e);draw()
    }catch(err){if(active&&id===serial)e('status').textContent='统计刷新失败 · '+err.message}
    if(active&&id===serial)timer=setTimeout(refresh,20000)
  }
  e('span').onchange=refresh;e('refresh').onclick=refresh
  if(e('mode'))e('mode').onchange=refresh
  if(e('object'))e('object').onchange=refresh
  window.addEventListener('resize',draw)
  return {open(context){
    if(context&&e('object')){
      const value=JSON.stringify([context.id,context.cidr])
      e('object').append(new Option(context.name+' · '+context.cidr,value));e('object').value=value
    }
    active=true;refresh()
  },close(){active=false;serial++;clearTimeout(timer)}}
}
const overviewView=makeStatsView('o',(v,e)=>{
  const live=current(v.node_latest,v.now,5),sampled=v.totals.windows>0,host=current(v.host_latest,v.now,45)?v.host_latest:null
  e('status').textContent='统计截至 '+stamp(v.end)+' · '+(sampled?'已收到对象采样':'暂无对象采样，不能判断攻击是否发生')
  dashCards(e('cards'),[
    ['实时带宽',live?fmt(v.node_latest.bytes*8/v.node_latest.dt/1e6)+' Mbps':'—'],
    ['实时包速率',live?fmt(v.node_latest.packets/v.node_latest.dt)+' pps':'—'],
    ['已配置防护对象',fmt(v.configured_objects)],
    ['周期内异常事件',fmt(v.events.total)],
    ['周期内策略命中',sampled?fmt(v.totals.hits)+' 包':'—'],
    ['周期内实际丢包',sampled?fmt(v.totals.drops)+' 包':'—'],
    ['持续观察事件',fmt(v.events.counts.active)],
    ['节点阈值告警',fmt(v.alert_count)]])
  dashBars(e('event-states'),Object.entries(dashStates).map(([k,n])=>[n,v.events.counts[k],k==='active'?'bar-warn':k==='quiet'?'bar-ok':'bar-muted']))
  e('review').textContent='已研判 '+fmt(v.events.reviewed)+' / '+fmt(v.events.total)+' · 事件基于记录，不等同于确认攻击。'
  dashBars(e('ranking'),v.ranking.slice(0,5).map(r=>[r.name+' · '+r.cidr+' · '+dashModes[r.mode],r.hits,'bar-warn']),'暂无对象命中记录')
  e('trend-note').textContent='对象范围汇总 · '+(sampled?'观察命中 '+fmt(v.modes.monitor.hits)+' 包 · 执行命中 '+fmt(v.modes.enforce.hits)+' 包':'未收到防护对象遥测')
  dashHealth(e('health'),[
    ['节点流量采集',live?'采集中':v.node_latest?'采样过期':'等待上报',live?'health-ok':'health-muted'],
    ['对象遥测',v.object_latest!=null&&v.now-v.object_latest<=5?'采集中':v.object_latest!=null?'采样过期':'等待上报'],
    ['数据面策略状态',dashRuntime[v.runtime.state]||v.runtime.state],
    ['最新发布版本',v.release||'未发布'],
    ['数据面确认版本',['offline','stopped'].includes(v.runtime.state)?'未知':v.runtime.active??'—'],
    ['CPU 使用率',dashPct(host?.cpu_pct)],
    ['内存使用率',dashPct(ratio(host?.mem_used,host?.mem_total))],
    ['磁盘使用率',dashPct(ratio(host?.disk_used,host?.disk_total))]])
})
const hitsView=makeStatsView('h',(v,e)=>{
  const t=v.totals,known=t.windows>0
  e('status').textContent='统计截至 '+stamp(v.end)+' · '+(known?'数据粒度 '+v.width+' 秒':'暂无所选范围的对象采样')
  dashCards(e('cards'),[['对象范围命中',known?fmt(t.hits)+' 包':'—'],['实际丢包',known?fmt(t.drops)+' 包':'—'],
                     ['对象入方向报文',known?fmt(t.packets)+' 包':'—'],['状态资源不足',known?fmt(t.state_miss)+' 次':'—']])
  dashBars(e('causes'),known?Object.entries(dashCauses).map(([k,n])=>[n,t[k],k==='state_miss'?'bar-warn':'']):[],'暂无分类计数')
  table('#h-modes',['处置模式','命中 · 包','实际丢包 · 包','入方向报文'],Object.entries(v.modes).filter(([,x])=>x.windows>0).map(([m,x])=>[dashModes[m],fmt(x.hits),fmt(x.drops),fmt(x.packets)]))
  table('#h-ranking',['对象 / 地址','模式','命中','实际丢包','限速','静态名单','临时名单','TCP 会话','协议规则','资源不足'],v.ranking.map(r=>[
    r.name+' · '+r.cidr,dashModes[r.mode],...['hits','drops','rate_hits','acl_hits','block_hits','tcp_hits','protocol_hits','state_miss'].map(k=>fmt(r[k]))]))
  e('alert-note').textContent='周期内总告警次数 '+fmt(v.alert_count)
  table('#h-alerts',['规则名称（含历史）','指标','次数','最近触发'],v.alerts.map(r=>[r.name,metrics[r.metric]||r.metric,fmt(r.occurrences),stamp(r.last_at)]))
})
const resourceView=(()=>{
  const e=id=>document.getElementById('s-'+id)
  let active=false,serial=0,timer,view
  function draw(){if(active&&view)dashPlot(e('trend'),view.series,view.end,view.span,
    [{key:'cpu',color:dashColors.cpu},{key:'memory',color:dashColors.memory},{key:'disk',color:dashColors.disk}],{step:view.step,max:100,lines:true})}
  function render(v){
    const fresh=current(v.latest,v.now,45),r=fresh?v.latest:null
    e('status').textContent=v.latest?(fresh?'采样正常 · ':'采样过期 · 上次记录 ')+stamp(v.latest.t):'等待采集服务上报资源数据'
    e('cards').replaceChildren()
    const entries=[['CPU 使用率',r?.cpu_pct,r?.cpu_count==null?'—':fmt(r.cpu_count)+' 逻辑核'],
      ['内存使用率',ratio(r?.mem_used,r?.mem_total),gib(r?.mem_used)+' / '+gib(r?.mem_total)],
      ['磁盘使用率',ratio(r?.disk_used,r?.disk_total),gib(r?.disk_used)+' / '+gib(r?.disk_total)]]
    for(const [name,value,detail] of entries){
      const tile=document.createElement('div'),num=document.createElement('b'),sub=document.createElement('small'),label=document.createElement('span')
      label.textContent=name;TGIcons.metric(label,name);num.textContent=dashPct(value);sub.textContent=detail;tile.append(label,num)
      if(value!=null){const meter=document.createElement('progress');meter.max=100;meter.value=value;meter.setAttribute('aria-label',name);tile.append(meter)}
      tile.append(sub);e('cards').append(tile)
    }
    dashCards(e('info'),[['逻辑 CPU 核数',dashFmt(r?.cpu_count)],['1 分钟平均负载',r?.load1==null?'—':r.load1.toFixed(2)],
      ['主机运行时长',r?.uptime==null?'—':Math.floor(r.uptime/86400)+' 天 '+Math.floor(r.uptime%86400/3600)+' 小时'],['数据采样间隔',fmt(v.interval)+' 秒']])
    draw()
  }
  async function refresh(){
    clearTimeout(timer);const id=++serial
    try{const r=await api('resources',{span:Number(e('span').value)});if(!active||id!==serial)return;view=r;render(r)}
    catch(err){if(active&&id===serial)e('status').textContent='资源刷新失败 · '+err.message}
    if(active&&id===serial)timer=setTimeout(refresh,15000)
  }
  e('span').onchange=refresh;e('refresh').onclick=refresh;window.addEventListener('resize',draw)
  return {open(){active=true;refresh()},close(){active=false;serial++;clearTimeout(timer)}}
})()
