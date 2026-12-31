'use strict'
const monitorView=(()=>{
  const el=id=>document.getElementById('m-'+id)
  let active=false,timer,serial=0,view
  const pair=o=>JSON.stringify([o.id,o.cidr])
  const label=o=>o.name+' · '+o.cidr
  const modes={monitor:'观察',enforce:'执行'}
  const causes=[['rate_hits','限速'],['acl_hits','静态名单'],['block_hits','临时名单'],['tcp_hits','TCP 会话'],['protocol_hits','协议规则'],['state_miss','资源不足']]
  function tile(title,value){
    const box=document.createElement('div'), n=document.createElement('b')
    box.textContent=title
    TGIcons.metric(box,title)
    n.textContent=value==null?'—':fmt(value)
    box.append(n)
    el('cards').append(box)
  }
  function drawGraph(id,tracks){
    if(!view||!active)return
    const canvas=el(id), w=canvas.clientWidth, h=210
    if(!w)return
    const scale=window.devicePixelRatio||1
    canvas.width=w*scale;canvas.height=h*scale
    const ctx=canvas.getContext('2d');ctx.scale(scale,scale)
    ctx.font='11px system-ui, "Noto Sans CJK SC", sans-serif'
    const rows=view.series
    if(!rows.length){ctx.fillStyle='#526881';ctx.fillText('暂无对象采样',12,100);return}
    const max=Math.max(0.01,...rows.flatMap(r=>tracks.map(t=>t.value(r))))
    const left=55, right=w-9, top=12,bottom=180
    for(let i=0;i<=4;i++){
      const y=top+(bottom-top)*i/4
      ctx.fillStyle='#526881';ctx.fillText(fmt(max*(4-i)/4),0,y+4)
      ctx.strokeStyle='#e6edf2';ctx.beginPath();ctx.moveTo(left,y);ctx.lineTo(right,y);ctx.stroke()
    }
    for(const t of tracks){
      ctx.strokeStyle=t.color;ctx.lineWidth=2;ctx.fillStyle=t.color
      for(const r of rows){
        const x=left+(right-left)*(r.t-view.end+view.span)/view.span
        const y=bottom-(bottom-top)*t.value(r)/max
        // Discrete bucket bars keep gaps distinct from zero-valued observations.
        const width=Math.max(1,(right-left)/120-1)
        ctx.fillRect(x-width/2,y,width,Math.max(1,bottom-y))
      }
    }
    ctx.fillStyle='#526881'
    const short=t=>new Date(t*1000).toLocaleTimeString('zh-CN',{hour12:false,hour:'2-digit',minute:'2-digit'})
    ctx.fillText(short(view.end-view.span),left,200);ctx.textAlign='right';ctx.fillText(short(view.end),right,200)
  }
  function draw(){
    drawGraph('traffic',[{color:'#0b918d',value:r=>8*r.bytes/r.dt/1e6}])
    drawGraph('hits',[{color:'#cd762d',value:r=>r.hits/r.dt},{color:'#ac3939',value:r=>r.drops/r.dt}])
  }
  window.addEventListener('resize',draw)
  function render(){
    const v=view, admin=state.user.role==='admin', sel=v.selected
    el('object').replaceChildren(...v.objects.map(o=>new Option(label(o),pair(o))))
    if(sel)el('object').value=pair(sel)
    el('object').disabled=!sel
    if(v.timescale&&!el('span').querySelector('[value="2592000"]'))el('span').append(new Option('最近 30 天','2592000'))
    const latest=v.latest[0], fresh=latest&&v.now-latest.t<=5
    el('status').textContent=!sel?'请先配置防护对象，或启动支持对象遥测的数据面。':
      !latest?'等待该对象上报 · '+sel.cidr:
      (fresh?'采集中':'采样中断')+' · '+modes[latest.mode]+'模式 · '+stamp(latest.t)+' · 数据粒度 '+v.width+' 秒'
    el('cards').replaceChildren()
    const sum=k=>v.series.length?v.series.reduce((n,r)=>n+r[k],0):null
    tile('当前带宽 · Mbps',fresh?latest.bytes*8/latest.dt/1e6:null)
    tile('当前包速率 · pps',fresh?latest.packets/latest.dt:null)
    tile('区间策略命中 · 包',sum('hits'))
    tile('区间实际丢包 · 包',sum('drops'))
    el('export').disabled=!v.series.length
    table('#m-events',['采样时间','处置模式','命中 · 包','丢包 · 包','原因'],v.events.map(r=>
      [stamp(r.t),modes[r.mode],fmt(r.hits),fmt(r.drops),causes.filter(([k])=>r[k]).map(([k,n])=>n+' '+fmt(r[k])).join(' / ')]))
    el('block').hidden=!admin||!sel||!!sel.external
    el('version').textContent='配置版本 '+v.revision+' · 文件版本 '+(v.published<0?'未发布':v.published)
    el('publish').textContent=v.published===v.revision?'控制面文件已同步；实际生效以数据面加载及命中记录为准。':'等待控制服务发布最新版本。'
    table('#m-blocks',['源 IP','到期时间','管理员','原因','操作'],v.blocks.filter(b=>sel&&b.object_id===sel.id&&b.cidr===sel.cidr).map(b=>
      [b.src,stamp(b.expires),b.actor,b.reason,admin?[['解除',async()=>{
        if(confirm('解除 '+b.src+' 的临时封禁？'))await change({op:'remove',object:b.object_id,src:b.src})
      }]]:'只读']))
    draw()
  }
  async function refresh(){
    clearTimeout(timer)
    const id=++serial
    let [object,cidr]=JSON.parse(el('object').value||'["",""]')
    try{
      const result=await api('monitor',{object,cidr,span:Number(el('span').value)})
      if(!active||id!==serial)return
      view=result;render()
    }catch(e){if(active&&id===serial)el('status').textContent=e.message}
    if(active&&id===serial)timer=setTimeout(refresh,(state?.settings.refresh||5)*1000)
  }
  async function change(data){
    try{await api('monitor/block',data);notice('已保存临时黑名单配置');await refresh();return true}
    catch(e){notice(e.message);return false}
  }
  el('block').onsubmit=async e=>{
    e.preventDefault()
    const sel=view?.selected
    if(!sel||sel.external)return
    const d=Object.fromEntries(new FormData(el('block')))
    if(!confirm('对 '+sel.name+' 中的源地址 '+d.src+' 设置 '+d.minutes+' 分钟临时封禁？'))return
    const button=el('block').querySelector('button');button.disabled=true
    try{if(await change({op:'add',object:sel.id,cidr:sel.cidr,src:d.src,minutes:Number(d.minutes),reason:d.reason}))el('block').reset()}
    finally{button.disabled=false}
  }
  el('object').onchange=refresh
  el('span').onchange=refresh
  el('export').onclick=()=>{
    if(!view?.series.length)return
    const keys=['t','dt','packets','bytes','hits','drops','rate_hits','acl_hits','block_hits','tcp_hits','state_miss','protocol_hits']
    const csv=[keys.join(','),...view.series.map(r=>keys.map(k=>r[k]).join(','))].join('\n')
    const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([csv],{type:'text/csv'}))
    a.download='traffic-guard-object.csv';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000)
  }
  return {open(context){if(context){view=null;el('block').hidden=true;el('events').replaceChildren();el('blocks').replaceChildren();el('cards').replaceChildren();el("object").append(new Option(label(context),pair(context)));el("object").value=pair(context)}active=true;refresh()},close(){active=false;serial++;clearTimeout(timer)}}
})()
