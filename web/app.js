'use strict'
const $ = s => document.querySelector(s)
const all = s => [...document.querySelectorAll(s)]
const metrics = {pps:'总包速率 · pps',bps:'带宽 · bps',tcp:'TCP · pps',udp:'UDP · pps'}
const stamp = t => new Date(t*1000).toLocaleString('zh-CN',{hour12:false})
const fmt = n => n.toLocaleString('zh-CN',{maximumFractionDigits:3})
let state, timer, message
function notice(text){
  clearTimeout(message)
  $('#notice').textContent=text
  $('#notice').hidden=false
  message=setTimeout(()=>$('#notice').hidden=true,3500)
}
async function api(path,data){
  const r=await fetch('/'+path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)})
  if(r.status===401){
    $('#console').hidden=true
    $('#login').hidden=false
    if(state) location.reload()
    if(path==='report') return null
  }
  if(!r.ok && (path.startsWith('defense')||path.startsWith('monitor')||path.startsWith('incidents')||path.startsWith('adaptive')||path==='dashboard'||path==='resources'||path==='audit')){
    const data=await r.json()
    throw Error(data.error || '操作失败，请检查权限和配置参数')
  }
  if(!r.ok) throw Error(path==='login'?'用户名或密码错误':'操作失败，请检查权限、名称、密码和参数范围')
  return r.json()
}
let activePage
function setNav(name){
  const button=all('nav button').find(b=>b.dataset.page===name&&!b.hidden)
  if(!button)return
  activePage=name
  all('nav button').forEach(el=>{
    const active=el===button
    el.classList.toggle('active',active)
    if(active)el.setAttribute('aria-current','page')
    else el.removeAttribute('aria-current')
  })
  $('main h1').textContent=button.textContent
}
function page(name,context){
  const button=all('nav button').find(b=>b.dataset.page===name&&!b.hidden)
  if(!button)return
  const section=name==='templates'?'defense':name==='blocks'?'monitor':name
  const fromDefense=['defense','templates'].includes(activePage)
  if(section==='defense'){
    if(!defenseView.open(name==='templates'?'templates':'objects',context))return
  }else if(fromDefense&&!defenseView.leave())return
  const views={monitor:monitorView,incidents:incidentView,releases:releaseView,adaptive:adaptiveView,
               overview:overviewView,hits:hitsView,resources:resourceView,effectiveness:effectView,audit:auditView}
  for(const [key,view] of Object.entries(views))if(key!==section)view.close()
  all('main > .workspace > section').forEach(el=>el.hidden=el.id!==section)
  $('#monitor').classList.toggle('blocks-only',name==='blocks')
  setNav(name)
  $('#navigation').classList.remove('expanded')
  $('#nav-toggle').setAttribute('aria-expanded','false')
  window.scrollTo(0,0)
  if(name==='traffic'&&state)draw()
  if(views[section])views[section].open(context)
}
$('#nav-toggle').onclick=()=>{
  const expanded=$('#navigation').classList.toggle('expanded')
  $('#nav-toggle').setAttribute('aria-expanded',String(expanded))
}
all('nav button').forEach(el=>el.onclick=()=>page(el.dataset.page))
all('[data-jump]').forEach(el=>el.onclick=()=>page(el.dataset.jump))
function fill(form,data){
  form.reset()
  for(const [k,v] of Object.entries(data)){
    const field=form.elements.namedItem(k)
    if(field) field.value=v
  }
}
function table(id,head,rows){
  const root=$(id)
  root.replaceChildren()
  if(!rows.length){root.classList.add('empty-table');root.textContent='暂无记录';TGIcons.decorate(root,'inbox');return}
  root.classList.remove('empty-table')
  const table=document.createElement('table')
  root.append(table)
  for(const row of [head,...rows]){
    const tr=table.insertRow()
    for(const value of row){
      const td=document.createElement(row===head?'th':'td')
      tr.append(td)
      if(Array.isArray(value)){
        for(const [label,action] of value){
          const b=document.createElement('button')
          b.textContent=label
          TGIcons.action(b,label)
          b.onclick=action
          td.append(b)
        }
      }else td.textContent=value
    }
  }
}
function draw(){
  const canvas=$('#traffic canvas'), w=canvas.clientWidth, h=canvas.clientHeight
  if(!w || !state)return
  canvas.width=w*2
  canvas.height=h*2
  const ctx=canvas.getContext('2d')
  ctx.scale(2,2)
  const list=state.series, rates=list.map(x=>8*x.bytes/x.dt/1e6)
  const max=Math.max(...list.map(r=>r.peak_bps/1e6),0.001)
  ctx.fillStyle='#526881'
  ctx.font='12px system-ui'
  if(!list.length){ctx.textAlign='center';ctx.fillText('暂无采样，请检查采集进程与统计套接字',w/2,h/2,Math.max(1,w-16));return}
  for(let i=0;i<=4;i++){
    const y=10+(h-30)*i/4
    ctx.fillText(fmt(max*(4-i)/4),0,y+4)
    ctx.fillStyle='#e8eef3'
    ctx.fillRect(62,y,w-62,1)
    ctx.fillStyle='#526881'
  }
  ctx.fillStyle='#0c7892'
  const span=Number($('#span').value)
  rates.forEach((v,i)=>{
    const x=62+(w-66)*Math.max(0,Math.min(1,(list[i].t-state.end+span)/span))
    ctx.fillStyle='#0c7892'
    ctx.fillRect(x,h-20-v/max*(h-30),Math.max(1,(w-66)/150-1),Math.max(1,v/max*(h-30)))
    ctx.fillStyle='#bf5b17'
    ctx.fillRect(x,h-20-list[i].peak_bps/1e6/max*(h-30),Math.max(1,(w-66)/150-1),2)
  })
}
window.onresize=draw
function render(initial){
  const {user,settings,latest,series,alerts,rules,users}=state
  const admin=user.role==='admin'
  $('#login').hidden=true
  $('#console').hidden=false
  $('#account').textContent=user.name+' · '+(admin?'管理员':'只读')
  $('#node').textContent=settings.title
  all('nav button[data-admin]').forEach(b=>b.hidden=!admin)
  $('#nav-admin').hidden=!admin
  $('#rule').hidden=!admin
  $('#revision').textContent='已保存版本 '+state.revision+' · 最近加载版本 '+(state.applied||'暂无')+' · 最多启用 16 条规则'
  $('#retention').textContent=state.timescale?'保留天数仅适用于告警。时序数据按各级保留策略自动清理。':'缩短保留时间将清理过期流量和告警记录。'
  if(initial){
    if(state.timescale) $('#span').append(new Option('最近 30 天','2592000'),new Option('最近 365 天','31536000'))
    page('overview')
    fill($('#settings'),{...settings,name:settings.title})
  }
  const x=latest[0], fresh=x && state.now-x.t<=5
  $('#status').textContent=x?(fresh?'采集中 · ':'采样中断 · 最后记录 ')+stamp(x.t):'等待采集进程上报'
  $('#status').dataset.state=fresh?'online':x?'warning':'waiting'
  const sum=k=>series.reduce((s,r)=>s+r[k],0)
  $('#peak').textContent=series.length?'最高 '+fmt(Math.max(...series.map(r=>r.peak_bps))/1e6)+' Mbps · 有效采样 '+fmt(sum('dt'))+' 秒 · 数据粒度 '+state.width+' 秒':''
  $('#cards').replaceChildren()
  for(const [label,value] of [['当前带宽 · Mbps',fresh?8*x.bytes/x.dt/1e6:null],['当前包速率 · pps',fresh?x.packets/x.dt:null],['区间报文',series.length?sum('packets'):null],['区间流量 · MB',series.length?sum('bytes')/1e6:null]]){
    const tile=document.createElement('div'), num=document.createElement('b')
    tile.textContent=label
    TGIcons.metric(tile,label)
    num.textContent=value===null?'—':fmt(value)
    tile.append(num)
    $('#cards').append(tile)
  }
  $('#time').textContent=stamp(state.end-Number($('#span').value))+' 至 '+stamp(state.end)
  const protocol=$('#protocol')
  protocol.replaceChildren()
  if(!series.length){protocol.classList.add('protocol-empty');protocol.textContent='暂无采样'}
  else{
    protocol.classList.remove('protocol-empty')
    const packets=sum('packets')
    for(const [name,count] of [['TCP',sum('tcp')],['UDP',sum('udp')],['其他',Math.max(0,packets-sum('tcp')-sum('udp'))]]){
      const item=document.createElement('div'), label=document.createElement('div'), value=document.createElement('span'),bar=document.createElement('progress')
      item.className='protocol-item'
      label.className='protocol-label'
      label.textContent=name
      value.textContent=fmt(count)+' · '+fmt(packets?100*count/packets:0)+'%'
      label.append(value)
      bar.max=Math.max(1,packets)
      bar.value=count
      bar.setAttribute('aria-label',name+' 报文占比')
      item.append(label,bar)
      protocol.append(item)
    }
  }
  draw()
  table('#alerts',['时间','策略','指标','实际值','阈值'],alerts.map(a=>[stamp(a.t),a.name,metrics[a.metric],fmt(a.value),fmt(a.threshold)]))
  table('#rules',['策略','指标','阈值','状态','操作'],rules.map(r=>[r.name,metrics[r.metric],fmt(r.threshold),r.enabled?'启用':'停用',admin?[['编辑',()=>fill($('#rule'),r)],['删除',async()=>{
    if(confirm('删除策略 '+r.name+'？'))try{await api('remove',{name:r.name});await refresh()}catch(e){notice(e.message)}
  }]]:'只读']))
  table('#users',['用户名','角色','状态','操作'],users.map(u=>[u.name,u.role==='admin'?'管理员':'只读',u.enabled?'正常':'停用',[['编辑',()=>fill($('#user'),u)]]]))
}
let request=0
async function refresh(){
  clearTimeout(timer)
  const id=++request
  try{
    const data=await api('report',{span:Number($('#span').value)})
    if(!data || id!==request)return
    const initial=!state
    state=data
    render(initial)
  }catch(e){notice(e.message);$('#status').textContent='连接失败，正在重试';$('#status').dataset.state='warning'}
  if(id===request)timer=setTimeout(refresh,(state?.settings.refresh||5)*1000)
}
$('#span').onchange=refresh
$('#logout').onclick=async()=>{await api('logout',{});location.reload()}
for(const form of all('form:not(#d-editor):not(#d-dialog-form):not(#m-block):not(#i-ack):not(#r-form):not(#r-rollback):not(#a-form):not(#i-block-form)'))form.onsubmit=async e=>{
  e.preventDefault()
  const d=Object.fromEntries(new FormData(form))
  for(const k of ['enabled','threshold','refresh','days'])if(k in d)d[k]=Number(d[k])
  if(form.id==='settings' && d.days<state.settings.days && !confirm('立即删除超出新保留时间的历史记录？'))return
  if(form.id==='user' && state.users.some(u=>u.name===d.name) && !confirm('更新用户 '+d.name+' 并使其会话失效？'))return
  try{
    await api(form.id,d)
    if(form.id!=='settings')form.reset()
    if(form.id!=='login')notice('已保存')
    await refresh()
  }catch(err){notice(err.message)}
}
$('#export').onclick=()=>{
  const data=['end_unix,seconds,packets,bytes,tcp,udp,peak_bps,peak_pps,samples',...state.series.map(r=>[r.t,r.dt,r.packets,r.bytes,r.tcp,r.udp,r.peak_bps,r.peak_pps,r.samples].join(','))]
  const a=document.createElement('a')
  a.href=URL.createObjectURL(new Blob([data.join('\n')],{type:'text/csv'}))
  a.download='traffic-guard.csv'
  a.click()
  setTimeout(()=>URL.revokeObjectURL(a.href),1000)
}
window.addEventListener("DOMContentLoaded",refresh,{once:true})
