'use strict'
const adaptiveView=(()=>{
  const e=id=>$('#a-'+id), form=e('form')
  const states={off:'已关闭',learning:'预热学习',ready:'正常检测',frozen:'基线冻结',excluded:'禁止学习（已有防护命中）',
    suspect:'异常待确认',alert:'异常已确认',gap:'采样不连续',plugin_error:'检测器异常',unavailable:'数据不可用',
    pending:'等待配置生效',stale:'遥测过期'}
  let active=false,timer,serial=0,view,dirty=false,loaded=''
  const format=(n,u)=>n==null?'—':u==='share'?(100*n).toFixed(1)+'%':u==='bps'?fmt(n/1e6)+' Mbps':fmt(n)+' pps'
  function model(){return view?.models.find(m=>m.mode===e('mode').value)}
  function renderForm(){
    const p=view.profile
    const key=view.selected?view.selected.id+'|'+view.selected.cidr+'|'+p.revision:''
    form.hidden=!view.selected||state.user.role!=='admin'
    e('readonly').hidden=!view.selected||state.user.role==='admin'
    if(!p||key===loaded&&dirty)return
    if(dirty&&loaded&&key!==loaded){e('status').textContent='配置已被其他操作更新，未保存修改已刷新。'}
    loaded=key;dirty=false;form.dataset.object=view.selected.id
    for(const [k,v] of Object.entries(p.config)){
      if(k!=='plugins')form.elements[k].value=v
    }
    e('plugins').replaceChildren()
    for(const plugin of view.plugins){
      const label=document.createElement('label'), input=document.createElement('input')
      input.type='checkbox';input.name='plugin';input.value=plugin.key;input.checked=p.config.plugins.includes(plugin.key)
      label.append(input,document.createTextNode(plugin.name+' · v'+plugin.version));e('plugins').append(label)
    }
    e('reset').disabled=!p.revision
  }
  function render(){
    const items=view.objects,sel=view.selected,p=view.profile,m=model()
    e('object').replaceChildren(...items.map(o=>new Option(o.name+' · '+o.cidr,JSON.stringify([o.id,o.cidr]))))
    if(sel)e('object').value=JSON.stringify([sel.id,sel.cidr])
    e('summary').replaceChildren()
    if(!sel){e('status').textContent='请先配置防护对象';form.hidden=true;e('metrics').textContent='暂无对象';draw();return}
    e('status').textContent=m?'最近采样 '+stamp(m.last_seen)+' · '+(states[m.status]||m.status):
      p.config.mode==='off'?'检测默认关闭，请管理员选择正常业务时段开启学习。':'等待该处置模式的新遥测。'
    if(m?.failed.length)e('status').textContent+=' · 检测器异常：'+m.failed.join('、')
    const ready=m?.metrics.filter(x=>x.mean!=null).length||0
    const enabled=view.plugins.filter(x=>p.config.plugins.includes(x.key)).reduce((n,x)=>n+x.metrics.length,0)
    opCard(e('summary'),'配置版本',p.revision||'未配置')
    opCard(e('summary'),'模型状态',states[m?.status]||(p.config.mode==='off'?'已关闭':'待采样'))
    opCard(e('summary'),'已学习指标',ready+' / '+enabled)
    opCard(e('summary'),'处置方式','仅告警')
    renderForm()
    const rows=m?.metrics||[]
    table('#a-metrics',['指标','当前值','基线','比较阈值','正常样本','连续异常','状态'],rows.map(x=>[
      x.name,format(x.value,x.unit),format(x.mean,x.unit),format(x.threshold,x.unit),fmt(x.n),x.streak,states[x.status]||x.status
    ]))
    const old=e('metric').value
    e('metric').replaceChildren(...rows.map(x=>new Option(x.name,x.key)))
    if(rows.some(x=>x.key===old))e('metric').value=old
    draw()
  }
  function draw(){
    const cv=e('chart'),w=cv.clientWidth,h=230
    if(!active||!w)return
    cv.width=w*2;cv.height=h*2
    const ctx=cv.getContext('2d');ctx.scale(2,2);ctx.font='12px system-ui'
    const m=model(),key=e('metric').value,spec=m?.metrics.find(x=>x.key===key)
    const points=(m?.history||[]).map(p=>({t:p.t,v:p.metrics[key]||[null,null,null]}))
    const vals=points.flatMap(p=>p.v).filter(v=>v!=null)
    ctx.fillStyle='#526881'
    if(!vals.length||!spec){ctx.fillText('等待基线采样',12,110);return}
    const ymax=Math.max(...vals, spec.unit==='share'?.01:1)*1.08, left=74, right=w-10, top=12,bottom=202
    for(let i=0;i<=4;i++){
      const y=top+(bottom-top)*i/4
      ctx.fillStyle='#526881';ctx.fillText(format(ymax*(4-i)/4,spec.unit),0,y+4)
      ctx.strokeStyle='#e6ecf2';ctx.beginPath();ctx.moveTo(left,y);ctx.lineTo(right,y);ctx.stroke()
    }
    const start=Math.min(points[0].t,points.at(-1).t-10),end=points.at(-1).t
    ;['#087f8c','#5277aa','#c47929'].forEach((color,j)=>{
      ctx.strokeStyle=color;ctx.fillStyle=color;ctx.lineWidth=2;ctx.beginPath()
      let prev=null
      for(const p of points){
        if(p.v[j]==null){prev=null;continue}
        const x=left+(right-left)*(p.t-start)/(end-start), y=bottom-(bottom-top)*p.v[j]/ymax
        if(prev===null||p.t-prev>20)ctx.moveTo(x,y);else ctx.lineTo(x,y)
        ctx.fillRect(x-1.5,y-1.5,3,3);prev=p.t
      }
      ctx.stroke()
    })
    ctx.fillStyle='#526881';ctx.fillText(new Date(start*1000).toLocaleTimeString('zh-CN'),left,225)
    const label=new Date(end*1000).toLocaleTimeString('zh-CN')
    ctx.fillText(label,right-ctx.measureText(label).width,225)
  }
  async function refresh(){
    clearTimeout(timer);const id=++serial
    const [object,cidr]=JSON.parse(e('object').value||'["",""]')
    try{
      const r=await api('adaptive',{object,cidr})
      if(!active||id!==serial)return
      view=r;render()
    }catch(err){if(active&&id===serial)e('status').textContent=err.message}
    if(active&&id===serial)timer=setTimeout(refresh,(state?.settings.refresh||5)*1000)
  }
  function config(){
    const c={}
    for(const k of ['warmup','sigma','growth','alpha','confirm'])c[k]=Number(form.elements[k].value)
    c.mode=form.elements.mode.value
    c.plugins=[...form.querySelectorAll('[name=plugin]:checked')].map(x=>x.value)
    return c
  }
  async function save(reset){
    if(!view?.selected||e('object').value!==JSON.stringify([view.selected.id,view.selected.cidr])||!form.reportValidity())return
    if(reset&&!confirm('清除该对象已有学习基线，重新预热？已有事件不变。'))return
    if(!reset&&config().mode!=='off'&&view.profile.config.mode==='off'&&!confirm('确认当前为正常业务学习时段？检测仅告警。'))return
    try{
      const {id,cidr}=view.selected
      await api('adaptive/change',{object:id,cidr,revision:view.profile.revision,config:config(),reset})
      dirty=false;loaded='';await refresh();notice(reset?'基线已重置':'检测配置已保存')
    }catch(err){notice(err.message)}
  }
  form.addEventListener('input',()=>{dirty=true})
  form.onsubmit=ev=>{ev.preventDefault();save(false)}
  e('reset').onclick=()=>save(true)
  e('object').onchange=()=>{dirty=false;loaded='';form.hidden=true;refresh()}
  e('mode').onchange=()=>view&&render()
  e('metric').onchange=draw;e('refresh').onclick=refresh
  window.addEventListener('resize',draw)
  return {open(){active=true;refresh()},close(){active=false;serial++;clearTimeout(timer)}}
})()
