'use strict'
const defenseView = (() => {
  const el = id => document.getElementById('d-'+id)
  const selectors = {
    ip:'全部 IPv4',tcp:'全部 TCP',syn:'TCP SYN',syn_ack:'TCP SYN-ACK',ack:'TCP ACK',
    fin_rst:'TCP FIN / RST',tcp_malformed:'TCP 异常报文',tcp_frag:'TCP 分片',
    udp_all:'全部 UDP',udp:'普通 UDP',udp_frag:'UDP 分片',icmp:'ICMP',other:'其他 IP 协议',
    dns_query:'DNS/UDP 请求',dns_reply:'DNS/UDP 应答',dns_short:'DNS/UDP 长度异常',
    http_port:'HTTP · TCP 80',tls_port:'TLS · TCP 443',quic_port:'QUIC · UDP 443',sip_port:'SIP · 5060',
    udp_malformed:'UDP 长度异常',icmp_malformed:'ICMP 短报文',ip_frag:'IPv4 分片',dns_malformed:'DNS 问题段异常',
    tcp_syn_payload:'SYN 携带载荷',tcp_urgent_pointer:'URG 未置位且指针非零',
    http_request:'HTTP/1 请求行特征',http_post:'HTTP/1 POST 请求行特征',
    tls_client_hello:'TLS ClientHello 开始特征',tls_app_data:'TLS 外层 ApplicationData 特征',
    dns_tcp_query:'DNS/TCP 请求特征',dns_tcp_reply:'DNS/TCP 应答特征'
  }
  const discards={
    tcp_malformed:'TCP 结构/标志异常',udp_malformed:'UDP 长度异常',icmp_malformed:'ICMP 短报文',
    dns_short:'DNS 固定头/长度异常',dns_malformed:'DNS 问题段结构异常',ip_frag:'全部 IPv4 分片',
    tcp_frag:'TCP 分片',udp_frag:'UDP 分片',
    tcp_syn_payload:'SYN 携带载荷（可能为合法 TFO）',tcp_urgent_pointer:'URG 未置位且指针非零'
  }
  const groups={
    general:{title:'通用 / IP',keys:['ip','other','ip_frag'],note:'对象总量、源 IP 黑白名单及非 TCP/UDP/ICMP 协议。总量限速可能同时影响正常业务。'},
    tcp:{title:'TCP',keys:['tcp','syn','syn_ack','ack','fin_rst','tcp_malformed','tcp_frag','tcp_syn_payload','tcp_urgent_pointer'],note:'SYN、SYN-ACK、ACK、FIN/RST、异常报文、分片及连接限制；SYN 载荷丢弃可能影响 TCP Fast Open，须谨慎启用。'},
    udp:{title:'UDP',keys:['udp','udp_all','udp_frag','udp_malformed'],note:'普通 UDP 不包含端口 53、443、5060 的完整 UDP 报文；全部 UDP 包含这些业务及分片、异常 UDP。'},
    http:{title:'HTTP',keys:['http_port','http_request','http_post'],note:'TCP/80 端口报文、HTTP/1 请求行和 POST 请求行特征限速。逐包观察，不重组 TCP，不等于完整 HTTP 请求速率。'},
    https:{title:'HTTPS / TLS',keys:['tls_port','tls_client_hello','tls_app_data'],note:'TCP/443 端口报文、TLS ClientHello 开始和外层 ApplicationData 记录头特征限速；不解密，不识别加密 HTTP 请求，未实现 SNI/ALPN 挑战。'},
    dns:{title:'DNS',keys:['dns_query','dns_reply','dns_short','dns_malformed','dns_tcp_query','dns_tcp_reply'],note:'DNS/UDP 请求、应答与长度/问题段异常防御；DNS/TCP 仅识别单个完整长度前缀消息的固定头，不做 TCP 重组。'},
    quic:{title:'QUIC',keys:['quic_port'],note:'UDP/443 端口特征限速，并非 QUIC 会话或版本识别。'},
    icmp:{title:'ICMP',keys:['icmp','icmp_malformed'],note:'ICMP 包速率、带宽及短报文丢弃；仅 IPv4。'},
    sip:{title:'SIP',keys:['sip_port'],note:'TCP/UDP 5060 端口特征限速，不执行 SIP 应用层认证。'}
  }
  const groupBySelector=Object.fromEntries(Object.entries(groups).flatMap(([key,g])=>g.keys.map(s=>[s,key])))
  const scopes = {object:'整个对象',dst:'每个目的 IP',src:'每个源 IP'}
  const units = {pps:'包/秒',kbps:'Kbps'}
  const quotas = {new:'新建连接/秒',concurrent:'并发连接数'}
  const actions = {deny:'黑名单 · 拒绝',allow:'白名单 · 允许'}
  const blank = () => ({acl:[],limits:[],tcp:null,discard:[]})
  const editor = el('editor'), dialog = el('dialog')
  let catalog, kind='objects', selected='', dirty=false, busy=false, admin=false, protocol='all', objectTab='policy', pendingTemplate
  const objects = () => kind==='objects'
  const type = () => objects()?'对象':'模板'
  const current = () => catalog[kind].find(x=>x.id===selected)
  const create = (tag,text,cls) => {
    const node=document.createElement(tag)
    if(text!==undefined)node.textContent=text
    if(cls)node.className=cls
    return node
  }
  const control = (title,node) => {
    const label=create('label',title)
    label.append(node)
    return label
  }
  function select(options,value){
    const node=create('select')
    for(const [k,v] of Object.entries(options))node.add(new Option(v,k))
    node.value=value
    return node
  }
  function selector(value){
    const node=create('select')
    for(const [key,group] of Object.entries(groups)){
      const optgroup=create('optgroup');optgroup.label=group.title
      for(const k of group.keys)optgroup.append(new Option(selectors[k],k))
      node.append(optgroup)
    }
    node.value=value
    return node
  }
  const protocolTabs={all:'全部策略',...Object.fromEntries(Object.entries(groups).map(([k,g])=>[k,g.title]))}
  function showProtocol(key){
    protocol=key
    const permits=s=>key==='all'||groupBySelector[s]===key
    el('group-title').textContent=key==='all'?'全部防护策略':groups[key].title+' 防护策略'
    el('group-desc').textContent=key==='all'?'选择协议查看并配置对应策略。所有协议修改统一保存和发布，未配置的规则不会自动启用。':groups[key].note
    for(const b of el('protocol-tabs').children){
      const g=b.dataset.group
      b.setAttribute('aria-pressed',String(g===key))
      const count=[...el('limits').children].filter(r=>g==='all'||groupBySelector[r.readRule().selector]===g).length+
        [...el('discards').querySelectorAll('input:checked')].filter(cb=>g==='all'||groupBySelector[cb.value]===g).length+
        ((g==='all'||g==='general')?el('acl').childElementCount:0)+
        ((g==='all'||g==='tcp')&&el('tcp').checked?1:0)
      b.querySelector('small').textContent=count
    }
    el('acl-group').hidden=key!=='all'&&key!=='general'
    el('session-group').hidden=key!=='all'&&key!=='tcp'
    const applicable=Object.keys(discards).filter(permits)
    el('discard-group').hidden=!applicable.length
    for(const cb of el('discards').querySelectorAll('input'))cb.closest('label').hidden=!permits(cb.value)
    const rows=[...el('limits').children]
    for(const row of rows)row.hidden=!permits(row.readRule().selector)
    el('limits').classList.toggle('empty',!rows.some(r=>!r.hidden))
    el('count').textContent=rows.filter(r=>!r.hidden).length+' 条'
    el('discard-count').textContent=applicable.filter(s=>el('discards').querySelector('[value="'+s+'"]').checked).length+' 项'
    el('limit').textContent=key==='all'?'＋ 添加策略':'＋ 添加'+groups[key].title+'限速'
  }
  for(const [key,title] of Object.entries(protocolTabs)){
    const button=create('button');button.type='button';button.dataset.group=key
    button.append(create('span',title),create('small','0'))
    button.onclick=()=>showProtocol(key)
    el('protocol-tabs').append(button)
  }
  function number(max,required=false){
    const node=create('input')
    node.type='number'
    node.min=1
    node.max=max
    node.required=required
    if(!required)node.placeholder='不限'
    return node
  }
  for(const [scope,label] of Object.entries(scopes)){
    const row=create('div',undefined,'d-quota')
    row.append(create('span',label))
    for(const [key,title] of Object.entries(quotas)){
      const input=number(key==='new'?1e9:32768)
      input.id='d-'+key+'-'+scope
      input.setAttribute('aria-label',label+' · '+title)
      row.append(control(title,input))
    }
    el('quotas').append(row)
  }
  function updateOverview(){
    const p=readPolicy(), root=el('overview-cards')
    root.replaceChildren()
    for(const [label,value] of [['源 IP 名单',p.acl.length+' 条'],['流量限速',p.limits.length+' 条'],['协议丢弃',p.discard.length+' 项'],['TCP 会话检测',p.tcp?'已配置':'未配置']]){
      const box=create('div',label);box.append(create('b',value));root.append(box)
    }
  }
  function showObjectTab(tab){
    objectTab=tab
    el('overview-panel').hidden=tab!=='overview'
    el('policy-work').hidden=tab==='overview'
    el('overview-link').setAttribute('aria-pressed',String(tab==='overview'))
    el('policy-link').setAttribute('aria-pressed',String(tab==='policy'))
    if(tab==='overview')updateOverview()
  }
  el('overview-link').onclick=()=>showObjectTab('overview')
  el('policy-link').onclick=()=>showObjectTab('policy')
  el('list-toggle').onclick=()=>{
    const collapsed=el('work').classList.toggle('collapsed')
    el('library').hidden=collapsed
    el('list-toggle').setAttribute('aria-expanded',String(!collapsed))
    el('list-toggle').textContent=collapsed?'展开列表':'收起列表'
  }
  for(const b of all('[data-context]'))b.onclick=()=>{
    const obj=current()
    if(obj&&!dirty)page(b.dataset.context,{id:'obj_'+obj.id,cidr:obj.cidr,name:obj.name})
  }
  el('go-release').onclick=()=>page('releases')
  function setDirty(value=true){
    dirty=value
    el('dirty').hidden=!value
    el('reset').hidden=!value
    el('create-from').disabled=value
    el('export').disabled=value || !catalog.objects.length
    el('go-release').disabled=value || !catalog.objects.length
    for(const b of all('[data-context]'))b.disabled=value||!selected
    if(objectTab==='overview')updateOverview()
  }
  function canLeave(){
    return !busy && (!dirty || confirm('放弃当前未保存的修改？'))
  }
  window.addEventListener('beforeunload',e=>{
    if(dirty){e.preventDefault();e.returnValue=''}
  })
  function showList(){
    const query=el('search').value.trim().toLowerCase()
    const records=catalog[kind].filter(x=>(x.name+' '+(x.cidr||'')).toLowerCase().includes(query))
    const list=el('list')
    list.replaceChildren()
    el('heading').textContent=(objects()?'防护对象':'策略模板')+' · '+catalog[kind].length
    if(!records.length)list.append(create('p',query?'没有匹配的记录':'暂无'+type()))
    for(const x of records){
      const b=create('button')
      b.setAttribute('aria-pressed',String(selected===x.id))
      b.append(create('span',x.name))
      if(objects())b.append(create('small',x.cidr))
      b.append(create('small',x.policy.acl.length+' 条名单 · '+x.policy.limits.length+' 条限速'+(x.policy.discard?.length?' · '+x.policy.discard.length+' 项协议规则':'')+(x.policy.tcp?' · TCP 会话':'')))
      b.onclick=()=>{if(x.id!==selected && canLeave())edit(x)}
      list.append(b)
    }
  }
  function countDiscards(){
    const n=el('discards').querySelectorAll('input:checked').length
    el('discard-count').textContent=n+' 项'
    showProtocol(protocol)
  }
  for(const [key,title] of Object.entries(discards)){
    const cb=create('input')
    cb.type='checkbox';cb.value=key;cb.dataset.discard=key
    cb.onchange=countDiscards
    const label=create('label',undefined,'d-discard')
    label.append(cb,create('span',title))
    el('discards').append(label)
  }
  function countAcl(){
    const entries=[...el('acl').children].map(row=>row.readRule())
    const denied=entries.filter(x=>x.action==='deny').length
    el('acl-count').textContent=entries.length ? denied+' 黑 / '+(entries.length-denied)+' 白' : '未配置'
    el('acl-add').disabled=entries.length>=64
    el('acl').classList.toggle('empty',!entries.length)
    showProtocol(protocol)
  }
  function addAcl(entry){
    const row=create('div',undefined,'d-acl-row')
    const action=select(actions,entry?.action||'deny')
    const cidr=create('input')
    cidr.required=true
    cidr.maxLength=18
    cidr.spellcheck=false
    cidr.placeholder='例如 198.51.100.0/24'
    cidr.value=entry?.cidr||''
    const remove=create('button','移除','danger')
    remove.type='button'
    remove.hidden=!admin
    remove.onclick=()=>{row.remove();countAcl();setDirty()}
    function actionChanged(){row.dataset.action=action.value;countAcl()}
    action.onchange=actionChanged
    row.append(control('名单类型',action),control('源 IPv4 地址或网段',cidr),remove)
    row.readRule=()=>({action:action.value,cidr:cidr.value.trim()})
    el('acl').append(row)
    actionChanged()
    return cidr
  }
  // Canonicalize bare hosts and decimal prefix spelling for template merge.
  // The server still validates every CIDR and rejects non-network addresses.
  function aclKey(entry){
    const [address,prefix='32']=entry.cidr.split('/')
    return address+'/'+Number(prefix)
  }
  function countLimits(){
    const n=el('limits').childElementCount
    el('count').textContent=n+' 条'
    el('limit').disabled=n>=128
    showProtocol(protocol)
  }
  function addLimit(rule){
    const row=create('div',undefined,'d-limit-row')
    const category=selector(rule?.selector||(protocol==='all'?'ip':groups[protocol].keys[0]))
    const scope=select(scopes,rule?.scope||'object')
    const unit=select(units,rule?.unit||'pps')
    const rate=number(18446744072,true)
    rate.placeholder='填写阈值'
    rate.value=rule?.rate??''
    function unitChanged(){rate.max=unit.value==='pps'?18446744072:147573952}
    unit.onchange=unitChanged
    unitChanged()
    const remove=create('button','移除','danger')
    remove.type='button'
    remove.hidden=!admin
    remove.onclick=()=>{row.remove();countLimits();setDirty()}
    row.append(control('流量类型',category),control('生效范围',scope),
               control('阈值',rate),control('单位',unit),remove)
    row.readRule=()=>({selector:category.value,scope:scope.value,unit:unit.value,rate:rate.valueAsNumber})
    category.onchange=()=>showProtocol(protocol==='all'?'all':groupBySelector[category.value])
    el('limits').append(row)
    countLimits()
    return category
  }
  function showSession(){
    const enabled=el('tcp').checked
    el('session').hidden=!enabled
    el('session').querySelectorAll('input,select').forEach(x=>x.disabled=!enabled)
    el('risk').hidden=el('mode').value!=='strict'
    showProtocol(protocol)
  }
  function putPolicy(policy){
    for(const cb of el('discards').querySelectorAll('input'))cb.checked=(policy.discard||[]).includes(cb.value)
    countDiscards()
    el('acl').replaceChildren()
    for(const entry of policy.acl||[])addAcl(entry)
    countAcl()
    el('limits').replaceChildren()
    for(const rule of policy.limits)addLimit(rule)
    countLimits()
    el('tcp').checked=!!policy.tcp
    const tcp=policy.tcp || {mode:'loose',syn:10,idle:120,close:30,new:{},concurrent:{}}
    for(const k of ['mode','syn','idle','close'])el(k).value=tcp[k]
    for(const scope in scopes)for(const k in quotas)el(k+'-'+scope).value=tcp[k][scope]??''
    showSession()
  }
  function readPolicy(){
    const limits=[...el('limits').children].map(x=>x.readRule())
    let tcp=null
    if(el('tcp').checked){
      tcp={mode:el('mode').value,new:{},concurrent:{}}
      for(const k of ['syn','idle','close'])tcp[k]=el(k).valueAsNumber
      for(const scope in scopes)for(const k in quotas){
        const input=el(k+'-'+scope)
        if(input.value!=='')tcp[k][scope]=input.valueAsNumber
      }
    }
    return {acl:[...el('acl').children].map(x=>x.readRule()),limits,tcp,discard:[...el('discards').querySelectorAll('input:checked')].map(cb=>cb.value)}
  }
  function updateCatalog(data){
    catalog=data
    el('version').textContent='配置版本 '+catalog.revision
    el('source').replaceChildren(new Option('选择模板',''))
    for(const t of catalog.templates)el('source').add(new Option(t.name,t.id))
    el('apply-btn').disabled=true
    el('apply').hidden=!admin || !objects() || !catalog.templates.length
    showList()
  }
  function edit(record,policy=blank()){
    selected=record?.id||''
    for(const k of ['objects','templates'])el(k).setAttribute('aria-pressed',String(kind===k))
    el('search').placeholder=objects()?'搜索名称或地址':'搜索模板'
    el('add').textContent='＋ 新建'+type()
    el('add').hidden=!admin
    el('export').hidden=!admin
    editor.hidden=!record&&!admin
    el('empty').hidden=!editor.hidden
    el('empty').textContent='暂无'+type()
    el('title').textContent=record?record.name:'新建'+type()
    el('object-links').hidden=!objects()
    el('go-release').hidden=!admin||!objects()
    showObjectTab('policy')
    el('name-label').textContent=type()+'名称'
    el('name').placeholder=objects()?'例如 线上 Web 服务':'例如 Web 基础防护'
    el('name').value=record?.name||''
    el('net').hidden=!objects()
    el('cidr').disabled=!objects()
    el('cidr').value=record?.cidr||''
    el('fields').disabled=!admin
    el('policy-fields').disabled=!admin
    for(const k of ['copy','limit','acl-add','save'])el(k).hidden=!admin
    el('save').textContent=objects()?'保存草稿':'保存模板'
    el('delete').hidden=!record||!admin
    el('create-from').hidden=objects()||!admin||!record
    el('hint').textContent=objects()?'保存仅更新草稿。进入策略发布创建版本，由在线数据面确认后生效；不兼容变更需重新部署。':
      '模板只保存策略组合。修改或删除模板不会影响已应用的对象。'
    el('method').value='merge'
    putPolicy(record?.policy||policy)
    updateCatalog(catalog)
    setDirty(false)
  }
  function switchTo(next,id){
    kind=next
    el('search').value=''
    edit(catalog[kind].find(x=>x.id===id)||catalog[kind][0])
  }
  async function perform(fn){
    if(busy)return
    busy=true
    el('work').inert=true
    el('dialog-form').inert=true
    try{await fn()}catch(e){
      if(dialog.open)el('error').textContent=e.message
      else notice(e.message)
    }finally{
      busy=false
      el('work').inert=false
      el('dialog-form').inert=false
    }
  }
  function load(){
    return perform(async()=>{
      catalog=await api('defense',{})
      admin=state.user.role==='admin'
      switchTo(kind,selected)
    })
  }
  async function change(op,target,item){
    return api('defense/change',{op,kind:target,item,revision:catalog.revision})
  }
  el('refresh').onclick=()=>{if(canLeave())load()}
  for(const tab of ['objects','templates'])el(tab).onclick=()=>{
    page(tab==='objects'?'defense':'templates')
  }
  el('add').onclick=()=>{
    if(catalog&&canLeave()){el('search').value='';edit();el('name').focus()}
  }
  el('search').oninput=()=>{if(catalog)showList()}
  el('acl-add').onclick=()=>{addAcl().focus();setDirty()}
  el('limit').onclick=()=>{addLimit().focus();setDirty()}
  el('tcp').onchange=showSession
  el('mode').onchange=showSession
  editor.oninput=e=>{
    if(!e.target.closest('#d-apply'))setDirty()
  }
  el('reset').onclick=()=>{if(canLeave())edit(current())}
  el('source').onchange=()=>{el('apply-btn').disabled=!el('source').value}
  el('apply-btn').onclick=()=>{
    const t=catalog.templates.find(x=>x.id===el('source').value)
    if(!t)return
    let incoming=structuredClone(t.policy)
    if(el('method').value==='replace'){
      // Candidate replacement is reviewed below before changing the editor.
    }else{
      const local=readPolicy()
      local.discard=[...new Set([...local.discard,...(incoming.discard||[])])]
      const sources=new Set(local.acl.map(aclKey))
      for(const entry of incoming.acl)if(!sources.has(aclKey(entry)))local.acl.push(entry)
      if(local.acl.length>64)return notice('合并后超过 64 条源 IP 名单')
      const key=x=>[x.selector,x.scope,x.unit].join('/')
      const seen=new Set(local.limits.map(key))
      for(const r of incoming.limits)if(!seen.has(key(r)))local.limits.push(r)
      if(local.limits.length>128)return notice('合并后超过 128 条限速策略')
      if(local.tcp && incoming.tcp){
        for(const k in quotas)local.tcp[k]={...incoming.tcp[k],...local.tcp[k]}
      }else local.tcp??=incoming.tcp
      incoming=local
    }
    const flatten=p=>{
      const rows=new Map()
      for(const r of p.acl)rows.set('源 IP · '+aclKey(r),actions[r.action])
      for(const r of p.limits)rows.set([selectors[r.selector],scopes[r.scope],units[r.unit]].join(' · '),String(r.rate))
      for(const key of p.discard||[])rows.set('丢弃 · '+discards[key],'启用')
      if(p.tcp){
        rows.set('TCP 会话检测',[p.tcp.mode==='strict'?'严格':'宽松','半开 '+p.tcp.syn+'s','空闲 '+p.tcp.idle+'s','关闭 '+p.tcp.close+'s'].join(' / '))
        for(const k in quotas)for(const scope in p.tcp[k])rows.set(quotas[k]+' · '+scopes[scope],String(p.tcp[k][scope]))
      }
      return rows
    }
    const before=flatten(readPolicy()),after=flatten(incoming),rows=[]
    for(const key of new Set([...before.keys(),...after.keys()]))if(before.get(key)!==after.get(key))
      rows.push([!before.has(key)?'新增':!after.has(key)?'移除':'修改',key,before.get(key)??'—',after.get(key)??'—'])
    pendingTemplate={policy:incoming,name:t.name}
    el('apply-summary').textContent=t.name+' · '+(el('method').value==='replace'?'替换全部策略':'合并并保留已有策略')+' · '+rows.length+' 项变更。仅应用到编辑器，保存草稿后才写入。'
    table('#d-apply-diff',['变更','规则','当前','应用后'],rows)
    el('apply-dialog').showModal()
  }
  el('apply-cancel').onclick=()=>el('apply-dialog').close()
  el('apply-dialog').onclose=()=>{pendingTemplate=null}
  el('apply-confirm').onclick=()=>{
    if(!pendingTemplate)return
    putPolicy(pendingTemplate.policy)
    setDirty()
    notice('已应用“'+pendingTemplate.name+'”，请核对并保存草稿')
    el('apply-dialog').close()
  }
  el('create-from').onclick=()=>{
    const policy=current().policy
    kind='objects'
    setNav('defense')
    el('search').value=''
    edit(null,policy)
    setDirty()
    el('name').focus()
  }
  editor.addEventListener('invalid',e=>{if(e.target.closest('[hidden]')){showObjectTab('policy');showProtocol('all')}},true)
  editor.onsubmit=e=>{
    e.preventDefault()
    const item={id:selected,name:el('name').value.trim(),policy:readPolicy()}
    if(objects())item.cidr=el('cidr').value.trim()
    perform(async()=>{
      catalog=await change('save',kind,item)
      switchTo(kind,catalog.selected)
      notice(objects()?'草稿已保存，尚未发布':'模板已保存')
    })
  }
  el('delete').onclick=()=>{
    if(!confirm('删除'+type()+'“'+current().name+'”？'+(objects()?'下次导出将不再包含该对象。':'已应用的对象保持不变。')))return
    perform(async()=>{
      catalog=await change('delete',kind,{id:selected})
      switchTo(kind)
      notice('已删除')
    })
  }
  function openDialog(copy){
    el('template-fields').hidden=!copy
    el('download-fields').hidden=copy
    el('lanes').disabled=copy
    el('template-name').disabled=!copy
    el('error').textContent=''
    el('dialog-title').textContent=copy?'另存为策略模板':'导出 DPDK 配置'
    el('confirm').textContent=copy?'保存模板':'下载 .conf'
    dialog.showModal()
  }
  el('dismiss').onclick=()=>dialog.close()
  el('copy').onclick=()=>{
    const {acl,limits,tcp,discard}=readPolicy()
    if(!acl.length&&!limits.length&&!tcp&&!discard.length)return notice('请先配置策略')
    const choices=el('choices')
    choices.replaceChildren()
    function choice(index,summary){
      const cb=create('input')
      cb.type='checkbox'
      cb.checked=true
      cb.value=index
      const label=create('label')
      label.append(cb,create('span',summary))
      choices.append(label)
    }
    acl.forEach((r,i)=>choice('acl-'+i,actions[r.action]+' · '+r.cidr))
    limits.forEach((r,i)=>choice(i,[selectors[r.selector],scopes[r.scope],r.rate,units[r.unit]].join(' · ')))
    discard.forEach(key=>choice('discard-'+key,'丢弃 · '+discards[key]))
    if(tcp)choice('tcp','TCP 会话管理及连接限制')
    el('template-name').value=''
    openDialog(true)
    el('template-name').focus()
  }
  el('export').onclick=()=>{
    if(!catalog || dirty || busy)return
    el('preview').textContent=''
    openDialog(false)
    preview()
  }
  let serial=0
  async function preview(){
    const id=++serial
    el('confirm').disabled=true
    el('preview').textContent=''
    el('error').textContent=''
    if(!el('lanes').checkValidity())return
    try{
      const r=await api('defense/export',{revision:catalog.revision,lanes:el('lanes').valueAsNumber})
      if(id!==serial)return
      el('preview').textContent=r.config
      el('confirm').disabled=false
    }catch(e){if(id===serial)el('error').textContent=e.message}
  }
  el('lanes').oninput=preview
  dialog.onclose=()=>{serial++;el('confirm').disabled=false}
  el('dialog-form').onsubmit=e=>{
    e.preventDefault()
    if(el('template-fields').hidden){
      const config=el('preview').textContent
      if(!config)return
      const a=create('a')
      a.href=URL.createObjectURL(new Blob([config],{type:'text/plain'}))
      a.download='traffic-guard-v'+catalog.revision+'.conf'
      a.click()
      setTimeout(()=>URL.revokeObjectURL(a.href),1000)
      dialog.close()
      return
    }
    const selectedRules=new Set(all('#d-choices input:checked').map(x=>x.value))
    const policy=readPolicy()
    policy.acl=policy.acl.filter((_,i)=>selectedRules.has('acl-'+i))
    policy.limits=policy.limits.filter((_,i)=>selectedRules.has(String(i)))
    if(!selectedRules.has('tcp'))policy.tcp=null
    policy.discard=policy.discard.filter(key=>selectedRules.has('discard-'+key))
    const item={id:'',name:el('template-name').value.trim(),policy}
    perform(async()=>{
      updateCatalog(await change('save','templates',item))
      dialog.close()
      notice('模板已保存，当前'+type()+'保持不变')
    })
  }
  return {open(next='objects'){
    if(busy)return false
    if(!catalog){kind=next;load();return true}
    if(next!==kind){
      if(!canLeave())return false
      switchTo(next)
    }
    return true
  },leave(){
    if(!canLeave())return false
    if(dirty)edit(current())
    return true
  }}
})()
