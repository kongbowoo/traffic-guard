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
    dns_tcp_query:'DNS/TCP 请求特征',dns_tcp_reply:'DNS/TCP 应答特征',tcp_rst:'TCP RST',tcp_fin:'TCP FIN',tcp_psh_ack:'TCP PSH-ACK',tcp_ack_only:'TCP 纯 ACK（无载荷）',
    ip_frag_invalid:'IPv4 分片结构异常',icmp_echo_request:'ICMP Echo 请求',icmp_echo_reply:'ICMP Echo 应答',
    udp_ntp_src:'NTP 源端口特征',udp_ssdp_src:'SSDP 源端口特征',udp_cldap_src:'CLDAP 源端口特征',
    udp_memcached_src:'Memcached 源端口特征',udp_snmp_src:'SNMP 源端口特征',udp_unmatched_response:'UDP 未关联响应'
  }
  const discards={
    tcp_malformed:'TCP 结构/标志异常',udp_malformed:'UDP 长度异常',icmp_malformed:'ICMP 短报文',
    dns_short:'DNS 固定头/长度异常',dns_malformed:'DNS 问题段结构异常',ip_frag:'全部 IPv4 分片',
    tcp_frag:'TCP 分片',udp_frag:'UDP 分片',ip_frag_invalid:'IPv4 分片结构异常（不检测重叠）',
    tcp_syn_payload:'SYN 携带载荷（可能为合法 TFO）',tcp_urgent_pointer:'URG 未置位且指针非零'
  }
  const groups={
    general:{title:'通用 / IP',keys:['ip','other','ip_frag','ip_frag_invalid'],note:'对象总量、源 IP 黑白名单及非 TCP/UDP/ICMP 协议。总量限速可能同时影响正常业务。'},
    tcp:{title:'TCP',keys:['tcp','syn','syn_ack','ack','fin_rst','tcp_rst','tcp_fin','tcp_psh_ack','tcp_ack_only','tcp_malformed','tcp_frag','tcp_syn_payload','tcp_urgent_pointer'],note:'SYN、SYN-ACK、ACK、FIN/RST、异常报文、分片及连接限制；SYN 载荷丢弃可能影响 TCP Fast Open，须谨慎启用。'},
    udp:{title:'UDP',keys:['udp','udp_all','udp_frag','udp_malformed','udp_ntp_src','udp_ssdp_src','udp_cldap_src','udp_memcached_src','udp_snmp_src','udp_unmatched_response'],note:'普通 UDP 不包含端口 53、443、5060 的完整 UDP 报文；全部 UDP 包含这些业务及分片、异常 UDP。未关联响应需要双向可见并先观察，启停需重启。'},
    http:{title:'HTTP',keys:['http_port','http_request','http_post'],note:'TCP/80 端口报文、HTTP/1 请求行和 POST 请求行特征限速。逐包观察，不重组 TCP，不等于完整 HTTP 请求速率。'},
    https:{title:'HTTPS / TLS',keys:['tls_port','tls_client_hello','tls_app_data'],note:'TCP/443 端口报文、TLS ClientHello 开始和外层 ApplicationData 记录头特征限速；不解密，不识别加密 HTTP 请求，未实现 SNI/ALPN 挑战。'},
    dns:{title:'DNS',keys:['dns_query','dns_reply','dns_short','dns_malformed','dns_tcp_query','dns_tcp_reply'],note:'DNS/UDP 请求、应答与长度/问题段异常防御；DNS/TCP 仅识别单个完整长度前缀消息的固定头，不做 TCP 重组。'},
    quic:{title:'QUIC',keys:['quic_port'],note:'UDP/443 端口特征限速，并非 QUIC 会话或版本识别。'},
    icmp:{title:'ICMP',keys:['icmp','icmp_malformed','icmp_echo_request','icmp_echo_reply'],note:'ICMP 总量、Echo 请求/应答独立限速及短报文丢弃；仅 IPv4，不混同 ICMP 错误报文。'},
    sip:{title:'SIP',keys:['sip_port'],note:'TCP/UDP 5060 端口特征限速，不执行 SIP 应用层认证。'}
  }
  const groupBySelector=Object.fromEntries(Object.entries(groups).flatMap(([key,g])=>g.keys.map(s=>[s,key])))
  const scopes = {object:'整个对象',dst:'每个目的 IP',src:'每个源 IP'}
  const rateUnits = {pps:'包/秒',kbps:'Kbps'}
  const units = {...rateUnits,cps:'连接/秒',connections:'连接数',seconds:'秒'}
  const quotas = {new:'新建连接/秒',concurrent:'并发连接数',half_open:'半连接数'}
  const actions = {deny:'黑名单 · 拒绝',allow:'白名单 · 允许'}
  const blank = () => ({acl:[],limits:[],tcp:null,discard:[]})
  const editor = el('editor'), dialog = el('dialog')
  let catalog, kind='objects', selected='', dirty=false, busy=false, admin=false, protocol='all', objectTab='policy', pendingTemplate, sourceTemplate, inventory=false, telemetry, telemetryTimer, telemetrySerial=0, telemetryActive=false, eventContext=null
  const objects = () => kind==='objects'
  const type = () => objects()?'对象':'模板'
  const service=x=>x?.service||{protocol:'any',first:0,last:0,priority:100}
  const scopeText=x=>{const s=service(x);return x.cidr+' · '+(s.protocol==='any'?'全部协议':s.protocol.toUpperCase()+' '+s.first+(s.last===s.first?'':'–'+s.last))+' · 优先级 '+s.priority}
  function updateService(){
    const selectedScope=el('transport').value!=='any'
    el('ports').hidden=!selectedScope
    for(const id of ['port-first','port-last'])el(id).disabled=!objects()||!admin||!!selected||!selectedScope
  }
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
  function selectorOptions(node,value,group='all'){
    node.replaceChildren()
    for(const [key,module] of Object.entries(groups)){
      if(group!=='all'&&key!==group)continue
      const optgroup=create('optgroup');optgroup.label=module.title
      for(const k of module.keys)optgroup.append(new Option(selectors[k],k))
      node.append(optgroup)
    }
    node.value=value
    node.dataset.module=group
    return node
  }
  function selector(value){return selectorOptions(create('select'),value)}
  const boundaries={
    general:'对象级总量规则和源 IP 名单跨协议生效；按最长前缀、专用协议端口、较高优先级匹配；不继承。',
    tcp:'报文特征限速、异常丢弃、连接速率及并发限制；严格模式前确认双向流量可见。',
    udp:'普通 UDP 与全 UDP 选择器范围不同；反射服务源端口仅是特征，不是请求应答关联或攻击确认。',
    http:'仅报文级 HTTP/1 请求行特征，不支持 HTTP/2 流、URL、Cookie、验证码或完整请求计数。',
    https:'仅 TLS 外层记录及握手起始特征，不解密、不进行 HTTPS 请求认证。',
    dns:'识别 DNS/UDP 固定头及问题段；DNS/TCP 固定头需完整消息，不重组、不做递归解析。',
    quic:'仅 UDP/443 端口特征；未实现 QUIC CID、迁移或会话验证。',
    icmp:'仅 IPv4 ICMP；Echo 类型独立限速，不将差错报文归入 Echo。',
    sip:'仅 5060 端口特征，无 SIP 会话认证。'
  }
  const protocolTabs={all:'全部策略',...Object.fromEntries(Object.entries(groups).map(([k,g])=>[k,g.title]))}
  let attackRegistry=[],specialtyRules=[]
  const attackGroup=id=>({ip:'general',ipv6:'general',tls:'https',http2:'http',api:'http',agent:'http',llm:'http'})[id.split('.')[0]]||id.split('.')[0]
  const methodFor=r=>attackRegistry.find(a=>a.id===r.attack)?.methods.find(m=>m.id===r.method)
  const spKey=r=>[r.attack,r.method,r.scope||''].join('/')
  const spLabel=r=>[r.attack,methodFor(r)?.name||r.method,r.detector,r.scope?scopes[r.scope]+' '+r.rate+' '+units[methodFor(r)?.unit]:(methodFor(r)?.command?.startsWith('tcp_')?'启用':'丢弃')].join(' · ')
  function renderSpecialty(){
    const rows=el('sp-rules');rows.replaceChildren()
    const visible=specialtyRules.filter(r=>protocol==='all'||attackGroup(r.attack)===protocol)
    for(const r of visible){
      const row=create('div',undefined,'d-line');row.append(create('span',spLabel(r)))
      if(admin){const b=create('button','删除','secondary');b.type='button';b.onclick=()=>{specialtyRules=specialtyRules.filter(x=>x!==r);setDirty();showProtocol(protocol)};row.append(b)}
      rows.append(row)
    }
    el('sp-count').textContent=visible.length+' 条'
  }
  function specialtyMethods(){
    const a=attackRegistry.find(x=>x.id===el('sp-attack').value)
    const node=el('sp-method'),prev=node.value
    node.replaceChildren()
    for(const m of a?.methods||[])node.add(new Option(m.name+' · '+(m.status==='available'?'可配置':'规划'),m.id))
    if([...node.options].some(o=>o.value===prev))node.value=prev
    specialtyDetails()
  }
  function specialtyDetails(){
    const m=methodFor({attack:el('sp-attack').value,method:el('sp-method').value})
    const scope=el('sp-scope');scope.replaceChildren()
    for(const x of m?.scopes||[])scope.add(new Option(scopes[x],x))
    const usable=m?.status==='available'
    scope.disabled=!admin||!usable||!m.unit
    el('sp-rate').disabled=scope.disabled
    el('sp-add').disabled=!admin||!usable
    el('sp-detail').textContent=m?(usable?m.detector+' · '+selectors[m.selector]+' · '+(m.unit?units[m.unit]:m.command?.startsWith('tcp_')?'启用':'丢弃')+' · '+m.note:'算法尚未实现，不允许发布。'):'本协议无专项攻击类型。'
  }
  function specialtyPicker(){
    const a=el('sp-attack'),old=a.value
    const items=attackRegistry.filter(x=>protocol==='all'||attackGroup(x.id)===protocol)
    a.replaceChildren()
    for(const x of items)a.add(new Option(x.id+' · '+({available:'可配置',partial:'部分可配置',planned:'规划'})[x.status],x.id))
    if(items.some(x=>x.id===old))a.value=old
    el('specialty').hidden=!items.length
    specialtyMethods()
    renderSpecialty()
  }
  el('sp-attack').onchange=specialtyMethods
  el('sp-method').onchange=specialtyDetails
  el('sp-add').onclick=()=>{
    const rule={attack:el('sp-attack').value,method:el('sp-method').value}
    const m=methodFor(rule)
    if(m?.status!=='available')return
    if(m.command?.startsWith('tcp_')&&!el('tcp').checked)return notice('请先开启 TCP 会话检测，再添加连接限制')
    rule.detector=m.detector
    if(m.unit){
      const raw=el('sp-rate').value
      if(!/^[0-9]+$/.test(raw)||!Number.isSafeInteger(Number(raw))||Number(raw)<1)return notice('请输入正整数阈值')
      rule.scope=el('sp-scope').value;rule.rate=Number(raw)
    }
    if(specialtyRules.some(r=>spKey(r)===spKey(rule)))return notice('专项规则已存在')
    specialtyRules.push(rule);el('sp-rate').value='';setDirty();showProtocol(protocol)
  }
  function showProtocol(key){
    protocol=key
    specialtyPicker()
    const permits=s=>key==='all'||groupBySelector[s]===key
    el('group-title').textContent=key==='all'?'全部防护策略':groups[key].title+' 防护策略'
    el('group-desc').textContent=key==='all'?'选择协议查看并配置对应策略。所有协议修改统一保存和发布，未配置的规则不会自动启用。':groups[key].note
    for(const b of el('protocol-tabs').children){
      const g=b.dataset.group
      b.setAttribute('aria-pressed',String(g===key))
      const count=[...el('limits').children].filter(r=>g==='all'||groupBySelector[r.readRule().selector]===g).length+
        [...el('discards').querySelectorAll('input:checked')].filter(cb=>g==='all'||groupBySelector[cb.value]===g).length+
        ((g==='all'||g==='general')?el('acl').childElementCount:0)+
        ((g==='all'||g==='tcp')&&el('tcp').checked?1:0)+specialtyRules.filter(r=>g==='all'||attackGroup(r.attack)===g).length
      b.querySelector('small').textContent=count
    }
    el('acl-group').hidden=key!=='all'&&key!=='general'
    el('session-group').hidden=key!=='all'&&key!=='tcp'
    const applicable=Object.keys(discards).filter(permits)
    el('discard-group').hidden=!applicable.length
    for(const cb of el('discards').querySelectorAll('input'))cb.closest('label').hidden=!permits(cb.value)
    const rows=[...el('limits').children]
    for(const row of rows){
      const category=row.querySelector('select'),value=category.value
      row.hidden=!permits(value)
      const wanted=key==='all'?'all':groupBySelector[value]
      if(category.dataset.module!==wanted)selectorOptions(category,value,wanted)
    }
    el('module-config').hidden=key==='all'
    if(key!=='all'){
      const total=rows.filter(r=>!r.hidden).length+applicable.filter(s=>el('discards').querySelector('[value="'+s+'"]').checked).length+
        (key==='general'?el('acl').childElementCount:0)+(key==='tcp'&&el('tcp').checked?1:0)+specialtyRules.filter(r=>attackGroup(r.attack)===key).length
      el('module-count').textContent=total+' 项已配置'
      el('module-copy').hidden=!admin
      el('module-copy').disabled=!total
      el('module-boundary').textContent=boundaries[key]
      const root=el('module-capabilities');root.replaceChildren()
      for(const sel of groups[key].keys){
        const box=create('div',undefined,'d-capability')
        box.append(create('strong',selectors[sel]))
        const n=rows.filter(r=>r.readRule().selector===sel).length
        const cb=el('discards').querySelector('[value="'+sel+'"]')
        box.append(create('small',n+' 条限速'+(cb?' · 丢弃'+(cb.checked?'已启用':'未启用'):'')))
        if(admin){
          const add=create('button','添加限速','secondary');add.type='button';add.dataset.selector=sel;TGIcons.decorate(add,'plus')
          add.disabled=rows.length>=128
          add.onclick=()=>{const row=addLimit({selector:sel});setDirty();row.closest('.d-limit-row').querySelector('input').focus()}
          box.append(add)
        }
        root.append(box)
      }
    }
    el('limit-note').textContent=key==='all'?'所有协议策略统一保存；新增规则需要填写阈值。':'只配置 '+groups[key].title+' 的流量类型。可以分别按对象、源 IP、目的 IP 设置包速率和带宽。'
    el('limits').classList.toggle('empty',!rows.some(r=>!r.hidden))
    el('count').textContent=rows.filter(r=>!r.hidden).length+' 条'
    el('discard-count').textContent=applicable.filter(s=>el('discards').querySelector('[value="'+s+'"]').checked).length+' 项'
    TGIcons.setLabel(el('limit'),key==='all'?'添加策略':'添加'+groups[key].title+'限速')
  }
  for(const [key,title] of Object.entries(protocolTabs)){
    const button=create('button');button.type='button';button.dataset.group=key
    const label=create('span',title)
    TGIcons.decorate(label,({all:'layer-group',general:'shield-halved',tcp:'arrow-right-arrow-left',udp:'paper-plane',http:'globe',https:'lock',dns:'network-wired',quic:'bolt',icmp:'satellite-dish',sip:'phone'})[key])
    button.append(label,create('small','0'))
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
    for(const [label,value] of [['源 IP 名单',p.acl.length+' 条'],['流量限速',p.limits.length+' 条'],['协议丢弃',p.discard.length+' 项'],['TCP 会话检测',p.tcp?'已配置':'未配置'],['专项规则',(p.specialty||[]).length+' 条']]){
      const box=create('div',label);TGIcons.metric(box,label);box.append(create('b',value));root.append(box)
    }
  }
  function showObjectTab(tab){
    objectTab=tab
    el('overview-panel').hidden=tab!=='overview'
    el('policy-work').hidden=tab==='overview'
    el('overview-link').setAttribute('aria-pressed',String(tab==='overview'))
    el('policy-link').setAttribute('aria-pressed',String(tab==='policy'))
    if(tab==='overview'){updateOverview();updateRuntimeOverview()}
  }
  el('overview-link').onclick=()=>showObjectTab('overview')
  el('policy-link').onclick=()=>showObjectTab('policy')
  el('list-toggle').onclick=()=>{
    const collapsed=el('work').classList.toggle('collapsed')
    el('library').hidden=collapsed
    el('list-toggle').setAttribute('aria-expanded',String(!collapsed))
    TGIcons.setLabel(el('list-toggle'),collapsed?'展开列表':'收起列表')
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
  const matchLabels={match:'一致',different:'有变更',absent:'未包含',unknown:'未知'}
  const modeLabels={monitor:'观察',enforce:'执行'}
  const sampleLabels={fresh:'实时采样',stale:'采样过期',missing:'无近24小时采样'}
  const recordStatus=x=>telemetry?.revision===catalog.revision?telemetry.objects.find(r=>r.id===x.id&&r.cidr===x.cidr):null
  const rate=(n,unit)=>n==null?'—':fmt(n)+' '+unit
  function versionLabel(rev,match){
    if(rev==null||match==='unknown')return '未知'
    if(rev===0)return '未发布'
    return 'v'+rev+' · '+matchLabels[match]
  }
  function templateLabel(r,x){
    const template=r?.template||catalog.template_sources?.[x.id]
    if(!template)return '未记录'
    const exists=catalog.templates.some(t=>t.id===template.id)
    return template.name+(exists?'':'（已删除）')
  }
  function objectState(r){
    return !r?'待获取':sampleLabels[r.telemetry]+(r.active_events>0?' · 异常 '+r.active_events+' 项':'')
  }
  function updateStatusUI(){
    for(const b of el('list').querySelectorAll('[data-object]')){
      const x=catalog.objects.find(o=>o.id===b.dataset.object)
      if(!x)continue
      const r=recordStatus(x)
      const line=b.querySelector('.d-object-state')
      line.textContent=objectState(r)
      line.dataset.state=r?.active_events?'event':r?.telemetry||'missing'
      line.title=r?.sample?'样本时间 '+stamp(r.sample.t)+'，窗口 '+r.sample.dt+' 秒':'暂无可用对象采样'
      b.querySelector('.d-object-rate').textContent=r?.telemetry==='fresh'?rate(r.bps/1e6,'Mbps')+' · '+rate(r.pps,'pps'):'当前流量 —'
      b.querySelector('.d-object-version').textContent='来源：'+templateLabel(r,x)+' · '+(r?'在线 '+versionLabel(telemetry.active,r.active_match):'在线未知')
    }
    if(inventory&&!el('inventory-table').contains(document.activeElement))renderInventory()
    if(objectTab==='overview')updateRuntimeOverview()
  }
  function updateRuntimeOverview(){
    const root=el('runtime-cards'),x=current(),r=x&&recordStatus(x)
    root.replaceChildren()
    for(const [label,value] of [['采样状态',objectState(r)],['当前入方向带宽',r?.bps!=null?rate(r.bps/1e6,'Mbps'):'—'],['当前包速率',rate(r?.pps,'pps')],['命中 / 丢包速率',r?.hits_pps!=null?rate(r.hits_pps,'pps')+' / '+rate(r.drops_pps,'pps'):'—'],['最新发布比较',r?versionLabel(telemetry.latest,r.latest_match):'未知'],['在线版本比较',r?versionLabel(telemetry.active,r.active_match):'未知']]){
      const box=create('div',label);TGIcons.metric(box,label);box.append(create('b',value));root.append(box)
    }
    const origin=x&&catalog.template_sources?.[x.id]
    el('runtime-detail').textContent=x?('最近复用模板：'+templateLabel(r,x)+(origin?' · '+({merge:'合并',replace:'替换',new:'由模板新建'}[origin.mode])+' · '+stamp(origin.at):'')+(r?.sample?' · 最近样本 '+stamp(r.sample.t)+' · '+modeLabels[r.sample.mode]+'模式':'')):'请先保存对象。'
  }
  function renderInventory(){
    const allRows=catalog.objects.map(x=>({x,r:recordStatus(x)}))
    const root=el('inventory-summary');root.replaceChildren()
    for(const [label,value] of [['已配置',allRows.length],['实时采样',telemetry?.revision===catalog.revision?allRows.filter(v=>v.r?.telemetry==='fresh').length:'—'],['持续异常对象',telemetry?.revision===catalog.revision?allRows.filter(v=>v.r?.active_events).length:'—'],['在线规则一致',telemetry?.revision===catalog.revision?allRows.filter(v=>v.r?.active_match==='match').length:'—']]){
      const box=create('div',label);box.append(create('b',String(value)));root.append(box)
    }
    const q=el('inventory-search').value.trim().toLowerCase(),filter=el('inventory-filter').value,sort=el('inventory-sort').value
    const rows=allRows.filter(({x,r})=>(x.name+' '+scopeText(x)).toLowerCase().includes(q)&&(
      filter==='all'||filter==='event'&&r?.active_events>0||filter==='fresh'&&r?.telemetry==='fresh'||
      filter==='missing'&&r&&r.telemetry!=='fresh'||filter==='changed'&&r&&r.active_match!=='match'))
    rows.sort((a,b)=>sort==='name'?a.x.name.localeCompare(b.x.name,'zh-CN'):sort==='bps'||sort==='pps'?
      (b.r?.[sort]??-1)-(a.r?.[sort]??-1):(b.r?.active_events||0)-(a.r?.active_events||0))
    table('#d-inventory-table',['对象 / 地址','运行状态','实时带宽','实时包速率','异常事件','最近复用模板','最新发布','在线确认','操作'],rows.map(({x,r})=>[
      x.name+' · '+scopeText(x),objectState(r)+(r?.sample&&r.telemetry==='fresh'?' · '+modeLabels[r.sample.mode]:''),r?.bps!=null?rate(r.bps/1e6,'Mbps'):'—',rate(r?.pps,'pps'),r?String(r.active_events):'—',
      templateLabel(r,x),r?versionLabel(telemetry.latest,r.latest_match):'未知',r?versionLabel(telemetry.active,r.active_match):'未知',
      [['配置',()=>{setInventory(false);edit(x)}],['监控',()=>page('monitor',{id:'obj_'+x.id,cidr:x.cidr,name:x.name})]]
    ]))
    el('inventory-status').textContent=telemetry?.revision===catalog.revision?'采样截至 '+stamp(telemetry.now)+' · '+rows.length+' / '+allRows.length+' 个对象':'运行状态待获取，若目录已变化请刷新。'
  }
  function setInventory(value){
    inventory=value&&objects()
    el('inventory').hidden=!inventory
    el('work').hidden=inventory
    el('inventory-toggle').setAttribute('aria-expanded',String(inventory))
    TGIcons.setLabel(el('inventory-toggle'),inventory?'返回配置':'对象清单',inventory?'arrow-left':'list')
    el('list-toggle').hidden=inventory
    if(inventory)renderInventory()
  }
  el('inventory-toggle').onclick=()=>{if(canLeave()){if(dirty)edit(current());setInventory(!inventory)}}
  el('inventory-back').onclick=()=>setInventory(false)
  for(const id of ['inventory-search','inventory-filter','inventory-sort'])el(id).oninput=renderInventory
  function stopTelemetry(){
    telemetryActive=false;telemetrySerial++;clearTimeout(telemetryTimer)
  }
  async function pollTelemetry(){
    clearTimeout(telemetryTimer)
    const serial=++telemetrySerial
    if(!telemetryActive||!catalog||!objects())return
    try{
      const obj=selected
      const [r,sp]=await Promise.all([api('defense/object-status',{}),obj?api('defense/specialty-stats',{object:'obj_'+obj}).catch(()=>null):null])
      if(!telemetryActive||serial!==telemetrySerial||!objects())return
      telemetry=r.revision===catalog.revision?r:null
      if(obj===selected)renderSpecialtyStats(sp)
    }catch(e){
      if(serial!==telemetrySerial)return
      telemetry=null
    }
    if(telemetryActive&&objects()&&serial===telemetrySerial){
      updateStatusUI()
      telemetryTimer=setTimeout(pollTelemetry,5000)
    }
  }
  function renderSpecialtyStats(report){
    const root=el('sp-stats');root.replaceChildren()
    if(!objects()||!selected)return
    root.append(create('h3','已发布专项规则 · 最近 15 分钟'))
    if(!report?.revision||!Object.keys(report.modes).length){
      root.append(create('p','暂无在线版本采样','d-help'));return
    }
    for(const [mode,r] of Object.entries(report.modes)){
      root.append(create('p','版本 '+report.revision+' · '+modeLabels[mode]+' · '+r.samples+' 个采样窗口','d-help'))
      if(!r.rules.length){root.append(create('p','未发布专项规则','d-help'));continue}
      const counts=([a,b,c])=>[a,b,c].map(x=>x==null?'—':fmt(x)).join(' / ')
      root.append(create('p','命中 / 超限或丢弃判决 / 状态不足（非唯一报文数）','d-help'))
      for(const [label,groups] of [['攻击类型',r.attacks],['防御方法',r.methods]]){
        root.append(create('strong',label))
        for(const [name,v] of Object.entries(groups))root.append(create('div',name+' · '+counts(v)))
      }
      for(const x of r.rules)root.append(create('div',x.attack+' · '+x.method+' · '+x.rule+' · '+counts([x.matched,x.exceeded,x.state_miss])))
    }
  }
  function startTelemetry(){telemetryActive=true;telemetry=null;updateStatusUI();pollTelemetry()}
  function showList(){
    const query=el('search').value.trim().toLowerCase()
    const records=catalog[kind].filter(x=>(x.name+' '+(objects()?scopeText(x):'')).toLowerCase().includes(query))
    const list=el('list')
    list.replaceChildren()
    el('heading').textContent=(objects()?'防护对象':'策略模板')+' · '+catalog[kind].length
    if(!records.length)list.append(create('p',query?'没有匹配的记录':'暂无'+type()))
    for(const x of records){
      const b=create('button')
      b.setAttribute('aria-pressed',String(selected===x.id))
      b.append(create('span',x.name))
      if(objects()){
        b.dataset.object=x.id
        b.append(create('small',scopeText(x)),create('small','待获取','d-object-state'),create('small','当前流量 —','d-object-rate'),create('small','','d-object-version'))
      }
      b.append(create('small',x.policy.acl.length+' 条名单 · '+x.policy.limits.length+' 条限速'+(x.policy.discard?.length?' · '+x.policy.discard.length+' 项协议规则':'')+(x.policy.tcp?' · TCP 会话':'')))
      b.onclick=()=>{if(x.id!==selected && canLeave())edit(x)}
      list.append(b)
    }
    if(objects())updateStatusUI()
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
    const remove=create('button','移除','danger');TGIcons.decorate(remove,'trash')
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
    const unit=select(rateUnits,rule?.unit||'pps')
    const rate=number(18446744072,true)
    rate.placeholder='填写阈值'
    rate.value=rule?.rate??''
    function unitChanged(){rate.max=unit.value==='pps'?18446744072:147573952}
    unit.onchange=unitChanged
    unitChanged()
    const remove=create('button','移除','danger');TGIcons.decorate(remove,'trash')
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
    specialtyRules=structuredClone(policy.specialty||[])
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
    for(const scope in scopes)for(const k in quotas)el(k+'-'+scope).value=tcp[k]?.[scope]??''
    showSession()
  }
  function readPolicy(){
    const limits=[...el('limits').children].map(x=>x.readRule())
    let tcp=null
    if(el('tcp').checked){
      tcp={mode:el('mode').value,new:{},concurrent:{},half_open:{}}
      for(const k of ['syn','idle','close'])tcp[k]=el(k).valueAsNumber
      for(const scope in scopes)for(const k in quotas){
        const input=el(k+'-'+scope)
        if(input.value!=='')tcp[k][scope]=input.valueAsNumber
      }
      if(!Object.keys(tcp.half_open).length)delete tcp.half_open
    }
    return {...(specialtyRules.length?{specialty:structuredClone(specialtyRules)}:{}),acl:[...el('acl').children].map(x=>x.readRule()),limits,tcp,discard:[...el('discards').querySelectorAll('input:checked')].map(cb=>cb.value)}
  }
  function updateCatalog(data){
    catalog=data
    el('version').textContent='配置版本 '+catalog.revision
    el('source').replaceChildren(new Option('选择模板',''))
    for(const t of catalog.templates)el('source').add(new Option(t.name,t.id))
    el('apply-btn').disabled=true
    el('apply').hidden=!admin || !objects() || !catalog.templates.length
    showList()
    if(telemetryActive&&objects())pollTelemetry()
  }
  function edit(record,policy=blank()){
    selected=record?.id||'';renderSpecialtyStats(null);sourceTemplate=null;eventContext=null;el('event-context').hidden=true
    for(const k of ['objects','templates'])el(k).setAttribute('aria-pressed',String(kind===k))
    el('search').placeholder=objects()?'搜索名称或地址':'搜索模板'
    TGIcons.setLabel(el('add'),'新建'+type())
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
    const svc=service(record)
    el('service').hidden=!objects()
    el('transport').value=svc.protocol
    el('transport').disabled=!objects()||!admin||!!record
    el('port-first').value=svc.first||1
    el('port-last').value=svc.last||65535
    el('priority').value=svc.priority
    el('priority').disabled=!objects()||!admin
    updateService()
    el('fields').disabled=!admin
    el('policy-fields').disabled=!admin
    for(const k of ['copy','limit','acl-add','save'])el(k).hidden=!admin
    TGIcons.setLabel(el('save'),objects()?'保存草稿':'保存模板')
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
    setInventory(false)
    el('inventory-toggle').hidden=!objects()
    if(objects()){telemetryActive=true;telemetry=null}else stopTelemetry()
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
  function load(context){
    return perform(async()=>{
      const [data,registry]=await Promise.all([api('defense',{}),api('defense/attack-catalog',{})])
      catalog=data;attackRegistry=registry.attacks
      admin=state.user.role==='admin'
      if(context){
        const match=catalog.objects.find(x=>'obj_'+x.id===context.id&&x.cidr===context.cidr)
        switchTo('objects',match?.id)
        if(match){
          eventContext=context.event
          el('event-context').hidden=false
          el('event-context').textContent='关联攻击事件 '+context.event+' · 调整草稿，仍需独立发布。'
        }else {setInventory(true);notice('事件关联的防护对象已不存在或地址已变化')}
      }else switchTo(kind,selected)
    })
  }
  async function change(op,target,item){
    return api('defense/change',{op,kind:target,item,revision:catalog.revision,...(op==='save'&&target==='objects'&&sourceTemplate?{source_template:sourceTemplate}:{}),...(op==='save'&&target==='objects'&&eventContext?{event:eventContext}:{})})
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
  el('transport').onchange=updateService
  el('tcp').onchange=showSession
  el('mode').onchange=showSession
  editor.oninput=e=>{
    if(!e.target.closest('#d-apply,#d-sp-picker'))setDirty()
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
      const special=new Map((local.specialty||[]).map(r=>[spKey(r),r]))
      for(const r of incoming.specialty||[])if(!special.has(spKey(r)))special.set(spKey(r),r)
      if(special.size)local.specialty=[...special.values()]
      incoming=local
    }
    const flatten=p=>{
      const rows=new Map()
      for(const r of p.acl)rows.set('源 IP · '+aclKey(r),actions[r.action])
      for(const r of p.limits)rows.set([selectors[r.selector],scopes[r.scope],units[r.unit]].join(' · '),String(r.rate))
      for(const r of p.specialty||[])rows.set('专项 · '+spKey(r),spLabel(r))
      for(const key of p.discard||[])rows.set('丢弃 · '+discards[key],'启用')
      if(p.tcp){
        rows.set('TCP 会话检测',[p.tcp.mode==='strict'?'严格':'宽松','半开 '+p.tcp.syn+'s','空闲 '+p.tcp.idle+'s','关闭 '+p.tcp.close+'s'].join(' / '))
        for(const k in quotas)for(const scope in (p.tcp[k]||{}))rows.set(quotas[k]+' · '+scopes[scope],String(p.tcp[k][scope]))
      }
      return rows
    }
    const before=flatten(readPolicy()),after=flatten(incoming),rows=[]
    for(const key of new Set([...before.keys(),...after.keys()]))if(before.get(key)!==after.get(key))
      rows.push([!before.has(key)?'新增':!after.has(key)?'移除':'修改',key,before.get(key)??'—',after.get(key)??'—'])
    pendingTemplate={policy:incoming,name:t.name,id:t.id,mode:el('method').value}
    el('apply-summary').textContent=t.name+' · '+(el('method').value==='replace'?'替换全部策略':'合并并保留已有策略')+' · '+rows.length+' 项变更。仅应用到编辑器，保存草稿后才写入。'
    table('#d-apply-diff',['变更','规则','当前','应用后'],rows)
    el('apply-dialog').showModal()
  }
  el('apply-cancel').onclick=()=>el('apply-dialog').close()
  el('apply-dialog').onclose=()=>{pendingTemplate=null}
  el('apply-confirm').onclick=()=>{
    if(!pendingTemplate)return
    putPolicy(pendingTemplate.policy)
    sourceTemplate={id:pendingTemplate.id,mode:pendingTemplate.mode}
    setDirty()
    notice('已应用“'+pendingTemplate.name+'”，请核对并保存草稿')
    el('apply-dialog').close()
  }
  el('create-from').onclick=()=>{
    const template=current(),policy=template.policy
    kind='objects'
    el('inventory-toggle').hidden=false
    telemetryActive=true
    setNav('defense')
    el('search').value=''
    edit(null,policy)
    sourceTemplate={id:template.id,mode:'new'}
    setDirty()
    el('name').focus()
  }
  editor.addEventListener('invalid',e=>{if(e.target.closest('[hidden]')){showObjectTab('policy');showProtocol('all')}},true)
  editor.onsubmit=e=>{
    e.preventDefault()
    const item={id:selected,name:el('name').value.trim(),policy:readPolicy()}
    if(objects()){
      item.cidr=el('cidr').value.trim()
      const proto=el('transport').value
      const svc={protocol:proto,first:proto==='any'?0:el('port-first').valueAsNumber,
        last:proto==='any'?0:el('port-last').valueAsNumber,priority:el('priority').valueAsNumber}
      if(svc.first>svc.last)return notice('起始端口不能大于结束端口')
      if(svc.protocol==='udp'&&item.policy.tcp)return notice('UDP 对象不可启用 TCP 会话检测')
      if(svc.protocol!=='any'||svc.priority!==100)item.service=svc
    }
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
    TGIcons.setLabel(el('confirm'),copy?'保存模板':'下载 .conf',copy?'floppy-disk':'download')
    dialog.showModal()
  }
  el('dismiss').onclick=()=>dialog.close()
  el('copy').onclick=()=>copyPolicy('all')
  el('module-copy').onclick=()=>copyPolicy(protocol)
  function copyPolicy(group){
    const {acl,limits,tcp,discard,specialty=[]}=readPolicy()
    if(!acl.length&&!limits.length&&!tcp&&!discard.length&&!specialty.length)return notice('请先配置策略')
    const choices=el('choices')
    choices.replaceChildren()
    function choice(index,summary,selected){
      const cb=create('input')
      cb.type='checkbox'
      cb.checked=selected
      cb.value=index
      const label=create('label')
      label.append(cb,create('span',summary))
      choices.append(label)
      return cb
    }
    acl.forEach((r,i)=>choice('acl-'+i,actions[r.action]+' · '+r.cidr,group==='all'||group==='general'))
    limits.forEach((r,i)=>choice(i,[selectors[r.selector],scopes[r.scope],r.rate,units[r.unit]].join(' · '),group==='all'||groupBySelector[r.selector]===group))
    discard.forEach(key=>choice('discard-'+key,'丢弃 · '+discards[key],group==='all'||groupBySelector[key]===group))
    const dependent=[]
    specialty.forEach((r,i)=>{
      const stateful=methodFor(r)?.command?.startsWith('tcp_')
      const cb=choice('specialty-'+i,spLabel(r)+(stateful?'（需要 TCP 会话）':''),group==='all'||attackGroup(r.attack)===group)
      if(stateful)dependent.push(cb)
    })
    const session=tcp?choice('tcp','TCP 会话管理及连接限制',group==='all'||group==='tcp'):null
    const sync=()=>{for(const cb of dependent){cb.disabled=!session?.checked;if(cb.disabled)cb.checked=false}}
    if(session)session.onchange=sync
    sync()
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
    if(policy.specialty)policy.specialty=policy.specialty.filter((_,i)=>selectedRules.has('specialty-'+i))
    const item={id:'',name:el('template-name').value.trim(),policy}
    perform(async()=>{
      updateCatalog(await change('save','templates',item))
      dialog.close()
      notice('模板已保存，当前'+type()+'保持不变')
    })
  }
  return {open(next='objects',context){
    if(busy)return false
    if(context?.event&&next==='objects'){if(!canLeave())return false;kind=next;telemetryActive=true;load(context);return true}
    if(!catalog){kind=next;telemetryActive=next==='objects';load();return true}
    if(next!==kind){
      if(!canLeave())return false
      switchTo(next)
    }else if(objects())startTelemetry()
    return true
  },leave(){
    if(!canLeave())return false
    stopTelemetry()
    if(dirty)edit(current())
    eventContext=null;el('event-context').hidden=true
    return true
  }}
})()
