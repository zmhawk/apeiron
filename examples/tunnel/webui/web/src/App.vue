<script setup>
import { computed, nextTick, onMounted, onUnmounted, ref } from 'vue'
const page = ref('nodes')
const nodes = ref([])
const transparentAccess = ref([])
const search = ref('')
const nodeFilter = ref('')
const loading = ref(true)
const error = ref('')
const toast = ref('')
const modal = ref(null)
const form = ref({})
const formError = ref('')
const saving = ref(false)
const firstField = ref(null)
let toastTimer
const nodeForm = () => ({name:'', addressesText:'', selectedReports:[], reported_addresses:[], listen_port:41000, protocol:'h2', fingerprint:'', virtual_ip:'', note:''})
const eligibleNodes = computed(()=>nodes.value.filter(n=>n.registration==='approved'||n.registration==='manual'))
const controllerFingerprint=ref('')
const controllerURL=ref('')
const enrollCommand=computed(()=> 'qtcp_tunnel --controller '+(controllerURL.value||window.location.origin+(controllerFingerprint.value?'#'+controllerFingerprint.value:'')))
function nodeName(id){return nodes.value.find(n=>n.id===id)?.name||String(id)}
const matchedNodes = computed(() => {
 const q=search.value.trim().toLowerCase()
 return nodes.value.filter(n => !q || [n.name,...n.addresses,n.virtual_ip,n.fingerprint,n.note].join(' ').toLowerCase().includes(q))
})
const isEligible = n=>n&&['approved','manual'].includes(n.registration)
const transparentTargets = computed(()=>eligibleNodes.value.filter(n=>n.protocol==='h2'))
const parsedPorts = computed(()=>String(form.value.portsText||'').split(/[\s,，]+/).filter(Boolean).map(Number))
const parsedUDPPorts = computed(()=>String(form.value.udpPortsText||'').split(/[\s,，]+/).filter(Boolean).map(Number))
const aclSources = computed(()=>form.value.client_node_ids||[])
const aclTargets = computed(()=>form.value.target_node_ids||[])
const aclGroups = computed(()=>[
 {field:'client_node_ids',title:'来源节点',eligible:eligibleNodes.value,chosen:aclSources.value},
 {field:'target_node_ids',title:'目标节点',eligible:transparentTargets.value,chosen:aclTargets.value}
].map(g=>({...g,items:nodes.value.filter(n=>g.eligible.some(e=>e.id===n.id)||g.chosen.includes(n.id))})))
const matchedACLs = computed(()=>{
 const q=search.value.trim().toLowerCase()
 return transparentAccess.value.filter(a=>(!nodeFilter.value||[...a.client_node_ids,...a.target_node_ids].includes(Number(nodeFilter.value)))&&(!q||[...a.client_node_ids.map(nodeName),...a.target_node_ids.map(nodeName),...a.target_node_ids.map(id=>nodes.value.find(n=>n.id===id)?.virtual_ip),...a.ports,...(a.udp_ports||[]),a.note].join(' ').toLowerCase().includes(q)))
})
function toggleACLNode(field,id,checked){
 if(checked&&!form.value[field].includes(id))form.value[field].push(id)
 else if(!checked)form.value[field]=form.value[field].filter(n=>n!==id)
}
function canListen(n){return n?.protocol==='h2'&&n.addresses.length>0&&n.listen_port>0}
function aclUnavailable(a){
 for(const s of a.client_node_ids)for(const t of a.target_node_ids){
  if(s===t)continue
  const src=nodes.value.find(n=>n.id===s),dst=nodes.value.find(n=>n.id===t)
  if(!isEligible(src)||!isEligible(dst)||dst.protocol!=='h2')return true
  if(!canListen(dst)&&(!canListen(src)||a.udp_ports?.length))return true
 }
 return false
}
const formReports = computed(()=>form.value.reported_addresses||[])
const formAddresses = computed(()=> [...new Set([...(form.value.selectedReports||[]),...(form.value.addressesText||'').split(/[\n,，\s]+/).filter(Boolean)])])
function selectPage(p){page.value=p;search.value='';nodeFilter.value='';error.value=''}
function notify(message){toast.value=message;clearTimeout(toastTimer);toastTimer=setTimeout(()=>toast.value='',3500)}
async function api(path,options={}){
 const opts={...options,headers:{...(options.body?{'Content-Type':'application/json'}:{}),...options.headers}}
 const res=await fetch('/api'+path,opts)
 if(res.status===204)return null
 let data
 try{data=await res.json()}catch{throw new Error('服务器返回了无效响应')}
 if(!res.ok)throw new Error(data.error||'请求失败')
 return data
}
async function reload(){
 loading.value=true;error.value=''
 try{const [n,acl,h]=await Promise.all([api('/nodes'),api('/transparent-access'),api('/health')]);nodes.value=n;transparentAccess.value=acl;controllerFingerprint.value=h.controller_fingerprint||'';controllerURL.value=h.controller_url||''}
 catch(e){error.value=e.message}
 finally{loading.value=false}
}
async function open(kind,item=null){
 modal.value={kind,item};formError.value=''
 if(kind==='enroll')return
 if(kind==='node'){
  const reported=item?.reported_addresses||[]
  form.value=item?{...item,reported_addresses:reported,selectedReports:item.addresses.filter(a=>reported.includes(a)),addressesText:item.addresses.filter(a=>!reported.includes(a)).join('\n'),listen_port:item.listen_port||item.reported_listen_port||41000}:nodeForm()
 }
 else form.value=item?{...item,client_node_ids:[...item.client_node_ids],target_node_ids:[...item.target_node_ids],portsText:item.ports.join(', '),udpPortsText:(item.udp_ports||[]).join(', ')}:{client_node_ids:[],target_node_ids:[],portsText:'',udpPortsText:'',note:''}
 await nextTick();firstField.value?.focus()
}
async function approve(node,status){
 if(status==='rejected'&&!confirm('拒绝「'+node.name+'」的注册？'))return
 try{await api('/nodes/'+node.id+'/approval',{method:'PUT',body:JSON.stringify({status,fingerprint:node.fingerprint})});notify(status==='approved'?'节点已批准':'节点已拒绝');await reload()}catch(e){notify(e.message)}
}
function lastSeen(n){if(!n.last_seen)return '—';return new Date(n.last_seen).toLocaleString('zh-CN',{hour12:false})}
function regLabel(n){return {pending:'待审批',approved:'已批准',rejected:'已拒绝',manual:'手工录入'}[n.registration]||'—'}
function close(){if(!saving.value){modal.value=null;formError.value=''}}
function keydown(e){if(e.key==='Escape'&&modal.value)close()}
async function save(){
 if(saving.value)return
 saving.value=true;formError.value=''
 const {kind,item}=modal.value;const f=form.value
 try{
  let data, path
  if(kind==='acl'){
   if(!aclSources.value.length||!aclTargets.value.length)throw new Error('请选择来源与目标节点')
   if(!parsedPorts.value.length&&!parsedUDPPorts.value.length)throw new Error('请输入 TCP 或 UDP 端口')
   for(const ports of [parsedPorts.value,parsedUDPPorts.value])if(ports.some(p=>!Number.isInteger(p)||p<1||p>65535)||new Set(ports).size!==ports.length)throw new Error('请输入不重复的有效端口')
   data={client_node_ids:aclSources.value,target_node_ids:aclTargets.value,ports:parsedPorts.value,udp_ports:parsedUDPPorts.value,note:f.note||''}
   path='/transparent-access'
  }else{
   data={name:f.name,addresses:formAddresses.value,listen_port:formAddresses.value.length?Number(f.listen_port):0,protocol:f.protocol,fingerprint:f.fingerprint||'',virtual_ip:f.virtual_ip||'',note:f.note||''};path='/nodes'
  }
  await api(path+(item?'/'+item.id:''),{method:item?'PUT':'POST',body:JSON.stringify(data)})
  modal.value=null;notify(item?'修改已保存':'已添加 ACL');await reload()
 }catch(e){formError.value=e.message}
 finally{saving.value=false}
}
async function remove(kind,item){
 const label=kind==='acl'?item.client_node_ids.map(nodeName).join(', ')+' → '+item.target_node_ids.map(nodeName).join(', '):item.name
 if(!confirm('确定删除「'+label+'」？'))return
 try{await api('/'+(kind==='acl'?'transparent-access':'nodes')+'/'+item.id,{method:'DELETE'});notify('已删除');await reload()}
 catch(e){notify(e.message)}
}
async function copyFingerprint(value){
 try{
  if(navigator.clipboard && window.isSecureContext){await navigator.clipboard.writeText(value)}
  else{
   const input=document.createElement('textarea');input.value=value;input.style.cssText='position:fixed;left:-9999px;top:0';document.body.appendChild(input);input.select()
   const ok=document.execCommand('copy');input.remove();if(!ok)throw new Error('copy failed')
  }
  notify('已复制')
 }catch{notify('请直接选中文字复制')}
}
function endpoint(host,port){return (host.includes(':')?'['+host+']':host)+':'+port}
let pollTimer
onMounted(()=>{reload();pollTimer=setInterval(()=>{if(!modal.value&&!saving.value)reload()},15000);window.addEventListener('keydown',keydown)})
onUnmounted(()=>{window.removeEventListener('keydown',keydown);clearTimeout(toastTimer);clearInterval(pollTimer)})
</script>

<template>
 <div class="layout">
  <aside class="sidebar">
   <div class="brand"><div class="logo" aria-hidden="true"><svg viewBox="0 0 40 40" fill="none"><rect x="8" y="8" width="24" height="24" rx="8" stroke="currentColor" stroke-width="2.5"/><path d="M14 20h12M20 14v12M27 27l6 6" stroke="currentColor" stroke-width="2.5" stroke-linecap="round"/></svg></div><div><strong>Apeiron</strong><span>配置中心</span></div></div>
   <nav aria-label="主导航">
    <button :class="{active:page==='nodes'}" @click="selectPage('nodes')"><svg viewBox="0 0 24 24" fill="none"><rect x="4" y="3" width="16" height="7" rx="2"/><rect x="4" y="14" width="16" height="7" rx="2"/><path d="M8 6.5h.01M8 17.5h.01M12 6.5h5M12 17.5h5"/></svg>节点管理<span>{{nodes.length}}</span></button>
    <button :class="{active:page==='acl'}" @click="selectPage('acl')"><svg viewBox="0 0 24 24" fill="none"><path d="M4 7h15m-4-4 4 4-4 4M20 17H5m4-4-4 4 4 4"/></svg>ACL 管理<span>{{transparentAccess.length}}</span></button>
   </nav>
  </aside>
  <main class="main">
   <div class="content">
    <div v-if="error" class="alert" role="alert">{{error}} <button @click="reload">重试</button></div>
    <section class="panel">
     <div class="toolbar">
      <div class="toolbar-start">
       <h1 class="panel-title">{{page==='nodes'?'节点列表':'ACL 管理'}} <span class="count">{{page==='nodes'?matchedNodes.length:matchedACLs.length}}</span></h1>
       <button class="primary" @click="open(page==='nodes'?'enroll':'acl')"><span class="plus">+</span>{{page==='nodes'?'注册节点':'添加 ACL'}}</button>
      </div>
      <div class="filters"><label class="search"><svg viewBox="0 0 24 24"><circle cx="10.8" cy="10.8" r="6.3"/><path d="m16 16 4 4"/></svg><input v-model="search" :placeholder="page==='nodes'?'搜索节点、地址':'搜索节点、端口、备注'" aria-label="搜索"></label><select v-if="page==='acl'" v-model="nodeFilter" aria-label="按节点筛选"><option value="">全部节点</option><option v-for="n in nodes" :key="n.id" :value="String(n.id)">{{n.name}}</option></select></div>
     </div>
     <div v-if="loading" class="empty"><span class="loading">正在读取配置…</span></div>
     <template v-else-if="page==='nodes'">
      <div v-if="matchedNodes.length" class="table-wrap">
       <table><thead><tr><th>节点名称</th><th>注册状态</th><th>隧道入口</th><th>虚拟地址</th><th>公钥指纹</th><th class="actions-head">操作</th></tr></thead>
        <tbody><tr v-for="n in matchedNodes" :key="n.id">
         <td><div class="node-cell"><div><strong>{{n.name}}</strong><small v-if="n.note" :title="n.note">{{n.note}}</small></div></div></td>
         <td><span class="pill" :class="{pending:n.registration==='pending',rejected:n.registration==='rejected'}">{{regLabel(n)}}</span><div v-if="n.last_seen" class="muted last-seen" :title="lastSeen(n)">最近上报 {{lastSeen(n)}}</div><div v-if="n.version" class="muted last-seen">{{n.version}}</div></td>
         <td><template v-if="n.addresses.length"><span class="pill">{{n.protocol.toUpperCase()}}</span><div v-for="addr in n.addresses" :key="addr" class="mono endpoint">{{endpoint(addr,n.listen_port)}}</div></template><span v-else class="muted">仅主动连接</span></td>
         <td><code v-if="n.virtual_ip" class="mono">{{n.virtual_ip}}</code><span v-else class="muted">—</span></td>
         <td><div v-if="n.fingerprint" class="fingerprint"><code :title="n.fingerprint">{{n.fingerprint}}</code><button class="icon-button" @click="copyFingerprint(n.fingerprint)" title="复制完整指纹" aria-label="复制公钥指纹">⧉</button></div><span v-else class="muted">未填写</span></td>
         <td><div class="actions"><button v-if="n.registration==='pending'||n.registration==='rejected'" @click="approve(n,'approved')">批准</button><button v-if="n.registration==='pending'||n.registration==='approved'" class="delete" @click="approve(n,'rejected')">{{n.registration==='approved'?'撤销批准':'拒绝'}}</button><button @click="open('node',n)">编辑</button><button class="delete" @click="remove('node',n)" title="删除节点">删除</button></div></td>
        </tr></tbody></table>
      </div>
      <div v-else class="empty"><div class="empty-icon">▤</div><strong>{{nodes.length?'没有匹配的节点':'还没有节点'}}</strong><p>{{nodes.length?'尝试更换搜索条件。':'在节点上启动注册命令，等待节点出现在这里。'}}</p><button v-if="!nodes.length" class="secondary" @click="open('enroll')">注册第一个节点</button></div>
     </template>
     <template v-else>
      <div v-if="matchedACLs.length" class="table-wrap">
       <table class="acl-table"><thead><tr><th>来源节点</th><th>目标节点</th><th>允许端口</th><th>备注</th><th class="actions-head">操作</th></tr></thead>
        <tbody><tr v-for="a in matchedACLs" :key="a.id">
         <td><div class="node-tags"><span v-for="id in a.client_node_ids" :key="id" class="node-chip">{{nodeName(id)}}</span></div></td>
         <td><div class="node-tags"><span v-for="id in a.target_node_ids" :key="id" class="node-chip" :title="nodes.find(n=>n.id===id)?.virtual_ip">{{nodeName(id)}}</span></div></td>
         <td><code v-if="a.ports.length">TCP {{a.ports.join(', ')}}</code><code v-if="a.udp_ports?.length"> UDP {{a.udp_ports.join(', ')}}</code><span v-if="aclUnavailable(a)" class="forward-warning" title="入口或审批待确认"> !</span></td>
         <td><span v-if="a.note" class="acl-note" :title="a.note">{{a.note}}</span><span v-else class="muted">—</span></td>
         <td><div class="actions"><button @click="open('acl',a)">编辑</button><button class="delete" @click="remove('acl',a)">删除</button></div></td>
        </tr></tbody>
       </table>
      </div>
      <div v-if="!matchedACLs.length" class="empty forward-empty"><strong>{{transparentAccess.length?'没有匹配的 ACL':'还没有 ACL'}}</strong></div>
     </template>
    </section>
   </div>
  </main>
  <Transition><div v-if="modal" class="overlay" @click.self="close">
   <form class="modal" @submit.prevent="save" role="dialog" aria-modal="true" :aria-label="modal.kind==='enroll'?'注册节点':modal.kind==='node'?'节点配置':'ACL 配置'">
    <div class="modal-heading"><div><p class="eyebrow">{{modal.kind==='enroll'?'ENROLL':modal.kind==='node'?'NODE':'ACL'}}</p><h2>{{modal.kind==='enroll'?'注册节点':(modal.item?'编辑':'添加')+(modal.kind==='node'?'节点':' ACL')}}</h2></div><button type="button" class="close" @click="close" aria-label="关闭">×</button></div>
    <div class="form-body">
     <template v-if="modal.kind==='enroll'"><p class="sub">使用支持控制中心注册的 qtcp_tunnel，在节点配置目录执行：</p><div class="command"><code>{{enrollCommand}}</code><button type="button" class="secondary" @click="copyFingerprint(enrollCommand)">复制</button></div><p class="sub">首次启动自动生成或复用 qtcp.key。节点上报后会显示为待审批，确认指纹后批准。{{controllerFingerprint||controllerURL?'批准后节点自动拉取配置。':'当前 HTTP 面板仅支持注册。'}}</p></template>
     <template v-else-if="modal.kind==='node'">
      <label>节点名称 <span>*</span><input ref="firstField" v-model="form.name" required maxlength="64" placeholder="例如 Mac mini、RN"></label>
      <div v-if="formReports.length" class="batch-picker">
       <div class="batch-title"><strong>节点上报的地址</strong></div>
       <div class="node-options" style="grid-template-columns:1fr">
        <label v-for="addr in formReports" :key="addr" class="node-option" :class="{chosen:form.selectedReports.includes(addr)}">
         <input type="checkbox" v-model="form.selectedReports" :value="addr"><span class="mono">{{addr}}</span>
        </label>
       </div>
      </div>
      <label>{{formReports.length?'自定义地址（可选）':'连接地址'}}<textarea v-model="form.addressesText" :rows="formReports.length?2:3" placeholder="每行一个 IP 或域名"></textarea><small>未选择或填写地址时仅主动连接。</small></label>
      <div class="form-grid"><label>隧道监听端口<input v-model.number="form.listen_port" type="number" min="1" max="65535" :disabled="!formAddresses.length" :required="!!formAddresses.length" placeholder="41000"></label><label>隧道协议<select v-model="form.protocol"><option value="h2">H2（多路复用）</option><option value="tcp">TCP（独立连接）</option></select></label></div>
      <label>虚拟地址<input v-model="form.virtual_ip" placeholder="节点批准后自动分配"></label>
      <label>公钥指纹<input class="mono" v-model="form.fingerprint" :disabled="modal.item?.registration!=='manual'" placeholder="SHA512:…" maxlength="100"><small>只录入公开指纹，不需要私钥。</small></label>
     </template>
     <template v-else-if="modal.kind==='acl'">
       <div class="batch-picker" v-for="group in aclGroups" :key="group.field">
        <div class="batch-title"><strong>{{group.title}}</strong><small>已选 {{group.chosen.length}} 个</small><button type="button" class="link" @click="form[group.field]=group.chosen.length===group.eligible.length?[]:group.eligible.map(n=>n.id)">{{group.chosen.length===group.eligible.length?'取消全选':'全选'}}</button></div>
        <div class="node-options"><label v-for="n in group.items" :key="n.id" class="node-option" :class="{chosen:group.chosen.includes(n.id)}"><input type="checkbox" :aria-label="group.title+' '+n.name" :checked="group.chosen.includes(n.id)" :disabled="!group.chosen.includes(n.id)&&!group.eligible.some(e=>e.id===n.id)" @change="toggleACLNode(group.field,n.id,$event.target.checked)"><span>{{n.name}}</span></label></div>
       </div>
       <label>TCP 端口<input ref="firstField" v-model="form.portsText" placeholder="22, 80, 443"></label>
       <label>UDP 端口<input v-model="form.udpPortsText" placeholder="53, 123"></label>
     </template>
     <label v-if="modal.kind!=='enroll'">备注<textarea v-model="form.note" rows="2" maxlength="1000" placeholder="可选"></textarea></label>
     <div v-if="formError" class="alert" role="alert">{{formError}}</div>
    </div>
    <div class="modal-footer"><button type="button" class="secondary" @click="close" :disabled="saving">取消</button><button v-if="modal.kind!=='enroll'" class="primary" type="submit" :disabled="saving||(modal.kind==='acl'&&(!aclSources.length||!aclTargets.length))">{{saving?'正在保存…':modal.kind==='acl'&&!modal.item?'添加 ACL':'保存'}}</button></div>
   </form>
  </div></Transition>
  <Transition><div v-if="toast" class="toast" role="status">{{toast}}</div></Transition>
 </div>
</template>
