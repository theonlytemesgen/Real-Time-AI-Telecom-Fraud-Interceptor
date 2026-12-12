(function(){
'use strict';
const $=(id)=>document.getElementById(id);
const escapeHtml=(v)=>String(v==null?'':v).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const date=(v)=>v?new Date(v).toLocaleString():'—';
function status(message,kind){$('adminStatus').textContent=message;$('adminStatus').className='admin-status'+(kind?' '+kind:'');}
function requireAdmin(){
 const user=window.FraudXCloud&&FraudXCloud.getUser();
 if(!user){status('Sign in with an authorized administrator account to continue.','error');return false;}
 if(!FraudXCloud.isAdmin()){status('Access denied. This account does not have the administrator role. Ask the project owner to grant the role securely, then sign out and sign in again.','error');return false;}
 $('adminContent').hidden=false;status('Administrator access verified for '+(user.email||'your account')+'.','good');return true;
}
async function audit(client,user,action,targetType,targetId,details){
 const result=await client.from('admin_audit_logs').insert({actor_id:user.id,action,target_type:targetType,target_id:String(targetId||''),details:details||{}});
 if(result.error) throw result.error;
}
function renderTable(target,headers,rows){
 $(target).innerHTML='<table class="admin-table"><thead><tr>'+headers.map(h=>'<th>'+escapeHtml(h)+'</th>').join('')+'</tr></thead><tbody>'+
 (rows.length?rows.join(''):'<tr><td colspan="'+headers.length+'" class="admin-empty">No records found.</td></tr>')+'</tbody></table>';
}
async function load(){
 if(!requireAdmin())return;
 const client=FraudXCloud.getClient(),user=FraudXCloud.getUser();
 if(!client){status('Cloud connection is unavailable. Reload and try again.','error');return;}
 $('refreshAdmin').disabled=true;
 try{
  const [events,reports,cases,auditRows,eventCount,caseCount]=await Promise.all([
   client.from('fraud_events').select('id,user_id,sender,communication_type,occurred_at,risk_score,verdict,threat_category,analysis').order('occurred_at',{ascending:false}).limit(100),
   client.from('scam_reports').select('id,reporter_id,phone_number,category,message_text,status,created_at').order('created_at',{ascending:false}).limit(100),
   client.from('investigations').select('id,owner_id,case_ref,risk_score,status,created_at').order('created_at',{ascending:false}).limit(100),
   client.from('admin_audit_logs').select('id,actor_id,action,target_type,target_id,created_at').order('created_at',{ascending:false}).limit(30),
   client.from('fraud_events').select('id',{count:'exact',head:true}),
   client.from('investigations').select('id',{count:'exact',head:true})
  ]);
  for(const r of [events,reports,cases,auditRows,eventCount,caseCount])if(r.error)throw r.error;
  const eventRows=events.data||[],reportRows=reports.data||[],caseRows=cases.data||[];
  $('statEvents').textContent=eventCount.count??eventRows.length;
  $('statHighRisk').textContent=eventRows.filter(x=>Number(x.risk_score)>=70).length+(eventRows.length===100?'+':'');
  $('statPending').textContent=reportRows.filter(x=>x.status==='pending').length+(reportRows.length===100?'+':'');
  $('statCases').textContent=caseCount.count??caseRows.length;
  renderTable('eventsTable',['Date','Sender','Type','Risk score','Verdict','Account reference'],eventRows.map(x=>'<tr><td>'+escapeHtml(date(x.occurred_at))+'</td><td>'+escapeHtml(x.sender)+'</td><td>'+escapeHtml(x.communication_type)+'</td><td>'+escapeHtml(x.risk_score)+'/100</td><td>'+escapeHtml(x.verdict)+'</td><td><code>'+escapeHtml(String(x.user_id).slice(0,8))+'…</code></td></tr>'));
  renderTable('reportsTable',['Date','Sender','Category','Description (if submitted)','Status','Moderation'],reportRows.map(x=>'<tr><td>'+escapeHtml(date(x.created_at))+'</td><td>'+escapeHtml(x.phone_number)+'</td><td>'+escapeHtml(x.category)+'</td><td>'+escapeHtml(x.message_text||'Not shared')+'</td><td><span class="admin-pill">'+escapeHtml(x.status)+'</span></td><td><select aria-label="Update report status" data-report-id="'+escapeHtml(x.id)+'"><option value="pending" '+(x.status==='pending'?'selected':'')+'>Pending</option><option value="in_review" '+(x.status==='in_review'?'selected':'')+'>In review</option><option value="confirmed" '+(x.status==='confirmed'?'selected':'')+'>Confirmed</option><option value="rejected" '+(x.status==='rejected'?'selected':'')+'>Rejected</option></select></td></tr>'));
  renderTable('auditTable',['Date','Administrator ID','Action','Target','Target ID'],(auditRows.data||[]).map(x=>'<tr><td>'+escapeHtml(date(x.created_at))+'</td><td><code>'+escapeHtml(String(x.actor_id).slice(0,8))+'…</code></td><td>'+escapeHtml(x.action)+'</td><td>'+escapeHtml(x.target_type)+'</td><td>'+escapeHtml(x.target_id)+'</td></tr>'));
  $('reportsTable').querySelectorAll('select[data-report-id]').forEach(select=>select.addEventListener('change',async()=>{
   select.disabled=true;
   try{
    const id=select.dataset.reportId,next=select.value;
    const update=await client.from('scam_reports').update({status:next}).eq('id',id).select('id,status').single();
    if(update.error)throw update.error;
    await audit(client,user,'report_status_changed','scam_report',id,{status:next});
    status('Report status updated and action recorded.','good');
   }catch(error){status('Could not update report: '+error.message,'error');}
   finally{select.disabled=false;}
  }));
  if(eventRows.length===0&&reportRows.length===0)status('Admin access is active. No cloud records exist yet; local demo simulations are not included.','good');
 }catch(error){console.error('FraudX admin load failed:',error);status('Admin data could not be loaded: '+(error.message||'Unknown error'),'error');}
 finally{$('refreshAdmin').disabled=false;}
}
$('refreshAdmin').addEventListener('click',load);
(async()=>{await FraudXCloud.init();FraudXCloud.mountUI();load();FraudXCloud.onChange(()=>load());})();
})();