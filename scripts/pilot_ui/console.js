"use strict";
const $ = id => document.getElementById(id);
let fixture, token = null, profile = null;
const text = (tag,value,cls) => {const e=document.createElement(tag);e.textContent=value;if(cls)e.className=cls;return e;};
function message(id,value,kind=""){const el=$(id);el.textContent=value;el.className=kind;}
async function api(path, options={}){
  const headers=new Headers(options.headers||{});
  if(token)headers.set("Authorization","Bearer "+token);
  return fetch(path,{...options,headers,cache:"no-store",redirect:"error"});
}
function clear(){
  token=null;profile=null;$("password").value="";$("account").hidden=true;$("login-form").hidden=false;
  $("authenticated").hidden=true;$("empty").hidden=false;message("probe-result","");
  $("devices").replaceChildren();$("alerts").replaceChildren();$("audit").replaceChildren();
}
function list(id,rows,format,none){const target=$(id);target.replaceChildren();if(!rows.length){target.append(text("li",none,"muted"));return;}
  for(const row of rows){const item=text("li","");const [main,sub]=format(row);item.append(text("strong",main),text("small",sub));target.append(item);}}
async function refresh(){
  if(!token)return;
  const activeToken=token;
  const rs=await Promise.all([api("/me"),api("/schools"),api("/devices"),api("/alerts"),api("/audit")]);
  if(activeToken!==token)return;
  if(rs.slice(0,4).some(r=>r.status===401)){clear();message("message","Session expired. Sign in again.","error");return;}
  if(rs.slice(0,4).some(r=>!r.ok))throw new Error("Could not load school records.");
  const [user,schools,devices,alerts]=await Promise.all(rs.slice(0,4).map(r=>r.json()));
  if(activeToken!==token)return;
  profile=user;
  $("identity").replaceChildren(text("strong",user.email),text("span",user.is_admin?"Administrator":"Technician","muted"));
  $("school-name").textContent=schools[0]?.name||"Assigned school";
  $("role").textContent=user.is_admin?"SCHOOL ADMINISTRATOR":"TECHNOLOGY TECHNICIAN";
  $("device-count").textContent=devices.length;
  $("online-count").textContent=devices.filter(d=>d.status==="online").length;
  $("alert-count").textContent=alerts.filter(a=>!a.acknowledged).length;
  $("devices").replaceChildren();
  for(const d of devices){const tr=document.createElement("tr");tr.append(text("td",d.asset_tag||"—"),text("td",d.device_type));
    const td=document.createElement("td"); const statusClass=["online","offline","repair","retired"].includes(d.status)?d.status:"neutral";
    td.append(text("span",d.status||"unknown","pill "+statusClass));tr.append(td,text("td",d.battery_percent==null?"—":d.battery_percent+"%"));$("devices").append(tr);}
  list("alerts",alerts,a=>[a.message||a.alert_type,a.severity+" · "+(a.acknowledged?"acknowledged":"open")],"No alerts");
  if(rs[4].status===403){list("audit",[],()=>[],"Access denied — audit history is administrator-only.");}
  else if(rs[4].ok){const rows=await rs[4].json();if(activeToken!==token)return;list("audit",rows.slice(0,10),a=>[a.action,a.resource_type+" #"+(a.resource_id||"")+" · "+new Date(a.created_at+"Z").toLocaleString()],"No recorded actions");}
  else{list("audit",[],()=>[],"Audit unavailable.");}
  $("account").hidden=false;$("login-form").hidden=true;$("authenticated").hidden=false;$("empty").hidden=true;
}
$("login-form").addEventListener("submit",async e=>{
  e.preventDefault();$("login").disabled=true;message("message","Signing in…");
  try{const response=await api("/auth/login",{method:"POST",body:new URLSearchParams({username:$("email").value,password:$("password").value})});
    $("password").value="";
    if(!response.ok)throw new Error("Sign-in failed. Check the generated demo password.");
    token=(await response.json()).access_token;await refresh();message("message","Signed in to assigned school.","success");
  }catch(error){clear();message("message",error.message,"error");}finally{$("login").disabled=false;}
});
$("logout").addEventListener("click",()=>{clear();message("message","Local token cleared. Sign in as another account.");});
$("refresh").addEventListener("click",async()=>{try{await refresh();}catch(error){message("message",error.message,"error");}});
$("probe").addEventListener("click",async()=>{
  if(!profile)return;
  const other=Object.values(fixture.schools).find(s=>s.id!==profile.school_id);
  if(!other)return;
  try{const r=await api("/devices/"+other.device_ids[0]);message("probe-result",r.status===404?
    "PASS — HTTP 404. Other school's device was not exposed.":"Unexpected status "+r.status+" — investigate.",r.status===404?"success":"error");
  }catch(error){message("probe-result","Could not run access check.","error");}
});
(async()=>{try{const response=await fetch("/__pilot/health",{cache:"no-store"});if(!response.ok)throw new Error();
fixture=await response.json();
for(const a of fixture.accounts){const option=text("option",a.email+" · "+a.role);option.value=a.email;$("email").append(option);}
for(const s of Object.values(fixture.schools)){const card=text("div","","fixture");card.append(text("strong",s.name),text("span","School "+s.id+" · "+s.device_ids.length+" seeded devices"));$("fixture-schools").append(card);}
}catch(error){message("message","Pilot configuration is unavailable.","error");$("login").disabled=true;}})();
