// Optional Node 18+ logic smoke test for the local console. Not a rendering/browser test.
import fs from "node:fs/promises";
import vm from "node:vm";
import assert from "node:assert/strict";
import {fileURLToPath} from "node:url";
import path from "node:path";
const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),"..");
const config=JSON.parse(await fs.readFile(path.join(root,".guardian-pilot","pilot.json"),"utf8"));
const base="http://127.0.0.1:8765";
const health=await fetch(base+"/__pilot/health",{redirect:"error"});
assert.equal(health.status,200);
assert.equal((await health.json()).instance_id,config.instance_id,"Refusing to use a different app instance.");
const html=await fs.readFile(path.join(root,"scripts/pilot_ui/index.html"),"utf8");
const script=await fs.readFile(path.join(root,"scripts/pilot_ui/console.js"),"utf8");

class TestElement {
  constructor(tag="div"){this.tag=tag;this.value="";this.textContent="";this.className="";this.children=[];this.listeners={};this.hidden=false;this.disabled=false;}
  addEventListener(event,handler){this.listeners[event]=handler;}
  append(...nodes){this.children.push(...nodes);}
  replaceChildren(...nodes){this.children=nodes;this.textContent="";}
}
const els=new Map([...html.matchAll(/id="([^"]+)"/g)].map(m=>[m[1],new TestElement()]));
const $=id=>{assert.ok(els.has(id),"Unknown element "+id);return els.get(id);};
const document={getElementById:$,createElement:tag=>new TestElement(tag)};
const sandbox={document,Headers,URLSearchParams,Date,fetch:(url,options)=>fetch(base+url,{...options,redirect:"error"})};
vm.createContext(sandbox);
await vm.runInContext(script,sandbox,{filename:"console.js"});
assert.equal($("email").children.length,4);
assert.equal($("fixture-schools").children.length,2);
for(const user of [config.accounts[0],config.accounts[3]]){
  $("email").value=user.email;$("password").value=user.password;
  await $("login-form").listeners.submit({preventDefault(){}});
  assert.equal($("school-name").textContent,user.school);
  assert.ok(Number($("device-count").textContent)>=6);
  assert.equal($("password").value,"");
  assert.equal($("authenticated").hidden,false);
  await $("probe").listeners.click();
  assert.match($("probe-result").textContent,/PASS.*404/);
  if(user.role==="Technician")assert.match($("audit").children[0].textContent,/administrator-only/);
  else assert.ok($("audit").children.some(li=>li.children.some(x=>x.textContent==="auth.login")));
  await $("logout").listeners.click();
  assert.equal($("authenticated").hidden,true);
  assert.equal($("devices").children.length,0);
}
console.log("PASS: console JavaScript logic (admin + technician login, own-school display, role checks, tenant probe, token clearing).");
console.log("This harness does not render HTML or verify layout; run the browser checklist locally.");
