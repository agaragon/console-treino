// Interface: rotas pelo hash, formulários genéricos e páginas de cada serviço.
{
const $=s=>document.querySelector(s),e=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const KEY='console-treino-v1',main=$('#main'),dlg=$('#dlg');let past=[],F=null,tt,ro=null,lastH=null;
const T={src:'internet',dst:'',p:'tcp',port:'80',ip:INET,out:null},P={who:'anon',act:'s3:GetObject',b:'',key:'index.html',tls:true,out:null},X={lab:'',pick:null,ask:''};
const save=()=>{for(const l of LABS)if(!S.done[l.id]&&l.c.every(([,f])=>f()))S.done[l.id]=Date.now();try{localStorage.setItem(KEY,JSON.stringify(S))}catch{}};
const toast=(m,u)=>{const t=$('#toast');t.innerHTML=`<span>${e(m)}</span>${u?'<button class="l" data-a="undo">Desfazer</button>':''}`;t.className='on';clearTimeout(tt);tt=setTimeout(()=>t.className='',5000)};
// Executa uma mudança de forma atômica: em erro, volta ao estado anterior.
const run=(fn,msg='Feito.')=>{
 const old=JSON.stringify(S);let r;
 try{r=fn()}catch(x){S=JSON.parse(old);if(x instanceof AwsErr)return{err:x};throw x}
 past.push(old);if(past.length>30)past.shift();const was={...JSON.parse(old).done};save();
 const l=LABS.find(l=>S.done[l.id]&&!was[l.id]);toast(l?'Laboratório concluído: '+l.t:msg,true);T.out=P.out=null;return{r};
};
const go=h=>{if(location.hash==='#'+h)render();else location.hash=h};
const lk=id=>{const f=id&&find(id);return f?`<a href="#${id}">${e(nm(f[1]))}</a>`:'<span class="mut">–</span>'};
const errBox=x=>`<div class="err" role="alert"><b>${e(x.code)}</b><br>${e(x.message)}</div>`;
const st=(ok,t)=>`<span class="${ok?'ok':'bad'}">${e(t)}</span>`;
const btn=(a,t,c='')=>`<button type="button" class="${c}" data-a="${e(a)}">${e(t)}</button>`;
const tbl=(h,rows,none='Nenhum item.')=>rows.length?`<div class="scroll"><table><thead><tr>${h.map(x=>`<th>${x}</th>`).join('')}</tr></thead><tbody>${rows.map(r=>`<tr>${r.map(c=>`<td>${c}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`:`<div class="empty">${none}</div>`;
const kv=o=>`<dl>${Object.entries(o).map(([k,v])=>`<div><dt>${k}</dt><dd>${v}</dd></div>`).join('')}</dl>`;
const when=t=>new Date(t).toLocaleString('pt-BR',{dateStyle:'short',timeStyle:'short'});
const size=n=>n<1024?n+' B':n<1048576?(n/1024).toFixed(1)+' KB':(n/1048576).toFixed(1)+' MB';
const num=n=>n.toLocaleString('pt-BR');
const pl={'-1':'Todos',tcp:'TCP',udp:'UDP',icmp:'ICMP'},pr=r=>r.p==='-1'||r.p==='icmp'?'Todas':r.a===r.b?r.a:r.a+'–'+r.b;

/* formulários */
const same=l=>l.map(a=>[a,a]);
const vpcO=()=>S.vpcs.map(v=>[v.id,`${nm(v)}${v.def?' (padrão)':''}, ${v.cidr}`]);
const snO=v=>S.subnets.filter(s=>!v||s.vpc===v).map(s=>[s.id,`${nm(s)}, ${s.cidr}, ${s.az}, ${isPub(s)?'pública':'privada'}`]);
const sgO=v=>inV('sgs',v).map(g=>[g.id,`${g.name} (${g.id.slice(0,9)}…)`]);
const rtO=v=>inV('rts',v).map(r=>[r.id,nm(r)+(r.main?' (principal)':'')]);
const roO=()=>[['','Nenhuma'],...S.iam.filter(x=>x.trust==='ec2.amazonaws.com').map(x=>[x.id,x.name])];
const fName={k:'name',l:'Nome (tag Name)',h:'Opcional, mas ajuda a se achar.'},fVpc={k:'vpc',l:'VPC',t:'sel',o:vpcO,d:()=>S.vpcs.at(-1)?.id};
const opts=f=>typeof f.o==='function'?f.o():f.o||[];
const fields=()=>typeof F.s.f==='function'?F.s.f(F.v):F.s.f;
function field(f,v){
 const id='f-'+f.k,x=v[f.k],o=opts(f),h=f.h?`<div class="hp">${f.h}</div>`:'';
 if(f.t==='chk')return`<label class="ck"><input type="checkbox" id="${id}" ${x?'checked':''}>${e(f.l)}</label>${h}`;
 if(f.t==='multi')return`<div class="lb">${e(f.l)}</div>${h}${o.map(([a,t])=>`<label class="ck"><input type="checkbox" name="${id}" id="${id}-${e(a)}" value="${e(a)}" ${(x||[]).includes(a)?'checked':''}>${e(t)}</label>`).join('')||'<p class="mut">Nada disponível.</p>'}`;
 return`<label for="${id}">${e(f.l)}</label>${h}`+(f.t==='sel'?`<select id="${id}">${o.map(([a,t])=>`<option value="${e(a)}" ${a===x?'selected':''}>${e(t)}</option>`).join('')}</select>`:f.t==='area'?`<textarea id="${id}" spellcheck="false">\n${e(x)}</textarea>`:`<input id="${id}" type="${f.t||'text'}" value="${e(x)}" autocomplete="off" spellcheck="false">`);
}
function fill(){for(const f of fields()){const o=f.t==='sel'&&opts(f);if(!(f.k in F.v)||o&&!o.some(x=>x[0]===F.v[f.k])){const d=typeof f.d==='function'?f.d():f.d;F.v[f.k]=d??(o?o[0]?.[0]??'':f.t==='multi'?[]:f.t==='chk'?false:'')}}}
function collect(){if(F)for(const f of fields()){const x=document.getElementById('f-'+f.k);if(f.t==='multi')F.v[f.k]=[...document.querySelectorAll(`[name="f-${f.k}"]:checked`)].map(i=>i.value);else if(x)F.v[f.k]=f.t==='chk'?x.checked:x.value}}
function draw(){
 fill();fill();const s=F.s,n=F.d?2:1,box=F.d?dlg:$('#page');
 box.innerHTML=`<form id="form" novalidate><h${n} style="margin-top:0">${e(s.t)}</h${n}>${s.i?`<p class="mut">${e(s.i)}</p>`:''}<div id="ferr"></div>${fields().map(f=>field(f,F.v)).join('')}<div class="bar"><button class="p">${e(s.ok||(F.d?'Salvar':s.t))}</button>${btn('cancel','Cancelar')}</div></form>`;
 if(F.d&&!dlg.open)dlg.showModal();
}
const open=(s,v)=>{F={s,d:true,v:{...v}};draw()};
const guard=v=>{if(v.c.trim().toLowerCase()!=='delete')fail('ConfirmationRequired','Digite delete no campo.')},fConf=[{k:'c',l:'Confirmação'}];

document.addEventListener('submit',ev=>{
 ev.preventDefault();if(ev.target.id!=='form')return;collect();const{s,d,v}=F,x=run(()=>s.go(v),s.done||'Salvo.');
 if(x.err){$('#ferr').innerHTML=errBox(x.err);$('#ferr').scrollIntoView({block:'nearest'});return}
 F=null;if(d){dlg.close();if(!S.log.length||s.home||location.hash.length>1&&!find(location.hash.slice(1))&&!L[location.hash.slice(1)]&&!PG[location.hash.slice(1)])go(s.back||'home');else render()}else go(x.r.id);
});
document.addEventListener('change',ev=>{
 const t=ev.target,id=t.id,re=()=>document.getElementById(id)?.focus();
 if(F&&t.closest('#form')){if(t.tagName==='SELECT'){collect();draw();re()}return}
 for(const[p,o]of[['t-',T],['p-',P]])if(id.startsWith(p)){o[id.slice(2)]=t.type==='checkbox'?t.checked:t.value;o.out=null;if(t.tagName==='SELECT'){render();re()}}
 if(id==='x-lab'){X.lab=t.value;X.pick=null;render();re()}
 if(t.name==='x-pick'){X.pick=[...document.querySelectorAll('[name=x-pick]:checked')].map(i=>i.value);expo()}
 if(id==='homev'){S.home=t.value;save();render();re()}
 if(id==='up')Promise.all([...t.files].map(async f=>[f.name,f.size,f.size<20000&&/^text|json|xml/.test(f.type)?await f.text():null])).then(l=>{const x=run(()=>l.forEach(a=>A.put(t.dataset.b,...a)),'Upload simulado: nada saiu do seu navegador.');x.err?toast(x.err.message):render()});
});
const expo=()=>{$('#expo').value=exportText(X.lab,X.pick,X.ask)};
document.addEventListener('input',ev=>{if(ev.target.id==='x-ask'){X.ask=ev.target.value;expo()}if(ev.target.id==='flt'){const s=ev.target.value.toLowerCase();main.querySelectorAll('tbody tr').forEach(r=>r.hidden=!r.textContent.toLowerCase().includes(s))}});
dlg.addEventListener('close',()=>{if(F?.d&&!dlg.open)F=null});

const PRE={http:['HTTP','tcp',80],https:['HTTPS','tcp',443],ssh:['SSH','tcp',22],pg:['PostgreSQL','tcp',5432],mysql:['MySQL','tcp',3306],redis:['Redis','tcp',6379],eph:['Portas efêmeras','tcp',1024,65535],icmp:['ICMP (todos)','icmp'],all:['Todo o tráfego','-1'],tcp:['TCP personalizado','tcp'],udp:['UDP personalizado','udp']};
const fPre={k:'pre',l:'Tipo',t:'sel',o:Object.entries(PRE).map(([k,x])=>[k,x[0]+(x[2]?` (${x[3]?x[2]+'–'+x[3]:x[2]})`:'')])};
const fPorts=v=>v.pre==='tcp'||v.pre==='udp'?[{k:'a',l:'Porta inicial',t:'number'},{k:'b',l:'Porta final',t:'number',h:'Deixe vazio para uma única porta.'}]:[];
const pre=v=>{const x=PRE[v.pre];return x[2]?{p:x[1],a:x[2],b:x[3]??x[2]}:{p:x[1],a:v.a,b:v.b}};
const NEW={
vpcs:{t:'Criar VPC',f:v=>[{k:'mode',l:'Recursos a criar',t:'sel',o:[['only','Somente a VPC'],['more','VPC e mais (subnets, rotas e NAT)']]},{k:'name',l:v.mode==='more'?'Prefixo dos nomes':'Nome (tag Name)'},{k:'cidr',l:'Bloco CIDR IPv4',d:'10.0.0.0/16',h:'De /16 a /28. Evite sobrepor redes que você vá conectar no futuro.'},...(v.mode==='more'?[{k:'azs',l:'Número de AZs',t:'sel',o:same(['1','2','3']),d:'2'},{k:'pub',l:'Subnets públicas, uma por AZ',t:'chk',d:true},{k:'priv',l:'Subnets privadas, uma por AZ',t:'chk',d:true},{k:'nat',l:'NAT gateways',t:'sel',o:[['none','Nenhum'],['one','Em 1 AZ'],['az','Um por AZ']],h:'Cobrado por hora na AWS real.'},{k:'s3',l:'Gateway endpoint do S3',t:'chk',d:true}]:[])],go:v=>v.mode==='more'?A.more(v):A.vpc(v)},
subnets:{t:'Criar subnet',i:'A AWS reserva 5 IPs em cada subnet: os 4 primeiros e o último.',f:v=>[fVpc,fName,{k:'az',l:'Zona de disponibilidade',t:'sel',o:same(AZS)},{k:'cidr',l:'Bloco CIDR IPv4',h:`Dentro de ${e(by('vpcs',v.vpc)?.cidr||'…')}. Em uso: ${inV('subnets',v.vpc).map(s=>s.cidr).join(', ')||'nenhum'}.`},{k:'auto',l:'Atribuir IP público automaticamente às instâncias',t:'chk'}],go:A.subnet},
rts:{t:'Criar route table',f:[fName,fVpc],go:A.rt},
igws:{t:'Criar internet gateway',i:'Depois de criar, anexe-o a uma VPC.',f:[fName],go:A.igw},
nats:{t:'Criar NAT gateway',i:'Um Elastic IP é alocado junto. O tipo simulado é o público e zonal.',f:[fName,{k:'subnet',l:'Subnet',t:'sel',o:()=>snO(),h:'Pense bem: em que tipo de subnet ele deve ficar?'}],go:A.nat},
vpces:{t:'Criar gateway endpoint',i:'Endpoints do tipo gateway existem para S3 e DynamoDB e não têm custo por hora. Os demais serviços usam endpoints de interface (PrivateLink), não simulados aqui.',f:v=>[fName,{k:'svc',l:'Serviço',t:'sel',o:[['s3','com.amazonaws.us-east-1.s3'],['dynamodb','com.amazonaws.us-east-1.dynamodb']]},fVpc,{k:'rts',l:'Route tables',t:'multi',o:()=>rtO(v.vpc)}],go:v=>A.vpce({...v,rts:v.rts.filter(r=>by('rts',r)?.vpc===v.vpc)})},
sgs:{t:'Criar security group',i:'Nasce sem regras de entrada e com toda a saída liberada.',f:[{k:'name',l:'Nome'},{k:'desc',l:'Descrição',h:'Não pode ser alterada depois.'},fVpc],go:A.sg},
nacls:{t:'Criar network ACL',i:'Uma NACL personalizada nega tudo até você criar regras, nos dois sentidos.',f:[fName,fVpc],go:A.nacl},
instances:{t:'Executar instância',f:v=>[fName,{k:'type',l:'Tipo',t:'sel',o:same(Object.keys(PRICE)),h:'A AMI simulada é a Amazon Linux 2023.'},{k:'subnet',l:'Subnet',t:'sel',o:()=>snO(),d:()=>S.subnets.at(-1)?.id},{k:'pub',l:'IP público',t:'sel',o:[['auto','Usar a configuração da subnet'],['yes','Habilitar'],['no','Desabilitar']]},{k:'sgs',l:'Security groups',t:'multi',o:()=>sgO(by('subnets',v.subnet)?.vpc),h:'Sem seleção, usa o security group padrão da VPC.'},{k:'role',l:'Role (instance profile)',t:'sel',o:roO},{k:'listen',l:'Portas em que a aplicação escuta',d:'22, 80',h:'Só do simulador: representa os processos rodando na máquina. Para um banco, use 5432.'}],go:v=>A.instance({...v,sgs:v.sgs.filter(g=>by('sgs',g)?.vpc===by('subnets',v.subnet)?.vpc)})},
buckets:{t:'Criar bucket',f:[{k:'name',l:'Nome do bucket',h:'Único no mundo todo, em minúsculas.'},{k:'bpa',l:'Bloquear todo o acesso público (recomendado)',t:'chk',d:true},{k:'ver',l:'Ativar versionamento',t:'chk'},{k:'enc',l:'Criptografia padrão',t:'sel',o:[['AES256','SSE-S3 (chaves gerenciadas pelo S3)'],['aws:kms','SSE-KMS']]}],go:A.bucket},
iam:{t:'Criar identidade',f:v=>[{k:'kind',l:'Tipo',t:'sel',o:[['role','Role'],['user','Usuário']],h:'Prefira roles: elas usam credenciais temporárias.'},{k:'name',l:'Nome'},...(v.kind==='user'?[]:[{k:'trust',l:'Quem pode assumir (trust policy)',t:'sel',o:[['ec2.amazonaws.com','EC2'],['lambda.amazonaws.com','Lambda'],['pods.eks.amazonaws.com','EKS Pod Identity']]}]),{k:'managed',l:'Políticas gerenciadas pela AWS',t:'multi',o:same(Object.keys(MANAGED))}],go:A.iam}};

/* listas */
const L={
vpcs:['VPCs','Redes isoladas. Cada uma nasce com route table principal, NACL e security group padrão.',['Nome','ID','CIDR','Subnets','Padrão'],v=>[lk(v.id),`<code>${v.id}</code>`,v.cidr,inV('subnets',v.id).length,v.def?'Sim':'Não']],
subnets:['Subnets','Uma subnet vive em uma única AZ. O que a torna pública é a rota, não o nome.',['Nome','CIDR','AZ','VPC','Acesso','IPs livres'],s=>[lk(s.id),s.cidr,s.az,lk(s.vpc),isPub(s)?'Pública':'Privada',num(freeIps(s))]],
rts:['Route tables','Decidem para onde vai o tráfego de cada subnet. A rota mais específica vence.',['Nome','VPC','Principal','Associações','Rotas'],r=>[lk(r.id),lk(r.vpc),r.main?'Sim':'Não',r.subs.length,r.routes.length+1]],
igws:['Internet gateways','Ligam a VPC à internet. No máximo um por VPC.',['Nome','ID','VPC'],g=>[lk(g.id),`<code>${g.id}</code>`,g.vpc?lk(g.vpc):st(0,'Desanexado')]],
nats:['NAT gateways','Dão saída à internet para subnets privadas.',['Nome','Subnet','AZ','IP público'],n=>[lk(n.id),lk(n.subnet),by('subnets',n.subnet).az,n.ip]],
vpces:['Endpoints','Acesso privado a serviços da AWS, sem internet gateway nem NAT.',['Nome','Serviço','VPC','Route tables'],x=>[lk(x.id),e(x.svc),lk(x.vpc),x.rts.length]],
sgs:['Security groups','Firewall stateful na interface da instância. Só tem regras de permissão.',['Nome','ID','VPC','Entrada','Saída'],g=>[lk(g.id),`<code>${g.id}</code>`,lk(g.vpc),g.rules.filter(r=>r.dir==='in').length,g.rules.filter(r=>r.dir==='out').length]],
nacls:['Network ACLs','Firewall stateless na borda da subnet. Tem allow e deny, em ordem numérica.',['Nome','VPC','Padrão','Subnets'],n=>[lk(n.id),lk(n.vpc),n.def?'Sim':'Não',n.subs.length]],
instances:['Instâncias EC2','Máquinas virtuais simuladas, usadas para testar a sua rede.',['Nome','Estado','Tipo','Subnet','IP privado','IP público'],i=>[lk(i.id),st(i.state==='running',i.state),i.type,lk(i.subnet),i.priv,i.pub||'–']],
buckets:['Buckets S3','Armazenamento de objetos. O nome é global, mas os dados ficam na região.',['Nome','Versionamento','Acesso público','Objetos','Criado em'],b=>[lk(b.id),b.ver||'Desativado',b.bpa.every(Boolean)?st(1,'Bloqueado'):pubPol(b)&&!b.bpa[3]?st(0,'Público'):'Pode ser público',b.obj.filter(o=>!o.vs[0].del).length,when(b.at)]],
iam:['Roles e usuários','Quem pode fazer o quê. Tudo é negado até uma política permitir.',['Nome','Tipo','Confiança','Políticas'],x=>[lk(x.id),x.kind==='role'?'Role':'Usuário',e(x.trust)||'–',x.managed.length+x.inline.length]]};
const MENU=[['VPC',['vpcs','subnets','rts','igws','nats','vpces','sgs','nacls']],['EC2',['instances']],['S3',['buckets']],['IAM',['iam']],['Ferramentas',[['reach','Testar rede'],['sim','Testar IAM'],['export','Exportar solução'],['tf','Ver em Terraform'],['cli','Histórico em CLI'],['data','Backup e reinício']]]];
const listPage=c=>`<div class="bar"><h1>${L[c][0]}</h1><a class="btn p" href="#new-${c}">${NEW[c].t}</a></div><p class="mut">${L[c][1]}</p>${S[c].length?`<input class="flt" id="flt" type="search" placeholder="Filtrar" aria-label="Filtrar">`:''}${tbl(L[c][2],S[c].map(L[c][3]),'Nada por aqui ainda. Crie o primeiro.')}`;

/* mapa de recursos */
function map(v){
 const sn=inV('subnets',v.id),rt=inV('rts',v.id),g=S.igws.filter(x=>x.vpc===v.id),na=S.nats.filter(n=>by('subnets',n.subnet).vpc===v.id),ve=inV('vpces',v.id);
 const nd=(x,t,c='')=>{const n=nm(x);return`<a class="nd ${c}" href="#${x.id}" data-n="${x.id}"><b>${e(n.length>28?n.slice(0,26)+'…':n)}</b>${t}</a>`};
 return`<div class="scroll"><div class="map" data-v="${v.id}"><svg aria-hidden="true"></svg><div><h4>VPC</h4>${nd(v,v.cidr)}</div><div><h4>Subnets (${sn.length})</h4>${AZS.map(z=>{const l=sn.filter(s=>s.az===z);return l.length?`<h5>${z}</h5>${l.map(s=>nd(s,`${s.cidr}, ${isPub(s)?'pública':'privada'}`,isPub(s)?'pub':'')).join('')}`:''}).join('')||'<p class="mut">Nenhuma</p>'}</div><div><h4>Route tables (${rt.length})</h4>${rt.map(r=>nd(r,(r.main?'principal, ':'')+(r.routes.length+1)+' rota'+(r.routes.length?'s':''),r.routes.some(o=>!alive(o.tgt))?'x':'')).join('')}</div><div><h4>Conexões (${g.length+na.length+ve.length})</h4>${g.map(x=>nd(x,'internet gateway')).join('')+na.map(x=>nd(x,'NAT gateway')).join('')+ve.map(x=>nd(x,'endpoint '+e(x.svc))).join('')||'<p class="mut">Nenhuma</p>'}</div></div></div>`;
}
function wires(){for(const m of document.querySelectorAll('.map')){
 const v=m.dataset.v,box=m.getBoundingClientRect(),at=id=>m.querySelector(`[data-n="${id}"]`)?.getBoundingClientRect(),l=[];
 for(const s of inV('subnets',v))l.push([v,s.id],[s.id,rtOf(s).id]);
 for(const r of inV('rts',v)){for(const o of r.routes)l.push([r.id,o.tgt]);for(const x of S.vpces)if(x.rts.includes(r.id))l.push([r.id,x.id])}
 m.querySelector('svg').innerHTML=l.map(([a,b])=>{const p=at(a),n=at(b);if(!p||!n)return'';const x=p.right-box.left,y=p.top+p.height/2-box.top,X=n.left-box.left,Y=n.top+n.height/2-box.top,k=(X-x)/2;return`<path data-l="${a} ${b}" d="M${x} ${y}C${x+k} ${y} ${X-k} ${Y} ${X} ${Y}"/>`}).join('');
}}
document.addEventListener('pointerover',ev=>{const n=ev.target.closest?.('.nd')?.dataset.n;document.querySelectorAll('.map path').forEach(p=>p.classList.toggle('h',!!n&&p.dataset.l.includes(n)))});

/* páginas de detalhe */
const head=(c,r,x='')=>`<p><a href="#${c}">${L[c][0]}</a></p><div class="bar"><h1>${e(nm(r))}</h1>${x}${['buckets','iam','sgs'].includes(c)?'':btn('ren|'+r.id,'Renomear')}${btn('del|'+r.id,c==='instances'?'Encerrar':'Apagar')}</div>`;
const sec=(t,b,a='')=>`<div class="bar" style="margin-top:28px"><h2>${t}</h2>${a}</div>${b}`;
const cd=x=>`<code>${e(x)}</code>`,yn=x=>x?'Sim':'Não',links=l=>l.map(lk).join(', ');
const D={
vpcs:v=>head('vpcs',v,btn('dns|'+v.id,v.dnsHost?'Desligar DNS hostnames':'Ligar DNS hostnames'))+kv({ID:cd(v.id),CIDR:v.cidr,'IPs no bloco':num(cidr(v.cidr).size),'DNS hostnames':v.dnsHost?'Ativo':'Inativo'})+sec('Mapa de recursos',map(v)),
subnets:s=>head('subnets',s,btn('auto|'+s.id,s.auto?'Desligar IP público automático':'Ligar IP público automático'))+kv({ID:cd(s.id),CIDR:s.cidr,AZ:s.az,VPC:lk(s.vpc),Acesso:isPub(s)?'Pública':'Privada','IPs livres':num(freeIps(s)),'IP público automático':yn(s.auto),'Route table':lk(rtOf(s).id),'Network ACL':lk(naclOf(s).id)})+sec('Instâncias',tbl(L.instances[2],S.instances.filter(i=>i.subnet===s.id).map(L.instances[3]))),
rts:r=>head('rts',r)+kv({ID:cd(r.id),VPC:lk(r.vpc),Principal:r.main?'Sim. Vale para subnets sem associação explícita.':'Não'})
 +sec('Rotas',tbl(['Destino','Alvo','Status',''],[[by('vpcs',r.vpc).cidr,'local',st(1,'Active'),''],...S.vpces.filter(x=>x.rts.includes(r.id)).map(x=>[`prefix list do ${e(x.svc)}`,lk(x.id),st(1,'Active'),'']),...r.routes.map(o=>[o.dst,find(o.tgt)?lk(o.tgt):cd(o.tgt),alive(o.tgt)?st(1,'Active'):st(0,'Blackhole'),btn(`unroute|${r.id}|${o.dst}`,'Remover','l')])]),btn('route|'+r.id,'Adicionar rota','p'))
 +sec('Subnets associadas',tbl(['Subnet','CIDR','AZ'],r.subs.map(x=>by('subnets',x)).map(s=>[lk(s.id),s.cidr,s.az]),r.main?'Nenhuma explícita. As subnets sem associação usam esta tabela.':'Nenhuma.'),btn('rtsubs|'+r.id,'Editar associações')),
igws:g=>head('igws',g,g.vpc?btn('detach|'+g.id,'Desanexar da VPC'):btn('attach|'+g.id,'Anexar a uma VPC','p'))+kv({ID:cd(g.id),Estado:st(g.vpc,g.vpc?'Attached':'Detached'),VPC:lk(g.vpc)}),
nats:n=>head('nats',n)+kv({ID:cd(n.id),Subnet:lk(n.subnet),'Elastic IP':n.ip,'IP privado':n.priv,Tipo:'Público'})+(isPub(by('subnets',n.subnet))||S.lab==='inc-nat'?'':'<div class="err"><b>Este NAT não alcança a internet</b><br>A subnet dele não tem rota para um internet gateway.</div>'),
vpces:x=>head('vpces',x,btn('vpcerts|'+x.id,'Editar route tables'))+kv({ID:cd(x.id),Serviço:`com.amazonaws.${REG}.${e(x.svc)}`,Tipo:'Gateway',VPC:lk(x.vpc),'Route tables':links(x.rts)||'Nenhuma'}),
sgs:g=>head('sgs',g)+kv({ID:cd(g.id),Descrição:e(g.desc),VPC:lk(g.vpc),'Em uso por':links(S.instances.filter(i=>i.sgs.includes(g.id)).map(i=>i.id))||'Nada'})
 +['in','out'].map(d=>sec(d==='in'?'Regras de entrada (inbound)':'Regras de saída (outbound)',tbl(['Protocolo','Portas',d==='in'?'Origem':'Destino',''],g.rules.filter(r=>r.dir===d).map(r=>[pl[r.p],pr(r),/^sg-/.test(r.src)?lk(r.src):r.src,btn(`unsg|${g.id}|${r.id}`,'Remover','l')]),'Nenhuma regra: tudo é negado.'),btn(`sgrule|${g.id}|${d}`,'Adicionar regra','p'))).join(''),
nacls:n=>head('nacls',n,btn('naclsubs|'+n.id,'Editar subnets'))+kv({ID:cd(n.id),VPC:lk(n.vpc),Subnets:links(n.subs)||'Nenhuma'})
 +['in','out'].map(d=>sec(d==='in'?'Regras de entrada':'Regras de saída',tbl(['Nº','Protocolo','Portas',d==='in'?'Origem':'Destino','Ação',''],[...n.rules.filter(r=>r.dir===d).sort((a,b)=>a.n-b.n).map(r=>[r.n,pl[r.p],pr(r),r.cidr,st(r.allow,r.allow?'Allow':'Deny'),btn(`unnacl|${n.id}|${d}|${r.n}`,'Remover','l')]),['*','Todos','Todas','0.0.0.0/0',st(0,'Deny'),'']]),btn(`naclrule|${n.id}|${d}`,'Adicionar regra','p'))).join(''),
instances:i=>head('instances',i,(i.state==='running'?btn('power|'+i.id+'|stop','Parar'):btn('power|'+i.id+'|start','Iniciar'))+btn('instmod|'+i.id,'Editar'))+kv({ID:cd(i.id),Estado:st(i.state==='running',i.state),Tipo:i.type,VPC:lk(vpcOf(i)),Subnet:lk(i.subnet),'IP privado':i.priv,'IP público':(i.pub||'–')+(i.wantPub?'<br><small class="mut">Muda ao parar e iniciar</small>':''),'Security groups':links(i.sgs),Role:lk(i.role),'Portas em escuta':i.listen.join(', ')||'Nenhuma'})+`<div class="bar">${btn('test|internet|'+i.id,'Testar da internet até aqui','p')}${btn('test|'+i.id+'|internet','Testar daqui até a internet')}</div>`,
iam:x=>head('iam',x)+kv({ARN:cd(`arn:aws:iam::${ACCT}:${x.kind}/${x.name}`),Tipo:x.kind==='role'?'Role':'Usuário',...(x.trust?{'Confia em':e(x.trust)}:{})})+sec('Políticas gerenciadas',tbl(['Nome'],x.managed.map(m=>[e(m)]),'Nenhuma.'),btn('managed|'+x.id,'Editar'))
 +sec('Políticas inline',x.inline.map((p,i)=>`<div class="bar"><h3 style="margin:0 auto 0 0">${e(p.name)}</h3>${btn(`inline|${x.id}|${i}`,'Editar','l')}${btn(`uninline|${x.id}|${i}`,'Remover','l')}</div><pre>${e(p.doc)}</pre>`).join('')||'<div class="empty">Nenhuma.</div>',btn('inline|'+x.id,'Criar política inline','p')),
buckets:b=>head('buckets',b)+kv({ARN:cd('arn:aws:s3:::'+b.name),Região:REG,Criptografia:b.enc==='AES256'?'SSE-S3':'SSE-KMS',Acesso:pubPol(b)&&!b.bpa[3]?st(0,'Público'):'Não público'})
 +sec('Objetos',tbl(['Chave','Tamanho','Classe','Versões','Modificado',''],b.obj.map((o,i)=>{const v=o.vs[0];return[e(o.key),v.del?st(0,'Delete marker'):size(v.size),v.cls||'–',o.vs.length,when(v.at),btn(`vers|${b.id}|${i}`,'Versões','l')+(v.del?'':btn(`rmobj|${b.id}|${i}`,'Apagar','l'))]}),'Bucket vazio.'),btn('putobj|'+b.id,'Criar objeto de texto')+`<label class="btn p" style="margin:0;color:var(--onb)" for="up">Fazer upload</label><input id="up" type="file" multiple data-b="${b.id}" style="position:absolute;opacity:0;width:1px;height:1px;min-height:0;padding:0">`+(b.obj.length?btn('empty|'+b.id,'Esvaziar'):''))
 +sec('Versionamento',`<p>${b.ver?`${b.ver==='Enabled'?'Ativo':'Suspenso'}. Depois de ativado, só pode ser suspenso, nunca desligado.`:'Desativado. Apagar ou sobrescrever um objeto é definitivo.'}</p>`,btn(`ver|${b.id}|${b.ver==='Enabled'?'Suspended':'Enabled'}`,b.ver==='Enabled'?'Suspender':'Ativar'))
 +sec('Block Public Access',tbl(['Configuração','Estado'],['BlockPublicAcls','IgnorePublicAcls','BlockPublicPolicy','RestrictPublicBuckets'].map((k,i)=>[k,b.bpa[i]?st(1,'Ligado'):st(0,'Desligado')])),btn('bpa|'+b.id,'Editar'))
 +sec('Bucket policy',b.policy?`<pre>${e(b.policy)}</pre>`:'<div class="empty">Nenhuma política.</div>',btn('policy|'+b.id,'Editar'))
 +sec('Lifecycle',tbl(['Regra','Prefixo','Transição','Expiração','Versões antigas',''],b.life.map((l,i)=>[e(l.name),e(l.prefix)||'Todos',l.days?`${l.days} dias, ${e(l.cls)}`:'–',l.exp?l.exp+' dias':'–',l.nc?`apagar após ${l.nc} dias`:'–',btn(`unlife|${b.id}|${i}`,'Remover','l')]),'Nenhuma regra.'),btn('life|'+b.id,'Criar regra'))
 +sec('Site estático',b.web?`<p>Ativo, com índice ${cd(b.web.ix)}. Endereço que teria: ${cd(`http://${b.name}.s3-website-${REG}.amazonaws.com`)}</p>`:'<p>Desativado.</p>',btn('web|'+b.id,'Editar'))};

/* ferramentas */
const sel=(p,k,l,o,v)=>`<div><label for="${p}-${k}">${l}</label><select id="${p}-${k}">${o.map(([a,t])=>`<option value="${e(a)}" ${a===v?'selected':''}>${e(t)}</option>`).join('')}</select></div>`,inp=(p,k,l,v)=>`<div><label for="${p}-${k}">${l}</label><input id="${p}-${k}" value="${e(v)}" autocomplete="off"></div>`;
const PG={
home(){
 const v=by('vpcs',S.home)||S.vpcs.at(-1),n=LABS.filter(l=>S.done[l.id]).length;
 return`<div class="bar"><h1>Visão geral da conta</h1><a class="btn" href="#new-buckets">Criar bucket</a><a class="btn p" href="#new-vpcs">Criar VPC</a></div>${v?`<div class="bar" style="margin-top:18px"><h2>Mapa da VPC</h2><select id="homev" aria-label="VPC no mapa" style="width:auto;max-width:100%">${vpcO().map(([a,t])=>`<option value="${a}" ${a===v.id?'selected':''}>${e(t)}</option>`).join('')}</select></div>${map(v)}`:'<div class="empty">Você não tem nenhuma VPC.</div>'}
 <div class="two"><div><h2>Recursos</h2>${tbl(['Recurso','Total'],Object.keys(L).map(c=>[`<a href="#${c}">${L[c][0]}</a>`,S[c].length]))}</div><div><h2>Laboratórios: ${n} de ${LABS.length} concluídos</h2><ul class="ck">${LABS.map(l=>`<li class="${S.done[l.id]?'y':''}">${e(l.t)}</li>`).join('')}</ul><a class="btn p" href="#labs">Escolher um laboratório</a><h2>Custo se fosse real</h2><p>Cerca de <b>US$ ${cost().toFixed(2).replace('.',',')}</b> por mês, ligado direto. ${S.nats.length?'NAT gateway cobra por hora mesmo sem uso, mais o tráfego.':'VPCs, subnets e route tables não têm custo.'} <span class="mut">Conta só instâncias, NAT e IPv4 públicos, com preços aproximados de us-east-1.</span></p></div></div>`;
},
labs:()=>`<h1>Laboratórios</h1><p class="mut">Comece um e use o console: os passos ficam no topo da página e são conferidos sozinhos a cada mudança.</p>${['Construir','Diagnosticar'].map(g=>`<h2>${g}</h2><div class="labs">${LABS.filter(l=>l.g===g).map(l=>`<div><b>${e(l.t)}${S.done[l.id]?' <span class="ok">(concluído)</span>':''}</b><p class="mut">${e(l.d)}</p>${btn('lab|'+l.id,S.lab===l.id?'Continuar':S.done[l.id]?'Refazer':'Começar',S.lab===l.id?'':'p')}</div>`).join('')}</div>`).join('')}`,
reach(){
 const I=S.instances.map(i=>[i.id,`${nm(i)} (${i.priv})`]),so=[['internet','Internet'],...I];if(!so.some(x=>x[0]===T.src))T.src='internet';
 const d=T.src==='internet'?I:[...I.filter(i=>i[0]!==T.src),['internet','Internet'],...S.buckets.map(b=>[b.id,'S3: '+b.name])];if(!d.some(x=>x[0]===T.dst))T.dst=d[0]?.[0]||'';
 const s3=/^bkt/.test(T.dst),h=`<h1>Testar rede</h1><p class="mut">Segue o pacote salto a salto e para na primeira barreira, no espírito do Reachability Analyzer.</p>`;
 if(!d.length)return h+`<div class="empty">Suba uma instância para ter o que testar.<br><br><a class="btn p" href="#new-instances">Executar instância</a></div>`;
 const o=T.out,r=!o?'':o.err?errBox(o.err):`<div class="verd ${o.ok?'y':'n'}">${o.ok?'Alcançável':'Bloqueado em: '+e(o.st.at(-1).t)}</div><ol class="hops">${o.st.map(h=>`<li class="${h.ok?'':'n'}"><b>${e(h.t)}</b><br>${e(h.d)}</li>`).join('')}</ol>`;
 return h+`<div class="two">${sel('t','src','Origem',so,T.src)+sel('t','dst','Destino',d,T.dst)}${s3?'':sel('t','p','Protocolo',[['tcp','TCP'],['udp','UDP'],['icmp','ICMP (ping)']],T.p)+(T.p==='icmp'?'':inp('t','port','Porta',T.port))}${T.src==='internet'?inp('t','ip','IP do cliente na internet',T.ip):''}</div><div class="bar" style="margin-top:20px">${btn('trace','Testar caminho','p')}</div>${r}`;
},
sim(){
 const w=[['anon','Anônimo (sem credenciais)'],...S.iam.map(x=>[x.id,`${x.kind==='role'?'Role':'Usuário'}: ${x.name}`])];if(!w.some(x=>x[0]===P.who))P.who='anon';if(!by('buckets',P.b))P.b=S.buckets.at(-1)?.id||'';
 const h=`<h1>Testar IAM</h1><p class="mut">Avalia políticas de identidade, bucket policy e Block Public Access. Um Deny explícito vence, depois vem o Allow, e o resto é negado.</p>`;
 if(!S.buckets.length)return h+`<div class="empty">Crie um bucket para testar permissões sobre ele.<br><br><a class="btn p" href="#new-buckets">Criar bucket</a></div>`;
 const o=P.out;return h+`<div class="two">${sel('p','who','Quem chama',w,P.who)+sel('p','act','Ação',same(['s3:GetObject','s3:PutObject','s3:DeleteObject','s3:ListBucket','s3:GetBucketPolicy','s3:PutBucketPolicy','s3:DeleteBucket']),P.act)+sel('p','b','Bucket',S.buckets.map(b=>[b.id,b.name]),P.b)}${OBJ.test(P.act)?inp('p','key','Chave do objeto',P.key):''}</div><label class="ck"><input id="p-tls" type="checkbox" ${P.tls?'checked':''}>Requisição por HTTPS (aws:SecureTransport)</label><div class="bar" style="margin-top:16px">${btn('sim','Avaliar','p')}</div>${o?`<div class="verd ${o.ok?'y':'n'}">${o.ok?'Permitido':'AccessDenied'}</div><p>${e(o.why)}</p>${o.notes.map(n=>`<p class="mut">${e(n)}</p>`).join('')}<p class="mut">Recurso avaliado: ${cd(o.res)}</p>`:''}`;
},
export(){
 if(!LABS.some(l=>l.id===X.lab)){X.lab=S.lab||LABS.filter(l=>S.done[l.id]).sort((a,b)=>S.done[b.id]-S.done[a.id])[0]?.id||LABS[0].id;X.pick=null}
 X.pick=X.pick?X.pick.filter(find):exportPick(X.lab);
 const g=(t,c,f)=>S[c].length?`<div><div class="lb">${t}</div>${S[c].map(r=>`<label class="ck"><input type="checkbox" name="x-pick" id="x-${r.id}" value="${r.id}" ${X.pick.includes(r.id)?'checked':''}>${e(f(r))}</label>`).join('')}</div>`:'';
 return`<div class="bar"><h1>Exportar solução</h1>${btn('copy|expo','Copiar texto','p')}</div><p class="mut">Monta um texto com o desafio, o contexto do simulador e a sua configuração em JSON, para colar em um assistente de IA e tirar dúvidas. O texto é gerado aqui no navegador e não é enviado a lugar nenhum.</p>
 <label for="x-lab">Laboratório</label><select id="x-lab">${LABS.map(l=>`<option value="${l.id}" ${l.id===X.lab?'selected':''}>${e(l.t)}${S.done[l.id]?' (concluído)':''}</option>`).join('')}</select>
 <label for="x-ask">Sua pergunta (opcional)</label><div class="hp">Vazio, o texto pede uma revisão geral da solução.</div><textarea id="x-ask" style="min-height:90px" placeholder="Por que a minha subnet só ficou pública depois da associação?">\n${e(X.ask)}</textarea>
 <h2>Recursos incluídos</h2><p class="mut">Já vêm marcados os mais prováveis para este laboratório. Uma VPC leva junto tudo o que está dentro dela. Ajuste se precisar.</p><div class="two">${g('VPCs','vpcs',v=>`${nm(v)}${v.def?' (padrão)':''}, ${v.cidr}`)+g('Buckets','buckets',nm)+g('Roles e usuários','iam',nm)||'<p>Nenhum recurso para exportar.</p>'}</div>
 <div class="bar" style="margin-top:28px"><h2>Texto gerado</h2>${btn('copy|expo','Copiar texto')}</div><textarea id="expo" readonly aria-label="Texto gerado" spellcheck="false" style="min-height:420px">\n${e(exportText(X.lab,X.pick,X.ask))}</textarea>`;
},
tf:()=>`<div class="bar"><h1>Ver em Terraform</h1>${btn('copy|tf','Copiar','p')}</div><p class="mut">O código equivalente ao que você montou. Tente escrever o seu antes de olhar. Os recursos padrão da conta e os objetos dos buckets ficam de fora.</p><pre id="tf">${e(terraform())}</pre>`,
cli:()=>`<div class="bar"><h1>Histórico em CLI</h1>${S.log.length?btn('copy|cli','Copiar','p'):''}</div><p class="mut">O comando aproximado de cada ação que você fez, do mais recente ao mais antigo.</p>${S.log.length?`<pre id="cli">${e(S.log.map(l=>`# ${when(l.at)}\n${l.c}`).join('\n\n'))}</pre>`:'<div class="empty">Nenhuma ação ainda.</div>'}`,
data:()=>`<h1>Backup e reinício</h1><p>Tudo fica salvo só neste navegador. Para levar a outro computador, copie o texto abaixo e cole lá.</p><textarea id="dump" aria-label="Backup em JSON" spellcheck="false">${e(JSON.stringify(S))}</textarea><div class="bar" style="margin-top:12px">${btn('copy|dump','Copiar','p')+btn('load','Restaurar o texto colado')+btn('reset','Recomeçar com a conta vazia')}</div><div id="derr"></div>`};

/* ações dos botões */
const closeDlg=()=>{F=null;if(dlg.open)dlg.close()};
const act=(fn,m)=>{const x=run(fn,m);if(x.err){F=null;dlg.innerHTML=errBox(x.err)+`<div class="bar">${btn('cancel','Fechar','p')}</div>`;if(!dlg.open)dlg.showModal()}else render()};
const res=id=>find(id)[1],ob=(b,i)=>by('buckets',b).obj[i];
const H={
undo(){if(!past.length)return toast('Nada para desfazer.');S=JSON.parse(past.pop());T.out=P.out=null;try{localStorage.setItem(KEY,JSON.stringify(S))}catch{}closeDlg();toast('Desfeito.');render()},
cancel(){const page=F&&!F.d;closeDlg();if(page)go(location.hash.replace('#new-',''))},
del(id){const[c,r]=find(id),x=c==='vpcs'?` Também serão apagados: ${inV('subnets',id).length} subnets, ${inV('rts',id).length} route tables, NACLs, security groups, endpoints e o internet gateway da VPC.`:'',w=c==='instances'?'Encerrar':'Apagar';open({t:`${w} ${nm(r)}?`,i:'Digite delete para confirmar.'+x,ok:w,done:'Apagado.',back:c,f:fConf,go(v){guard(v);A.del(c,id)}})},
ren(id){open({t:'Renomear',f:[{k:'name',l:'Nome (tag Name)'}],go(v){const n=v.name.trim();res(id).name=n;cli(`ec2 create-tags --resources ${id} --tags ${q('Key=Name,Value='+n)}`)}},{name:res(id).name})},
dns(id){act(()=>{const v=res(id);v.dnsHost=!v.dnsHost;cli(`ec2 modify-vpc-attribute --vpc-id ${id} --${v.dnsHost?'':'no-'}enable-dns-hostnames`)})},
auto(id){act(()=>{const s=res(id);s.auto=!s.auto;cli(`ec2 modify-subnet-attribute --subnet-id ${id} --${s.auto?'':'no-'}map-public-ip-on-launch`)})},
route(id){const v=res(id).vpc;open({t:'Adicionar rota',f:[{k:'dst',l:'Destino (CIDR)',d:'0.0.0.0/0'},{k:'tgt',l:'Alvo',t:'sel',o:()=>[['','Escolha…'],...S.igws.map(g=>[g.id,'Internet gateway: '+nm(g)+(g.vpc===v?'':g.vpc?' (outra VPC)':' (desanexado)')]),...S.nats.filter(n=>by('subnets',n.subnet).vpc===v).map(n=>[n.id,'NAT gateway: '+nm(n)])]}],go:x=>A.route(id,x.dst,x.tgt)})},
unroute(id,d){act(()=>A.unroute(id,d))},
rtsubs(id){const r=res(id);open({t:'Subnets associadas',i:'Cada subnet usa uma única route table. Marcar aqui tira a subnet da tabela anterior.',f:[{k:'s',l:'Subnets',t:'multi',o:()=>snO(r.vpc)}],go:v=>A.rtSubs(id,v.s)},{s:r.subs})},
attach(id){open({t:'Anexar a uma VPC',ok:'Anexar',f:[fVpc],go:v=>A.attach(id,v.vpc)})},
detach(id){act(()=>A.detach(id))},
vpcerts(id){const x=res(id);open({t:'Route tables do endpoint',f:[{k:'r',l:'Route tables',t:'multi',o:()=>rtO(x.vpc)}],go:v=>A.vpceRts(id,v.r)},{r:x.rts})},
sgrule(id,dir){const g=res(id);open({t:dir==='in'?'Adicionar regra de entrada':'Adicionar regra de saída',f:v=>[fPre,...fPorts(v),{k:'st',l:dir==='in'?'Origem':'Destino',t:'sel',o:[['any','Qualquer lugar (0.0.0.0/0)'],['cidr','CIDR'],['sg','Security group']],d:'cidr'},...(v.st==='sg'?[{k:'sg',l:'Security group',t:'sel',o:()=>sgO(g.vpc)}]:v.st==='any'?[]:[{k:'cidr',l:'CIDR',h:'Para um único IP, use /32.'}])],go:v=>A.sgRule(id,{dir,...pre(v),src:v.st==='any'?'0.0.0.0/0':v.st==='sg'?v.sg:v.cidr})})},
unsg(g,r){act(()=>A.unSg(g,r))},
naclrule(id,dir){open({t:dir==='in'?'Adicionar regra de entrada':'Adicionar regra de saída',i:'A regra de menor número que casar decide. Lembre das portas efêmeras no sentido da resposta.',f:v=>[{k:'n',l:'Número',t:'number',d:'100'},fPre,...fPorts(v),{k:'cidr',l:dir==='in'?'Origem (CIDR)':'Destino (CIDR)',d:'0.0.0.0/0'},{k:'al',l:'Ação',t:'sel',o:[['1','Allow'],['0','Deny']]}],go:v=>A.naclRule(id,{n:v.n,dir,...pre(v),cidr:v.cidr,allow:v.al==='1'})})},
unnacl(id,d,n){act(()=>A.unNacl(id,d,n))},
naclsubs(id){const n=res(id);open({t:'Subnets da NACL',f:[{k:'s',l:'Subnets',t:'multi',o:()=>snO(n.vpc)}],go:v=>A.naclSubs(id,v.s)},{s:n.subs})},
power(id,o){act(()=>A.power(id,o))},
instmod(id){const i=res(id);open({t:'Editar instância',f:[{k:'sgs',l:'Security groups',t:'multi',o:()=>sgO(vpcOf(i))},{k:'role',l:'Role (instance profile)',t:'sel',o:roO},{k:'listen',l:'Portas em que a aplicação escuta'}],go:v=>A.instMod(id,v)},{sgs:i.sgs,role:i.role,listen:i.listen.join(', ')})},
test(a,b){T.src=a;T.dst=b;T.p='tcp';T.port=a==='internet'?String(res(b).listen.find(p=>p!==22)||80):'443';calc();go('reach')},
trace(){calc();render()},
sim(){P.out=evalIam(P.who,P.act,by('buckets',P.b),P.key,{tls:P.tls});render()},
putobj(id){open({t:'Criar objeto de texto',ok:'Criar',f:[{k:'key',l:'Chave',d:'index.html',h:'Pastas não existem no S3: "logs/a.txt" é só uma chave com prefixo.'},{k:'cls',l:'Classe de armazenamento',t:'sel',o:same(['STANDARD','INTELLIGENT_TIERING','STANDARD_IA','ONEZONE_IA','GLACIER_IR','GLACIER','DEEP_ARCHIVE'])},{k:'text',l:'Conteúdo',t:'area',d:'<h1>Olá, S3</h1>'}],go(v){if(v.text.length>20000)fail('EntityTooLarge','O simulador aceita até 20 mil caracteres.');A.put(id,v.key,new Blob([v.text]).size,v.text,v.cls)}})},
rmobj(b,i){act(()=>A.rmObj(b,ob(b,i).key),by('buckets',b).ver?'Delete marker criado.':'Objeto apagado de vez.')},
vers(b,i){const o=ob(b,i);F=null;dlg.innerHTML=`<h2 style="margin-top:0">Versões de ${e(o.key)}</h2>${tbl(['Versão','Tipo','Data',''],o.vs.map((v,j)=>[`${cd(v.id.slice(0,10))}${j?'':' (atual)'}`,v.del?st(0,'Delete marker'):size(v.size),when(v.at),btn(`rmver|${b}|${i}|${v.id}`,'Apagar versão','l')]))}${o.vs.filter(v=>v.text!=null).slice(0,3).map(v=>`<h3>Conteúdo de ${e(v.id.slice(0,10))}</h3><pre>${e(v.text.slice(0,2000))}</pre>`).join('')}<div class="bar" style="margin-top:14px">${btn('cancel','Fechar','p')}</div>`;if(!dlg.open)dlg.showModal()},
rmver(b,i,v){closeDlg();act(()=>A.rmObj(b,ob(b,i).key,v),'Versão apagada.')},
empty(id){open({t:'Esvaziar bucket?',i:'Apaga todos os objetos, versões e delete markers. Digite delete para confirmar.',ok:'Esvaziar',f:fConf,go(v){guard(v);const b=res(id);b.obj=[];cli(`s3 rm s3://${b.name} --recursive`)}})},
ver(id,s){act(()=>A.ver(id,s))},
bpa(id){const n=['BlockPublicAcls: recusa novas ACLs públicas','IgnorePublicAcls: ignora ACLs públicas existentes','BlockPublicPolicy: recusa políticas públicas','RestrictPublicBuckets: restringe buckets com política pública'];open({t:'Block Public Access',f:n.map((l,i)=>({k:'b'+i,l,t:'chk'})),go:v=>A.bpa(id,n.map((_,i)=>v['b'+i]))},Object.fromEntries(res(id).bpa.map((x,i)=>['b'+i,x])))},
policy(id){const b=res(id),a='arn:aws:s3:::'+b.name,M={cur:b.policy,tls:doc({Sid:'NegarSemTLS',Effect:'Deny',Principal:'*',Action:'s3:*',Resource:[a,a+'/*'],Condition:{Bool:{'aws:SecureTransport':'false'}}}),pub:doc({Sid:'LeituraPublica',Effect:'Allow',Principal:'*',Action:'s3:GetObject',Resource:a+'/*'})};open({t:'Bucket policy',i:'Deixe vazio para remover.',f(v){if(v.m!==v.last){v.last=v.m;v.txt=M[v.m]}return[{k:'m',l:'Modelo',t:'sel',o:[['cur','Política atual'],['tls','Negar sem TLS'],['pub','Leitura pública']]},{k:'txt',l:'JSON',t:'area'}]},go:v=>A.policy(id,v.txt)},{m:'cur',last:'cur',txt:b.policy})},
life(id){open({t:'Criar regra de lifecycle',f:[{k:'name',l:'Nome da regra'},{k:'prefix',l:'Prefixo',h:'Vazio aplica a todos os objetos.'},{k:'cls',l:'Mover para a classe',t:'sel',o:same(['STANDARD_IA','INTELLIGENT_TIERING','GLACIER_IR','GLACIER','DEEP_ARCHIVE'])},{k:'days',l:'Mover após (dias)',t:'number',h:'Vazio para não mover.'},{k:'exp',l:'Expirar após (dias)',t:'number'},{k:'nc',l:'Apagar versões antigas após (dias)',t:'number'}],go:v=>A.life(id,v)})},
unlife(id,i){act(()=>{const b=res(id);b.life.splice(i,1);cli(b.life.length?`s3api put-bucket-lifecycle-configuration --bucket ${b.name} --lifecycle-configuration file://lifecycle.json`:`s3api delete-bucket-lifecycle --bucket ${b.name}`)})},
web(id){const w=res(id).web;open({t:'Site estático',f:[{k:'on',l:'Ativar hospedagem',t:'chk'},{k:'ix',l:'Documento de índice'},{k:'er',l:'Documento de erro (opcional)'}],go:v=>A.web(id,v.on,v.ix.trim(),v.er.trim())},{on:!!w,ix:w?.ix||'index.html',er:w?.er||''})},
managed(id){open({t:'Políticas gerenciadas',f:[{k:'m',l:'Políticas',t:'multi',o:same(Object.keys(MANAGED))}],go:v=>A.managed(id,v.m)},{m:res(id).managed})},
inline(id,i){const p=res(id).inline[i];open({t:p?'Editar política':'Criar política inline',f:[{k:'name',l:'Nome'},{k:'doc',l:'JSON',t:'area'}],go:v=>A.inline(id,v.name.trim(),v.doc,p?.name)},{name:p?.name||'',doc:p?.doc||doc({Effect:'Allow',Action:['s3:ListBucket'],Resource:`arn:aws:s3:::${S.buckets.at(-1)?.name||'nome-do-bucket'}`})})},
uninline(id,i){act(()=>{const x=res(id),[p]=x.inline.splice(i,1);cli(`iam delete-${x.kind}-policy --${x.kind}-name ${x.name} --policy-name ${p.name}`)})},
lab(id){if(S.lab===id)return go('home');const l=LABS.find(x=>x.id===id);let ok=0;act(()=>{if(l.go){clearInc(id);l.go()}delete S.done[id];S.lab=id;ok=1},l.go?'Cenário montado.':'Laboratório iniciado.');if(ok&&!dlg.open){S.home=S.vpcs.find(v=>v.inc===id)?.id||S.home;save();go('home')}},
exp(id){X.lab=id;X.pick=null;go('export')},
unlab(){S.lab=null;save();render()},
copy(id){const x=$('#'+id);navigator.clipboard.writeText(x.value??x.textContent).then(()=>toast('Copiado.'),()=>{if(x.select)x.select();else{const r=document.createRange();r.selectNodeContents(x);getSelection().removeAllRanges();getSelection().addRange(r)}toast('Texto selecionado. Agora é só copiar.')})},
load(){const old=S;try{const d=JSON.parse($('#dump').value);if(d?.v!==1||COLL.some(c=>!Array.isArray(d[c])||d[c].some(r=>!/^[a-z]+-[0-9a-f]+$/.test(r.id)))||!Array.isArray(d.log)||!d.done)throw 0;S=d;COLL.forEach(c=>{listPage(c);S[c].forEach(D[c])});LABS.forEach(l=>l.c.forEach(c=>c[1]()));past.push(JSON.stringify(old));save();toast('Restaurado.',true);go('home')}catch{S=old;$('#derr').innerHTML=errBox({code:'Backup inválido',message:'Cole o texto completo copiado desta página.'})}},
reset(){open({t:'Recomeçar?',i:'Apaga todos os recursos e o progresso dos laboratórios. Digite delete para confirmar.',ok:'Recomeçar',done:'Conta reiniciada.',f:fConf,go(v){guard(v);seed()}})}
};
function calc(){try{const p=Number(T.port),s3=/^bkt/.test(T.dst);if(!s3&&T.p!=='icmp'&&!(Number.isInteger(p)&&p>0&&p<65536))fail('InvalidParameterValue','Informe uma porta de 1 a 65535.');if(T.src==='internet'&&ip2n(T.ip)===null)fail('InvalidParameterValue','Informe um IPv4 válido para o cliente.');T.out=trace(T.src,T.dst,s3?'tcp':T.p,s3?443:p,T.ip.trim())}catch(x){if(!(x instanceof AwsErr))throw x;T.out={err:x}}}
document.addEventListener('click',ev=>{const b=ev.target.closest('[data-a]');if(!b)return;const[n,...a]=b.dataset.a.split('|');H[n](...a);if(F?.d)F.src=b.dataset.a});

function render(){
 const h=location.hash.slice(1)||'home',l=LABS.find(x=>x.id===S.lab),f=find(h),n=h.startsWith('new-')&&NEW[h.slice(4)],cur=f?f[0]:n?h.slice(4):h,keep=h===lastH?main.scrollTop:0;
 $('#nav').innerHTML=MENU.map(([t,i])=>`<b>${t}</b>`+i.map(x=>Array.isArray(x)?x:[x,L[x][0]]).map(([k,t])=>`<a href="#${k}" ${k===cur?'class="on" aria-current="page"':''}>${t}</a>`).join('')).join('');
 const ok=l?.c.map(c=>!!c[1]()),lo=main.querySelector('.lab')?.open??true;
 main.innerHTML=(l&&h!=='labs'?`<details class="lab" ${lo?'open':''}><summary>${e(l.t)}: ${ok.filter(Boolean).length} de ${ok.length} passos</summary><p>${e(l.d)}</p><ul class="ck">${l.c.map((c,i)=>`<li class="${ok[i]?'y':''}">${e(c[0])}</li>`).join('')}</ul><details><summary>Ver dica</summary><p>${e(l.h)}</p></details>${btn('exp|'+l.id,'Exportar solução')} ${btn('unlab',ok.every(Boolean)?'Concluído, fechar':'Sair do laboratório')}</details>`:'')
 +`<div id="page">${n?'':f?D[f[0]](f[1]):L[h]?listPage(h):(Object.hasOwn(PG,h)?PG[h]:PG.home)()}</div><footer>Simulador independente para estudo, sem vínculo com a AWS. Nada aqui é criado de verdade nem gera cobrança.</footer>`;
 if(n){if(!F||F.d||F.s!==n)F={s:n,d:false,v:{}};draw()}else if(F&&!F.d)F=null;
 main.scrollTop=keep;lastH=h;ro?.disconnect();ro=new ResizeObserver(wires);main.querySelectorAll('.map').forEach(m=>ro.observe(m));
}
addEventListener('hashchange',()=>{closeDlg();render()});
function start(d){
 d=d||{};try{S=JSON.parse(localStorage.getItem(KEY))}catch{}if(d.S)S=d.S;if(S?.v!==1){seed();save()}
 Object.assign(T,d.T,{out:null});Object.assign(P,d.P,{out:null});Object.assign(X,d.X);if(d.h&&location.hash.slice(1)!==d.h)location.hash=d.h;render();
 if(d.v)setTimeout(()=>{try{if(d.src){const[n,...a]=d.src.split('|');H[n](...a);if(F)F.src=d.src}if(F){Object.assign(F.v,d.v);draw()}}catch{}},50);
}
const hot=window.claude?.hot;
hot?.snapshot?.(()=>{collect();return JSON.parse(JSON.stringify({S,T:{...T,out:null},P:{...P,out:null},X,h:location.hash.slice(1),v:F?.v,src:F?.d?F.src:null}))});
if(hot?.ready)hot.ready(start);else start(hot?.data);
}
