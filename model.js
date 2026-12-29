// Modelo simulado: estado, validações, roteamento, firewall e avaliação de políticas.
const ACCT='123456789012', REG='us-east-1', AZS=['us-east-1a','us-east-1b','us-east-1c'];
const COLL=['vpcs','subnets','rts','igws','nats','vpces','sgs','nacls','instances','buckets','iam'];
let S;
const blank=()=>({v:1,vpcs:[],subnets:[],rts:[],igws:[],nats:[],vpces:[],sgs:[],nacls:[],instances:[],buckets:[],iam:[],log:[],done:{},lab:null});
class AwsErr extends Error{constructor(c,m){super(m);this.code=c}}
const fail=(c,m)=>{throw new AwsErr(c,m)};
const hex=n=>Array.from(crypto.getRandomValues(new Uint8Array(n)),b=>(b%16).toString(16)).join('');
const nid=p=>p+'-0'+hex(16);
const q=s=>/^[\w.\/:=,@-]+$/.test(s)?s:"'"+String(s).replace(/'/g,"'\\''")+"'";
const cli=c=>{S.log.unshift({at:Date.now(),c:'aws '+c});S.log.length=Math.min(S.log.length,300)};
const tag=(t,n)=>n?` --tag-specifications ${q(`ResourceType=${t},Tags=[{Key=Name,Value=${n}}]`)}`:'';
const by=(c,id)=>S[c].find(x=>x.id===id);
const find=id=>{for(const c of COLL){const r=by(c,id);if(r)return[c,r]}};
const nm=r=>r?(r.name||r.id):'(removido)';
const inV=(c,v)=>S[c].filter(x=>x.vpc===v);
const by_name=n=>S.buckets.find(b=>b.name===n);

/* ---- CIDR ---- */
const ip2n=s=>{const m=/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(s).trim());if(!m)return null;const p=m.slice(1).map(Number);return p.some(x=>x>255)?null:p.reduce((a,b)=>a*256+b,0)};
const n2ip=n=>[24,16,8,0].map(s=>Math.floor(n/2**s)%256).join('.');
function cidr(s){
  const[a,b]=String(s).trim().split('/'),n=ip2n(a),k=Number(b);
  if(n===null||!/^\d{1,2}$/.test(b||'')||k>32)fail('InvalidParameterValue',`"${s}" não é um bloco CIDR válido. Use o formato 10.0.0.0/16.`);
  const size=2**(32-k),lo=n-n%size;
  return{lo,hi:lo+size-1,k,size,s:n2ip(lo)+'/'+k};
}
const has=(c,ip)=>{const r=cidr(c),n=ip2n(ip);return n>=r.lo&&n<=r.hi};
function ports(p,a,b){
  if(p==='-1'||p==='icmp')return[null,null];
  if(a===''||a==null)fail('InvalidParameterValue','Informe a porta.');
  a=Number(a);b=b===''||b==null?a:Number(b);
  if(![a,b].every(x=>Number.isInteger(x)&&x>=0&&x<=65535)||a>b)fail('InvalidParameterValue','Informe portas de 0 a 65535, com a inicial menor ou igual à final.');
  return[a,b];
}
function portList(s){const l=String(s).split(/[\s,]+/).filter(Boolean).map(Number);if(l.some(x=>!Number.isInteger(x)||x<1||x>65535))fail('InvalidParameterValue','Liste portas de 1 a 65535 separadas por vírgula.');return l}
function pubIp(){const u=[...S.instances.map(i=>i.pub),...S.nats.map(n=>n.ip)];let x;do x='54.'+[160+Math.random()*60,Math.random()*256,1+Math.random()*254].map(Math.floor).join('.');while(u.includes(x));return x}
function nextIp(s){const c=cidr(s.cidr);if(s.next>=c.size-1)fail('InsufficientFreeAddressesInSubnet','A subnet não tem mais IPs livres.');return n2ip(c.lo+s.next++)}
const vpcOf=i=>by('subnets',i.subnet)?.vpc;
const freeIps=s=>cidr(s.cidr).size-5-[...S.instances,...S.nats].filter(i=>i.subnet===s.id).length;
const needVpc=id=>by('vpcs',id)||fail('InvalidVpcID.NotFound','Escolha uma VPC.');

/* ---- ações sobre os recursos ---- */
const A={
 vpc({name='',cidr:c,def}){
  const r=cidr(c);
  if(r.k<16||r.k>28)fail('InvalidVpc.Range',`O CIDR ${r.s} é inválido: uma VPC aceita de /16 (65.536 IPs) a /28 (16 IPs).`);
  if(S.vpcs.length>=5)fail('VpcLimitExceeded','A cota padrão é de 5 VPCs por região. Apague uma para continuar.');
  const v={id:nid('vpc'),name,cidr:r.s,dnsHost:!!def,def:!!def};S.vpcs.push(v);
  cli(`ec2 create-vpc --cidr-block ${r.s}${tag('vpc',name)}`);
  S.rts.push({id:nid('rtb'),name:'',vpc:v.id,main:true,routes:[],subs:[]});
  S.nacls.push({id:nid('acl'),name:'',vpc:v.id,def:true,subs:[],rules:[{n:100,dir:'in',p:'-1',cidr:'0.0.0.0/0',allow:true},{n:100,dir:'out',p:'-1',cidr:'0.0.0.0/0',allow:true}]});
  const g={id:nid('sg'),name:'default',desc:'default VPC security group',vpc:v.id,def:true};
  g.rules=[{id:nid('sgr'),dir:'in',p:'-1',src:g.id},{id:nid('sgr'),dir:'out',p:'-1',src:'0.0.0.0/0'}];S.sgs.push(g);
  return v;
 },
 subnet({name='',vpc,cidr:c,az=AZS[0],auto=false}){
  const v=needVpc(vpc),r=cidr(c),b=cidr(v.cidr);
  if(r.k<16||r.k>28||r.lo<b.lo||r.hi>b.hi)fail('InvalidSubnet.Range',`O CIDR ${r.s} precisa caber em ${v.cidr} e ficar entre /16 e /28.`);
  const o=inV('subnets',vpc).find(s=>{const x=cidr(s.cidr);return r.lo<=x.hi&&x.lo<=r.hi});
  if(o)fail('InvalidSubnet.Conflict',`O CIDR ${r.s} se sobrepõe à subnet ${nm(o)} (${o.cidr}).`);
  const s={id:nid('subnet'),name,vpc,cidr:r.s,az,auto:!!auto,next:4};S.subnets.push(s);inV('nacls',vpc).find(n=>n.def).subs.push(s.id);
  cli(`ec2 create-subnet --vpc-id ${vpc} --cidr-block ${r.s} --availability-zone ${az}${tag('subnet',name)}`);
  if(auto)cli(`ec2 modify-subnet-attribute --subnet-id ${s.id} --map-public-ip-on-launch`);
  return s;
 },
 igw({name='',vpc}){const g={id:nid('igw'),name,vpc:null};S.igws.push(g);cli(`ec2 create-internet-gateway${tag('internet-gateway',name)}`);if(vpc)A.attach(g.id,vpc);return g},
 attach(id,vpc){
  needVpc(vpc);if(S.igws.some(g=>g.vpc===vpc))fail('InvalidParameterValue',`A VPC ${vpc} já tem um internet gateway. O limite é um por VPC.`);
  by('igws',id).vpc=vpc;cli(`ec2 attach-internet-gateway --internet-gateway-id ${id} --vpc-id ${vpc}`);
 },
 detach(id){
  const g=by('igws',id),p=S.instances.find(i=>vpcOf(i)===g.vpc&&i.pub)||S.nats.find(n=>by('subnets',n.subnet).vpc===g.vpc);
  if(p)fail('DependencyViolation',`A VPC ainda tem IPs públicos mapeados (${nm(p)}). Remova-os antes de desanexar o gateway.`);
  cli(`ec2 detach-internet-gateway --internet-gateway-id ${id} --vpc-id ${g.vpc}`);g.vpc=null;
 },
 rt({name='',vpc}){needVpc(vpc);const r={id:nid('rtb'),name,vpc,main:false,routes:[],subs:[]};S.rts.push(r);cli(`ec2 create-route-table --vpc-id ${vpc}${tag('route-table',name)}`);return r},
 route(id,dst,tgt){
  const t=by('rts',id),r=cidr(dst),b=cidr(by('vpcs',t.vpc).cidr);
  if(!tgt)fail('MissingParameter','Escolha o alvo (target) da rota.');
  if(r.s===b.s||t.routes.some(x=>x.dst===r.s))fail('RouteAlreadyExists',`A rota para ${r.s} já existe nesta route table.`);
  if(r.lo>=b.lo&&r.hi<=b.hi)fail('InvalidParameterValue','Rotas mais específicas que a local existem na AWS para casos avançados (middlebox), mas não são simuladas aqui.');
  const g=by('igws',tgt),n=by('nats',tgt);
  if(g&&g.vpc!==t.vpc)fail('InvalidParameterValue','O internet gateway não está anexado à VPC desta route table.');
  if(n&&by('subnets',n.subnet).vpc!==t.vpc)fail('InvalidParameterValue','O NAT gateway pertence a outra VPC.');
  t.routes.push({dst:r.s,tgt});cli(`ec2 create-route --route-table-id ${id} --destination-cidr-block ${r.s} ${g?'--gateway-id':'--nat-gateway-id'} ${tgt}`);
 },
 unroute(id,dst){const t=by('rts',id);t.routes=t.routes.filter(r=>r.dst!==dst);cli(`ec2 delete-route --route-table-id ${id} --destination-cidr-block ${dst}`)},
 rtSubs(id,subs){
  const t=by('rts',id);
  for(const s of t.subs)if(!subs.includes(s))cli(`ec2 disassociate-route-table --association-id rtbassoc-${s.slice(7)}`);
  for(const s of subs)if(!t.subs.includes(s)){S.rts.forEach(r=>r.subs=r.subs.filter(x=>x!==s));cli(`ec2 associate-route-table --route-table-id ${id} --subnet-id ${s}`)}
  t.subs=[...subs];
 },
 nat({name='',subnet}){
  const s=by('subnets',subnet)||fail('InvalidSubnetID.NotFound','Escolha uma subnet.');
  if(!S.igws.some(g=>g.vpc===s.vpc))fail('Gateway.NotAttached',`A VPC ${s.vpc} não tem internet gateway anexado. Um NAT gateway público precisa dele.`);
  const n={id:nid('nat'),name,subnet,ip:pubIp(),priv:nextIp(s)};S.nats.push(n);
  cli('ec2 allocate-address --domain vpc');cli(`ec2 create-nat-gateway --subnet-id ${subnet} --allocation-id eipalloc-0${hex(16)}${tag('natgateway',name)}`);return n;
 },
 vpce({name='',vpc,svc='s3',rts=[]}){
  needVpc(vpc);const clash=S.vpces.find(e=>e.svc===svc&&e.rts.some(r=>rts.includes(r)));
  if(clash)fail('RouteAlreadyExists',`Uma das route tables já usa o endpoint ${nm(clash)} para ${svc}.`);
  const e={id:nid('vpce'),name,vpc,svc,rts:[...rts]};S.vpces.push(e);
  cli(`ec2 create-vpc-endpoint --vpc-id ${vpc} --service-name com.amazonaws.${REG}.${svc}${rts.length?' --route-table-ids '+rts.join(' '):''}${tag('vpc-endpoint',name)}`);return e;
 },
 vpceRts(id,rts){
  const e=by('vpces',id),add=rts.filter(r=>!e.rts.includes(r)),rm=e.rts.filter(r=>!rts.includes(r));
  if(S.vpces.some(x=>x!==e&&x.svc===e.svc&&x.rts.some(r=>rts.includes(r))))fail('RouteAlreadyExists','Outro endpoint do mesmo serviço já usa essa route table.');
  e.rts=[...rts];if(add.length||rm.length)cli(`ec2 modify-vpc-endpoint --vpc-endpoint-id ${id}${add.length?' --add-route-table-ids '+add.join(' '):''}${rm.length?' --remove-route-table-ids '+rm.join(' '):''}`);
 },
 sg({name,desc,vpc}){
  needVpc(vpc);if(!name)fail('MissingParameter','O nome é obrigatório.');
  if(/^sg-/i.test(name))fail('InvalidParameterValue','O nome não pode começar com "sg-".');
  if(!desc)fail('MissingParameter','A descrição é obrigatória e não pode ser alterada depois.');
  if(inV('sgs',vpc).some(g=>g.name===name))fail('InvalidGroup.Duplicate',`O security group "${name}" já existe nesta VPC.`);
  const g={id:nid('sg'),name,desc,vpc,rules:[{id:nid('sgr'),dir:'out',p:'-1',src:'0.0.0.0/0'}]};S.sgs.push(g);
  cli(`ec2 create-security-group --group-name ${q(name)} --description ${q(desc)} --vpc-id ${vpc}`);return g;
 },
 sgRule(id,{dir,p,a,b,src}){
  const g=by('sgs',id),sg=/^sg-/.test(src);
  if(sg){if(by('sgs',src)?.vpc!==g.vpc)fail('InvalidGroup.NotFound','O security group de origem precisa ser da mesma VPC.')}else src=cidr(src).s;
  [a,b]=ports(p,a,b);
  if(g.rules.some(r=>r.dir===dir&&r.p===p&&(r.a??null)===a&&(r.b??null)===b&&r.src===src))fail('InvalidPermission.Duplicate','Essa regra já existe.');
  g.rules.push({id:nid('sgr'),dir,p,a,b,src});
  const pp=p==='-1'?'':p==='icmp'?',FromPort=-1,ToPort=-1':`,FromPort=${a},ToPort=${b}`;
  cli(`ec2 authorize-security-group-${dir==='in'?'ingress':'egress'} --group-id ${id} --ip-permissions ${q(`IpProtocol=${p}${pp},${sg?`UserIdGroupPairs=[{GroupId=${src}}]`:`IpRanges=[{CidrIp=${src}}]`}`)}`);
 },
 unSg(id,rid){const g=by('sgs',id),r=g.rules.find(x=>x.id===rid);g.rules=g.rules.filter(x=>x!==r);cli(`ec2 revoke-security-group-${r.dir==='in'?'ingress':'egress'} --group-id ${id} --security-group-rule-ids ${rid}`)},
 nacl({name='',vpc}){needVpc(vpc);const n={id:nid('acl'),name,vpc,subs:[],rules:[]};S.nacls.push(n);cli(`ec2 create-network-acl --vpc-id ${vpc}${tag('network-acl',name)}`);return n},
 naclRule(id,{n,dir,p,a,b,cidr:c,allow}){
  const l=by('nacls',id);n=Number(n);
  if(!Number.isInteger(n)||n<1||n>32766)fail('InvalidParameterValue','O número da regra vai de 1 a 32766.');
  if(l.rules.some(r=>r.dir===dir&&r.n===n))fail('NetworkAclEntryAlreadyExists',`Já existe a regra ${n} nessa direção.`);
  [a,b]=ports(p,a,b);const s=cidr(c).s;l.rules.push({n,dir,p,a,b,cidr:s,allow});
  const pp=p==='-1'?'':p==='icmp'?' --icmp-type-code Type=-1,Code=-1':` --port-range From=${a},To=${b}`;
  cli(`ec2 create-network-acl-entry --network-acl-id ${id} --rule-number ${n} ${dir==='in'?'--ingress':'--egress'} --protocol ${p}${pp} --cidr-block ${s} --rule-action ${allow?'allow':'deny'}`);
 },
 unNacl(id,dir,n){const l=by('nacls',id);l.rules=l.rules.filter(r=>!(r.dir===dir&&r.n===+n));cli(`ec2 delete-network-acl-entry --network-acl-id ${id} --rule-number ${n} ${dir==='in'?'--ingress':'--egress'}`)},
 naclSubs(id,subs){
  const l=by('nacls',id),d=inV('nacls',l.vpc).find(n=>n.def),out=l.subs.filter(s=>!subs.includes(s)),add=subs.filter(s=>!l.subs.includes(s));
  if(l===d&&out.length)fail('InvalidParameterValue','Para tirar uma subnet da NACL padrão, associe-a a outra NACL.');
  S.nacls.forEach(n=>n.subs=n.subs.filter(s=>!add.includes(s)));
  l.subs=[...subs];d.subs.push(...out);
  for(const s of add)cli(`ec2 replace-network-acl-association --association-id aclassoc-${s.slice(7)} --network-acl-id ${id}`);
  for(const s of out)cli(`ec2 replace-network-acl-association --association-id aclassoc-${s.slice(7)} --network-acl-id ${d.id}`);
 },
 instance({name='',subnet,type='t3.micro',sgs=[],pub='auto',role='',listen='22, 80'}){
  const s=by('subnets',subnet)||fail('InvalidSubnetID.NotFound','Escolha uma subnet.');
  if(!sgs.length)sgs=[inV('sgs',s.vpc).find(g=>g.def).id];
  if(sgs.some(g=>by('sgs',g)?.vpc!==s.vpc))fail('InvalidParameter','O security group e a subnet pertencem a VPCs diferentes.');
  const p=pub==='auto'?s.auto:pub==='yes',i={id:nid('i'),name,subnet,type,sgs:[...sgs],role,listen:portList(listen),state:'running',priv:nextIp(s),wantPub:p,pub:p?pubIp():''};
  S.instances.push(i);
  cli(`ec2 run-instances --image-id resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64 --instance-type ${type} --subnet-id ${subnet} --security-group-ids ${sgs.join(' ')}${pub==='auto'?'':p?' --associate-public-ip-address':' --no-associate-public-ip-address'}${role?` --iam-instance-profile Name=${by('iam',role).name}`:''}${tag('instance',name)}`);
  return i;
 },
 power(id,op){const i=by('instances',id);if(op==='stop'){i.state='stopped';i.pub=''}else{i.state='running';if(i.wantPub)i.pub=pubIp()}cli(`ec2 ${op}-instances --instance-ids ${id}`)},
 instMod(id,{sgs,role,listen}){
  const i=by('instances',id);if(!sgs.length)fail('InvalidParameterValue','A instância precisa de pelo menos um security group.');
  if(sgs.join()!==i.sgs.join())cli(`ec2 modify-instance-attribute --instance-id ${id} --groups ${sgs.join(' ')}`);
  if(role!==i.role&&role)cli(`ec2 associate-iam-instance-profile --instance-id ${id} --iam-instance-profile Name=${by('iam',role).name}`);
  i.sgs=[...sgs];i.role=role;i.listen=portList(listen);
 },
 bucket({name,bpa=true,ver=false,enc='AES256'}){
  name=String(name||'').trim();
  if(!/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(name)||/\.\./.test(name)||ip2n(name)!==null||/^(xn--|sthree-|amzn-s3-demo-)|(-s3alias|--ol-s3|--x-s3)$/.test(name))fail('InvalidBucketName','Use de 3 a 63 caracteres: letras minúsculas, números, hífens e pontos. Comece e termine com letra ou número, sem ".." e sem formato de IP.');
  if(by_name(name))fail('BucketAlreadyOwnedByYou','Você já tem um bucket com esse nome.');
  if(['test','teste','bucket','my-bucket','meu-bucket','logs','backup','data','site','assets'].includes(name))fail('BucketAlreadyExists','Esse nome já está em uso por outra conta. Os nomes de bucket são globais: use um sufixo único.');
  const b={id:'bkt-'+hex(10),name,at:Date.now(),bpa:[!!bpa,!!bpa,!!bpa,!!bpa],ver:ver?'Enabled':'',enc,policy:'',life:[],web:null,obj:[]};S.buckets.push(b);
  cli(`s3api create-bucket --bucket ${name} --region ${REG}`);
  if(!bpa)cli(`s3api delete-public-access-block --bucket ${name}`);
  if(ver)cli(`s3api put-bucket-versioning --bucket ${name} --versioning-configuration Status=Enabled`);
  if(enc!=='AES256')cli(`s3api put-bucket-encryption --bucket ${name} --server-side-encryption-configuration '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"aws:kms"}}]}'`);
  return b;
 },
 put(id,key,size,text,cls='STANDARD'){
  const b=by('buckets',id);key=String(key||'').trim();
  if(!key||new TextEncoder().encode(key).length>1024)fail('KeyTooLongError','A chave precisa ter de 1 a 1024 bytes.');
  let o=b.obj.find(x=>x.key===key);if(!o)b.obj.push(o={key,vs:[]});
  const v={id:b.ver==='Enabled'?hex(24):'null',size,text,cls,at:Date.now()};if(v.id==='null')o.vs=o.vs.filter(x=>x.id!=='null');o.vs.unshift(v);
  cli(`s3api put-object --bucket ${b.name} --key ${q(key)} --body ${q(key.split('/').pop()||key)}${cls!=='STANDARD'?' --storage-class '+cls:''}`);
 },
 rmObj(id,key,vid){
  const b=by('buckets',id),o=b.obj.find(x=>x.key===key);cli(`s3api delete-object --bucket ${b.name} --key ${q(key)}${vid?' --version-id '+vid:''}`);
  if(vid){if(o.vs[0].id===vid&&o.vs[0].del&&o.vs[1]&&!o.vs[1].del)b.restored=true;o.vs=o.vs.filter(v=>v.id!==vid)}
  else if(!b.ver)o.vs=[];
  else{if(b.ver==='Suspended')o.vs=o.vs.filter(v=>v.id!=='null');o.vs.unshift({id:b.ver==='Enabled'?hex(24):'null',del:true,size:0,at:Date.now()})}
  if(!o.vs.length)b.obj=b.obj.filter(x=>x!==o);
 },
 ver(id,st){const b=by('buckets',id);b.ver=st;cli(`s3api put-bucket-versioning --bucket ${b.name} --versioning-configuration Status=${st}`)},
 bpa(id,f){const b=by('buckets',id);b.bpa=f;cli(`s3api put-public-access-block --bucket ${b.name} --public-access-block-configuration BlockPublicAcls=${f[0]},IgnorePublicAcls=${f[1]},BlockPublicPolicy=${f[2]},RestrictPublicBuckets=${f[3]}`)},
 policy(id,txt){
  const b=by('buckets',id);if(!txt.trim()){b.policy='';cli(`s3api delete-bucket-policy --bucket ${b.name}`);return}
  const d=parsePol(txt,true);
  for(const s of d.Statement)for(const r of arr(s.Resource))if(r!=='*'&&!wild(r.split('/')[0],'arn:aws:s3:::'+b.name))fail('MalformedPolicy',`Policy has invalid resource: ${r} não pertence a este bucket.`);
  if(b.bpa[2]&&isPublic(d))fail('AccessDenied','A política torna o bucket público e o Block Public Access (BlockPublicPolicy) está ligado. Desligue-o apenas se o acesso público for intencional.');
  b.policy=txt;cli(`s3api put-bucket-policy --bucket ${b.name} --policy file://policy.json`);
 },
 life(id,r){
  const b=by('buckets',id),t=+r.days||0,e=+r.exp||0,nc=+r.nc||0;
  if(!r.name)fail('InvalidArgument','Dê um nome à regra.');if(b.life.some(x=>x.name===r.name))fail('InvalidArgument','Já existe uma regra com esse nome.');
  if(!t&&!e&&!nc)fail('InvalidArgument','Informe ao menos uma transição ou expiração.');if([t,e,nc].some(x=>x<0||!Number.isInteger(x)))fail('InvalidArgument','Use dias inteiros e positivos.');
  if(t&&t<30&&/_IA$/.test(r.cls))fail('InvalidArgument',`Para ${r.cls}, a transição exige no mínimo 30 dias.`);if(t&&e&&e<=t)fail('InvalidArgument','A expiração precisa ocorrer depois da transição.');
  b.life.push({name:r.name,prefix:r.prefix||'',days:t,cls:r.cls,exp:e,nc});cli(`s3api put-bucket-lifecycle-configuration --bucket ${b.name} --lifecycle-configuration file://lifecycle.json`);
 },
 web(id,on,ix,er){const b=by('buckets',id);if(on&&!ix)fail('InvalidArgument','O documento de índice é obrigatório.');b.web=on?{ix,er}:null;cli(on?`s3 website s3://${b.name} --index-document ${q(ix)}${er?' --error-document '+q(er):''}`:`s3api delete-bucket-website --bucket ${b.name}`)},
 iam({kind,name,trust='ec2.amazonaws.com',managed=[]}){
  if(!/^[\w+=,.@-]{1,64}$/.test(name||''))fail('ValidationError','Use de 1 a 64 caracteres: letras, números e + = , . @ _ -');
  if(S.iam.some(x=>x.kind===kind&&x.name===name))fail('EntityAlreadyExists',`Já existe ${kind==='role'?'uma role':'um usuário'} com esse nome.`);
  const e={id:(kind==='role'?'role-':'user-')+hex(10),kind,name,trust:kind==='role'?trust:'',managed:[...managed],inline:[]};S.iam.push(e);
  cli(`iam create-${kind} --${kind}-name ${name}${kind==='role'?' --assume-role-policy-document file://trust.json':''}`);
  managed.forEach(m=>cli(`iam attach-${kind}-policy --${kind}-name ${name} --policy-arn arn:aws:iam::aws:policy/${m}`));return e;
 },
 inline(id,name,txt,old){
  const e=by('iam',id);if(!/^[\w+=,.@-]{1,128}$/.test(name||''))fail('ValidationError','Dê um nome válido à política, sem espaços.');parsePol(txt,false);
  if(name!==old&&e.inline.some(p=>p.name===name))fail('EntityAlreadyExists','Já existe uma política com esse nome.');
  const p=e.inline.find(p=>p.name===old);if(p)Object.assign(p,{name,doc:txt});else e.inline.push({name,doc:txt});
  cli(`iam put-${e.kind}-policy --${e.kind}-name ${e.name} --policy-name ${name} --policy-document file://policy.json`);
 },
 managed(id,m){
  const e=by('iam',id),c=(op,x)=>cli(`iam ${op}-${e.kind}-policy --${e.kind}-name ${e.name} --policy-arn arn:aws:iam::aws:policy/${x}`);
  m.filter(x=>!e.managed.includes(x)).forEach(x=>c('attach',x));e.managed.filter(x=>!m.includes(x)).forEach(x=>c('detach',x));e.managed=m;
 },
 more({name,cidr:c,azs,pub,priv,nat,s3}){
  name=name||'projeto';azs=+azs;const v=A.vpc({name:name+'-vpc',cidr:c}),b=cidr(v.cidr);
  if(b.k>24)fail('InvalidParameterValue','Para este assistente, use um CIDR de /16 a /24.');
  if(!pub&&nat!=='none')fail('InvalidParameterValue','NAT gateway público precisa de subnets públicas.');
  const k=Math.max(b.k+Math.ceil(Math.log2(azs*2)),20),size=2**(32-k),sn=j=>n2ip(b.lo+j*size)+'/'+k,pubs=[],prvs=[],nats=[];
  if(pub){
   const g=A.igw({name:name+'-igw',vpc:v.id}),r=A.rt({name:name+'-rtb-public',vpc:v.id});A.route(r.id,'0.0.0.0/0',g.id);
   for(let j=0;j<azs;j++)pubs.push(A.subnet({name:`${name}-public${j+1}-${AZS[j]}`,vpc:v.id,cidr:sn(j),az:AZS[j],auto:true}).id);
   A.rtSubs(r.id,pubs);
   for(let j=0;j<(nat==='az'?azs:nat==='one'?1:0);j++)nats.push(A.nat({name:`${name}-nat${j+1}`,subnet:pubs[j]}));
  }
  if(priv)for(let j=0;j<azs;j++){
   const s=A.subnet({name:`${name}-private${j+1}-${AZS[j]}`,vpc:v.id,cidr:sn(azs+j),az:AZS[j]}),r=A.rt({name:`${name}-rtb-private${j+1}`,vpc:v.id});
   A.rtSubs(r.id,[s.id]);if(nats.length)A.route(r.id,'0.0.0.0/0',(nats[j]||nats[0]).id);prvs.push(r.id);
  }
  if(s3)A.vpce({name:name+'-vpce-s3',vpc:v.id,rts:prvs});
  return v;
 },
 del(c,id){
  const r=by(c,id),dep=m=>fail('DependencyViolation',m);let cmd;
  if(c==='vpcs'){
   const sub=inV('subnets',id).map(s=>s.id),u=[...S.instances,...S.nats].find(i=>sub.includes(i.subnet));
   if(u)dep(`A VPC ainda contém ${nm(u)}. Encerre as instâncias e apague os NAT gateways antes.`);
   for(const k of['subnets','rts','sgs','nacls','vpces','igws'])S[k]=S[k].filter(x=>x.vpc!==id);cmd=`ec2 delete-vpc --vpc-id ${id}`;
  }
  if(c==='subnets'){const u=[...S.instances,...S.nats].find(i=>i.subnet===id);if(u)dep(`A subnet está em uso por ${nm(u)}.`);[...S.rts,...S.nacls].forEach(t=>t.subs=t.subs.filter(s=>s!==id));cmd=`ec2 delete-subnet --subnet-id ${id}`}
  if(c==='rts'){if(r.main)dep('A route table principal só é apagada junto com a VPC.');if(r.subs.length)dep('Desassocie as subnets antes de apagar a route table.');S.vpces.forEach(e=>e.rts=e.rts.filter(x=>x!==id));cmd=`ec2 delete-route-table --route-table-id ${id}`}
  if(c==='igws'){if(r.vpc)dep('Desanexe o internet gateway da VPC antes de apagá-lo.');cmd=`ec2 delete-internet-gateway --internet-gateway-id ${id}`}
  if(c==='nats')cmd=`ec2 delete-nat-gateway --nat-gateway-id ${id}`;
  if(c==='vpces')cmd=`ec2 delete-vpc-endpoints --vpc-endpoint-ids ${id}`;
  if(c==='sgs'){if(r.def)fail('CannotDelete','O security group padrão não pode ser apagado.');const u=S.instances.find(i=>i.sgs.includes(id))||S.sgs.find(g=>g!==r&&g.rules.some(x=>x.src===id));if(u)dep(`O security group está em uso por ${nm(u)}.`);cmd=`ec2 delete-security-group --group-id ${id}`}
  if(c==='nacls'){if(r.def)fail('InvalidParameterValue','A NACL padrão não pode ser apagada.');if(r.subs.length)dep('A NACL ainda está associada a subnets.');cmd=`ec2 delete-network-acl --network-acl-id ${id}`}
  if(c==='instances')cmd=`ec2 terminate-instances --instance-ids ${id}`;
  if(c==='buckets'){if(r.obj.length)fail('BucketNotEmpty','O bucket não está vazio. Apague todos os objetos, inclusive versões antigas e delete markers.');cmd=`s3api delete-bucket --bucket ${r.name}`}
  if(c==='iam'){if(r.managed.length||r.inline.length)fail('DeleteConflict','Remova as políticas anexadas antes de apagar esta identidade.');const i=S.instances.find(i=>i.role===id);if(i)fail('DeleteConflict',`A role está em uso pela instância ${nm(i)}.`);cmd=`iam delete-${r.kind} --${r.kind}-name ${r.name}`}
  S[c]=S[c].filter(x=>x.id!==id);cli(cmd);
 }
};

/* ---- rede ---- */
const INET='198.51.100.20',S3IP='52.216.10.10',EPH=50000;
const rtOf=s=>S.rts.find(r=>r.subs.includes(s.id))||S.rts.find(r=>r.vpc===s.vpc&&r.main);
const naclOf=s=>S.nacls.find(n=>n.subs.includes(s.id));
const alive=t=>!!(by('igws',t)?.vpc||by('nats',t));
const lookup=(rt,ip)=>rt.routes.filter(r=>has(r.dst,ip)).sort((a,b)=>cidr(b.dst).k-cidr(a.dst).k)[0];
const isPub=s=>{const r=lookup(rtOf(s),INET);return!!(r&&by('igws',r.tgt)?.vpc)};
const pm=(r,p,port)=>r.p==='-1'||r.p===p&&(p==='icmp'||port>=r.a&&port<=r.b);
const naclEval=(l,dir,ip,p,port)=>l.rules.filter(r=>r.dir===dir).sort((a,b)=>a.n-b.n).find(r=>pm(r,p,port)&&has(r.cidr,ip));
const sgEval=(ids,dir,ip,peer,p,port)=>{for(const id of ids)for(const r of by('sgs',id)?.rules||[])if(r.dir===dir&&pm(r,p,port)&&(/^sg-/.test(r.src)?peer.includes(r.src):has(r.src,ip)))return[by('sgs',id),r]};
// Segue o caminho e registra cada salto; para no primeiro que falhar.
function trace(src,dst,p,port,ext=INET){
 const st=[],add=(ok,t,d)=>(st.push({ok:!!ok,t,d}),!!ok),lbl=p==='icmp'?'ICMP':p.toUpperCase()+' '+port;
 const nc=(s,dir,ip,pt,back)=>{
  const l=naclOf(s),r=naclEval(l,dir,ip,p,pt),ok=r?.allow;
  return add(ok,`NACL ${nm(l)}: ${dir==='in'?'entrada':'saída'}${back?' da resposta':''} em ${nm(s)}`,(r?`A regra ${r.n} ${ok?'permite':'nega'}`:'Nenhuma regra casou, então a regra * nega')+` ${p==='icmp'?'ICMP':'a porta '+pt} ${dir==='in'?'vinda de':'para'} ${ip}.`+(back&&!ok?' NACL é stateless: libere também as portas efêmeras (1024–65535) da resposta.':''));
 };
 const sg=(i,dir,ip,peer)=>{
  const m=sgEval(i.sgs,dir,ip,peer,p,port),s=m&&m[1].src;
  return add(m,`Security group de ${nm(i)}: ${dir==='in'?'entrada':'saída'}`,m?`${m[0].name} permite ${lbl} (${dir==='in'?'origem':'destino'} ${/^sg-/.test(s)?nm(by('sgs',s)):s}). É stateful: a resposta volta sem regra extra.`:`Nenhuma regra de ${dir==='in'?'inbound':'outbound'} permite ${lbl} ${dir==='in'?'de':'para'} ${ip}. Security group nega por padrão.`);
 };
 const run=i=>add(i.state==='running',`Instância ${nm(i)}`,i.state==='running'?'Está em execução.':'Está parada. Inicie a instância.');
 const lis=i=>{const ok=p==='icmp'||i.listen.includes(port);return add(ok,`Aplicação em ${nm(i)}`,ok?`Há resposta em ${lbl}.`:`Nada escuta na porta ${port}. A rede entrega, mas a conexão é recusada (portas: ${i.listen.join(', ')||'nenhuma'}).`)};
 const out=(i,ip,svc)=>{
  const s=by('subnets',i.subnet),rt=rtOf(s);
  if(!(run(i)&&sg(i,'out',ip,[])&&nc(s,'out',ip,port)))return false;
  const e=svc&&S.vpces.find(e=>e.svc===svc&&e.rts.includes(rt.id));
  if(e)return add(1,`Route table ${nm(rt)}`,`A prefix list do S3 aponta para o gateway endpoint ${nm(e)}. O tráfego não sai para a internet.`)&&nc(s,'in',ip,EPH,1);
  const r=lookup(rt,ip);
  if(!r)return add(0,`Route table ${nm(rt)}`,`Não há rota para ${ip}. Só existe a rota local da VPC.`);
  if(!alive(r.tgt))return add(0,`Route table ${nm(rt)}`,`A rota ${r.dst} está em blackhole: o alvo ${r.tgt} não existe ou está desanexado.`);
  const n=by('nats',r.tgt);add(1,`Route table ${nm(rt)}`,`${r.dst} aponta para ${n?'o NAT gateway':'o internet gateway'} ${nm(n||by('igws',r.tgt))}.`);
  if(!n)return add(i.pub,'IP público',i.pub?`O internet gateway traduz ${i.priv} para ${i.pub}.`:'A instância não tem IP público. O internet gateway não faz NAT para IPs privados: use um NAT gateway.')&&nc(s,'in',ip,EPH,1);
  const ns=by('subnets',n.subnet),nr=lookup(rtOf(ns),ip),g=nr&&by('igws',nr.tgt)?.vpc,x=ns.id!==s.id;
  return(!x||nc(ns,'in',i.priv,port))&&add(g,`Subnet do NAT (${nm(ns)})`,g?`${nm(n)} está em uma subnet pública e sai com o IP ${n.ip}.`:'O NAT gateway público está em uma subnet sem rota para um internet gateway. Ele precisa ficar em uma subnet pública.')&&nc(ns,'out',ip,port)&&nc(ns,'in',ip,EPH,1)&&(!x||nc(ns,'out',i.priv,EPH,1))&&nc(s,'in',ip,EPH,1);
 };
 let ok=false;const a=by('instances',src),b=by('instances',dst);
 if(src==='internet'&&b){
  const s=by('subnets',b.subnet),rt=rtOf(s),r=lookup(rt,ext),g=r&&by('igws',r.tgt);
  ok=run(b)&&add(b.pub,'IP público',b.pub?`${b.pub} é traduzido para ${b.priv}.`:'A instância só tem IP privado, então não é alcançável pela internet.')
   &&add(g?.vpc,`Route table ${nm(rt)}`,!r?`Não há rota para ${ext}. Sem rota para um internet gateway, a subnet é privada.`:g?.vpc?`${r.dst} aponta para o internet gateway ${nm(g)}.`:by('nats',r.tgt)?'A rota aponta para um NAT gateway, que não aceita conexões iniciadas de fora.':`A rota ${r.dst} está em blackhole.`)
   &&nc(s,'in',ext,port)&&sg(b,'in',ext,[])&&lis(b)&&nc(s,'out',ext,EPH,1);
 }else if(a&&dst==='internet')ok=out(a,INET);
 else if(a&&/^bkt-/.test(dst)){
  ok=out(a,S3IP,'s3');
  if(ok){const k=by('buckets',dst),o=k.obj.find(o=>!o.vs[0].del),rid=rtOf(by('subnets',a.subnet)).id,e=evalIam(a.role||'anon','s3:GetObject',k,o?.key||'qualquer-objeto',{vpce:S.vpces.find(e=>e.svc==='s3'&&e.rts.includes(rid))?.id});ok=add(e.ok,`IAM: s3:GetObject em ${k.name}`,(a.role?'':'A instância não tem role. ')+e.why)}
 }else if(a&&b){
  const s=by('subnets',a.subnet),d=by('subnets',b.subnet),x=s.id!==d.id;
  if(a===b)add(0,'Mesma instância','Escolha uma origem e um destino diferentes.');
  else if(s.vpc!==d.vpc)add(0,'VPCs diferentes','VPCs são isoladas. Seria preciso peering ou Transit Gateway, que não são simulados aqui.');
  else ok=run(a)&&run(b)&&sg(a,'out',b.priv,b.sgs)&&(!x||nc(s,'out',b.priv,port))&&add(1,'Rota local',`${b.priv} está na mesma VPC (${by('vpcs',s.vpc).cidr}). A rota local sempre existe.`)&&(!x||nc(d,'in',a.priv,port))&&sg(b,'in',a.priv,a.sgs)&&lis(b)&&(!x||nc(d,'out',a.priv,EPH,1)&&nc(s,'in',b.priv,EPH,1));
 }
 return{ok,st};
}

/* ---- políticas ---- */
const arr=x=>x==null?[]:Array.isArray(x)?x:[x];
const wild=(p,s,i)=>new RegExp('^'+String(p).replace(/[.+^${}()|[\]\\]/g,'\\$&').replace(/\*/g,'[^]*').replace(/\?/g,'[^]')+'$',i?'i':'').test(s);
const MANAGED={
 AdministratorAccess:[{Effect:'Allow',Action:'*',Resource:'*'}],
 AmazonS3FullAccess:[{Effect:'Allow',Action:['s3:*','s3-object-lambda:*'],Resource:'*'}],
 AmazonS3ReadOnlyAccess:[{Effect:'Allow',Action:['s3:Get*','s3:List*','s3:Describe*','s3-object-lambda:Get*','s3-object-lambda:List*'],Resource:'*'}],
 AmazonSSMManagedInstanceCore:[{Effect:'Allow',Action:['ssm:UpdateInstanceInformation','ssmmessages:*','ec2messages:*'],Resource:'*'}]};
function parsePol(t,res){
 let d;const bad=m=>fail(res?'MalformedPolicy':'MalformedPolicyDocument',m);
 try{d=JSON.parse(t)}catch(e){bad('JSON inválido: '+e.message)}
 if(!d||typeof d!=='object'||!d.Statement)bad('Falta o elemento Statement.');
 if(d.Version&&!['2012-10-17','2008-10-17'].includes(d.Version))bad('Version deve ser "2012-10-17". É a versão da linguagem, não uma data sua.');
 d.Statement=arr(d.Statement);
 for(const s of d.Statement){
  if(!s||!['Allow','Deny'].includes(s.Effect))bad('Effect deve ser "Allow" ou "Deny".');if(!s.Action&&!s.NotAction)bad('Falta Action.');if(!s.Resource&&!s.NotResource)bad('Falta Resource.');
  for(const a of arr(s.Action||s.NotAction))if(typeof a!=='string'||a!=='*'&&!/^[a-z0-9-]+:[\w*?]+$/i.test(a))bad(`Action inválida: ${a}. Use serviço:Ação, como s3:GetObject.`);
  for(const r of arr(s.Resource||s.NotResource))if(typeof r!=='string'||r!=='*'&&!/^arn:/.test(r))bad(`Resource inválido: ${r}. Use um ARN ou "*".`);
  if(s.Condition&&(typeof s.Condition!=='object'||Object.values(s.Condition).some(c=>!c||typeof c!=='object')))bad('Condition deve ter o formato {"Operador": {"chave": "valor"}}.');
  if(res&&!s.Principal&&!s.NotPrincipal)bad('Uma bucket policy precisa de Principal.');if(!res&&(s.Principal||s.NotPrincipal))bad('Política de identidade não aceita Principal: o principal é a própria identidade.');
 }
 return d;
}
const anyP=p=>p==='*'||arr(p?.AWS).includes('*');
const isPublic=d=>d.Statement.some(s=>s.Effect==='Allow'&&anyP(s.Principal)&&!Object.values(s.Condition||{}).some(c=>Object.keys(c).some(k=>/^aws:(source(vpce?|arn|account|ip)|principal(org|account|arn))/i.test(k))));
const pubPol=b=>!!b.policy&&isPublic(parsePol(b.policy,true));
function cond(c,ctx){
 for(const[op,ks]of Object.entries(c||{}))for(const[k,v]of Object.entries(ks)){
  if(!/^(Bool|StringEquals|StringNotEquals|StringLike|StringNotLike|ArnLike|ArnEquals)$/.test(op))return null;
  const have=ctx[k.toLowerCase()],vs=arr(v).map(String);let m=have!=null&&vs.some(x=>/Like|Arn/.test(op)?wild(x,have):op==='Bool'?x.toLowerCase()===have:x===have);
  if(/^StringNot/.test(op))m=!m;if(!m)return false;
 }
 return true;
}
const OBJ=/^s3:(\w*Object\w*|AbortMultipartUpload|ListMultipartUploadParts)$/i;
function evalIam(who,action,b,key,{tls=true,vpce}={}){
 const e=by('iam',who),arn=e&&`arn:aws:iam::${ACCT}:${e.kind}/${e.name}`,root=`arn:aws:iam::${ACCT}:root`,res='arn:aws:s3:::'+b.name+(OBJ.test(action)?'/'+key:''),notes=[];
 const ctx={'aws:securetransport':String(tls),'aws:sourcevpce':vpce,'aws:principalarn':arn,'aws:principalaccount':e?ACCT:undefined};
 const hit=(s,pol)=>{
  const act=s.Action?arr(s.Action).some(a=>wild(a,action,1)):!arr(s.NotAction).some(a=>wild(a,action,1)),rs=s.Resource?arr(s.Resource).some(r=>wild(r,res)):!arr(s.NotResource).some(r=>wild(r,res));
  if(!act||!rs)return false;const c=cond(s.Condition,ctx);
  if(c===null){notes.push(`${pol}: a condição usa um operador que este simulador não avalia, então o statement foi ignorado.`);return false}return c;
 };
 const pr=s=>{const m=p=>{const l=arr(p?.AWS);return anyP(p)||e&&l.includes(arn)?'yes':e&&(l.includes(root)||l.includes(ACCT))?'root':false};return s.NotPrincipal?m(s.NotPrincipal)?false:'yes':m(s.Principal)};
 const id=[];if(e){for(const m of e.managed)id.push(...MANAGED[m].map(s=>[s,m]));for(const p of e.inline)id.push(...parsePol(p.doc,false).Statement.map(s=>[s,p.name]))}
 const rp=b.policy?parsePol(b.policy,true).Statement:[],out=(ok,why)=>({ok,why,res,notes}),sid=s=>s.Sid?` (${s.Sid})`:'';
 for(const[s,p]of id)if(s.Effect==='Deny'&&hit(s,p))return out(false,`Deny explícito em "${p}"${sid(s)}. Um Deny sempre vence qualquer Allow.`);
 for(const s of rp)if(s.Effect==='Deny'&&pr(s)&&hit(s,'Bucket policy'))return out(false,`Deny explícito na bucket policy${sid(s)}. Um Deny sempre vence qualquer Allow.`);
 const ia=id.find(([s,p])=>s.Effect==='Allow'&&hit(s,p));
 if(ia)return out(true,`Allow em "${ia[1]}", da própria identidade, sobre ${res}. Na mesma conta, basta a identidade ou o recurso permitir.`);
 const ra=rp.find(s=>s.Effect==='Allow'&&pr(s)==='yes'&&hit(s,'Bucket policy'));
 if(ra)return!e&&b.bpa[3]&&pubPol(b)?out(false,'A bucket policy permitiria, mas RestrictPublicBuckets (Block Public Access) bloqueia acesso público.'):out(true,`Allow na bucket policy${sid(ra)} sobre ${res}.`);
 return out(false,`Deny implícito: nenhum statement permite ${action} em ${res}${e?'':' para um chamador sem credenciais'}.`+(OBJ.test(action)?' Confira se o Resource termina em /*: ações de objeto não casam com o ARN do bucket.':' Ações de bucket usam o ARN sem /*.'));
}

/* ---- custo aproximado (us-east-1, sob demanda) ---- */
const PRICE={'t3.micro':.0104,'t3.small':.0208,'t3.medium':.0416,'m7g.large':.0816};
const cost=()=>{const r=S.instances.filter(i=>i.state==='running');return 730*(r.reduce((a,i)=>a+PRICE[i.type],0)+S.nats.length*.045+(S.nats.length+r.filter(i=>i.pub).length)*.005)};
delete PRICE['m7g.large']; // AMI simulada é x86_64; Graviton (arm64) não combinaria

function seed(){S=blank();const v=A.vpc({cidr:'172.31.0.0/16',def:true}),g=A.igw({vpc:v.id});A.route(S.rts[0].id,'0.0.0.0/0',g.id);AZS.forEach((az,i)=>A.subnet({vpc:v.id,cidr:`172.31.${i*16}.0/20`,az,auto:true}));S.log=[]}

/* ---- laboratórios ---- */
const cv=()=>S.vpcs.filter(v=>!v.def&&!v.inc),inst=v=>S.instances.filter(i=>vpcOf(i)===v.id),snets=v=>inV('subnets',v.id);
const web=(i,p=80,ip)=>trace('internet',i.id,'tcp',p,ip).ok,goes=i=>trace(i.id,'internet','tcp',443).ok;
const natOf=s=>{const r=lookup(rtOf(s),INET);return r&&by('nats',r.tgt)};
const can=(w,a,b,k='teste.txt',o)=>evalIam(w,a,b,k,o).ok;
const incI=l=>S.instances.find(i=>i.inc===l);
const denyTls=b=>!!b.policy&&parsePol(b.policy,true).Statement.some(s=>s.Effect==='Deny'&&anyP(s.Principal)&&String(s.Condition?.Bool?.['aws:SecureTransport'])==='false');
const sec1=b=>b.bpa.every(Boolean),sec2=b=>sec1(b)&&b.ver==='Enabled',sec3=b=>sec2(b)&&b.life.length;
const dbPair=()=>S.instances.filter(b=>S.instances.some(a=>a!==b&&trace(a.id,b.id,'tcp',5432).ok));
const incIam=f=>{const r=S.iam.find(e=>e.inc),b=S.buckets.find(b=>b.inc);return!!(r&&b&&f(r.id,b))};
const doc=(...Statement)=>JSON.stringify({Version:'2012-10-17',Statement},null,2);
const LABS=[
{id:'publica',g:'Construir',t:'Sua primeira subnet pública',d:'Monte tudo à mão, sem o assistente, até uma instância responder HTTP pela internet.',c:[
 ['Crie uma VPC própria, como 10.0.0.0/16',()=>cv().length],
 ['Crie uma subnet nela',()=>cv().some(v=>snets(v).length)],
 ['Crie um internet gateway e anexe à VPC',()=>cv().some(v=>S.igws.some(g=>g.vpc===v.id))],
 ['Torne a subnet pública por meio da route table',()=>cv().some(v=>snets(v).some(isPub))],
 ['Suba uma instância que responda na porta 80 para a internet',()=>cv().some(v=>inst(v).some(i=>web(i)))]],
 h:'Uma subnet é pública quando sua route table tem 0.0.0.0/0 apontando para um internet gateway. A instância ainda precisa de IP público e de um security group que libere a porta 80.'},
{id:'nat',g:'Construir',t:'Subnet privada com saída por NAT',d:'Uma instância que baixa pacotes da internet, mas não pode ser acessada de fora.',c:[
 ['Tenha uma subnet pública com um NAT gateway',()=>cv().some(v=>snets(v).some(s=>isPub(s)&&S.nats.some(n=>n.subnet===s.id)))],
 ['Tenha uma subnet cuja rota padrão vai para esse NAT',()=>cv().some(v=>snets(v).some(natOf))],
 ['Suba nela uma instância sem IP público que alcance a internet na porta 443',()=>cv().some(v=>inst(v).some(i=>!i.pub&&natOf(by('subnets',i.subnet))&&goes(i)))]],
 h:'O NAT gateway mora na subnet pública. A subnet privada precisa de uma route table separada, com 0.0.0.0/0 apontando para o NAT.'},
{id:'multiaz',g:'Construir',t:'VPC multi-AZ',d:'O desenho clássico de entrevista: a queda de uma zona não derruba a saída da outra.',c:[
 ['Duas subnets públicas em AZs diferentes',()=>cv().some(v=>new Set(snets(v).filter(isPub).map(s=>s.az)).size>1)],
 ['Duas subnets privadas em AZs diferentes, com saída por NAT',()=>cv().some(v=>new Set(snets(v).filter(natOf).map(s=>s.az)).size>1)],
 ['Cada subnet privada usa um NAT da própria AZ',()=>cv().some(v=>{const p=snets(v).filter(natOf);return new Set(p.map(s=>s.az)).size>1&&p.every(s=>{const n=by('subnets',natOf(s).subnet);return n.az===s.az&&isPub(n)})})]],
 h:'Você precisa de um NAT e de uma route table privada por AZ. Um único NAT custa menos, mas vira ponto único de falha e gera tráfego entre AZs.'},
{id:'sg',g:'Construir',t:'Security groups encadeados',d:'O banco aceita conexões só da aplicação, sem depender de IPs.',c:[
 ['Um security group libera 5432 a partir de outro security group',()=>S.sgs.some(g=>g.rules.some(r=>r.dir==='in'&&r.p==='tcp'&&pm(r,'tcp',5432)&&/^sg-/.test(r.src)&&r.src!==g.id))],
 ['A instância da aplicação alcança a do banco na porta 5432',()=>dbPair().length],
 ['O security group do banco não libera 5432 para nenhum CIDR',()=>dbPair().some(b=>b.sgs.every(g=>!by('sgs',g).rules.some(r=>r.dir==='in'&&!/^sg-/.test(r.src)&&pm(r,'tcp',5432)))&&b.sgs.some(g=>by('sgs',g).rules.some(r=>r.dir==='in'&&/^sg-/.test(r.src)&&r.src!==g&&pm(r,'tcp',5432))))]],
 h:'Crie um security group "app" e outro "db" (nomes iniciados por "sg-" são recusados). Na regra do banco, escolha a origem "Security group". A instância do banco precisa escutar na 5432.'},
{id:'nacl',g:'Construir',t:'Bloquear um IP com NACL',d:'O IP 203.0.113.10 está atacando seu site. Security group não tem regra de negação, então use uma NACL.',c:[
 ['Uma instância responde HTTP para a internet em geral',()=>S.instances.some(i=>web(i))],
 ['A mesma instância nega 203.0.113.10 pela NACL',()=>S.instances.some(i=>web(i)&&naclEval(naclOf(by('subnets',i.subnet)),'in','203.0.113.10','tcp',80)?.allow===false)]],
 h:'As regras são avaliadas em ordem crescente e a primeira que casa decide. O deny de 203.0.113.10/32 precisa ter número menor que o allow geral.'},
{id:'s3sec',g:'Construir',t:'Bucket seguro de produção',d:'O mínimo que uma auditoria espera de um bucket privado.',c:[
 ['Um bucket com Block Public Access totalmente ligado',()=>S.buckets.some(sec1)],['Versionamento ativo nele',()=>S.buckets.some(sec2)],['Uma regra de lifecycle',()=>S.buckets.some(sec3)],['Uma bucket policy que nega requisições sem TLS',()=>S.buckets.some(b=>sec3(b)&&denyTls(b))]],
 h:'No editor da bucket policy, há o modelo "Negar sem TLS": um Deny com a condição Bool aws:SecureTransport = false.'},
{id:'restore',g:'Construir',t:'Recuperar um objeto apagado',d:'Com versionamento, apagar só coloca um delete marker por cima.',c:[
 ['Crie um objeto em um bucket versionado',()=>S.buckets.some(b=>b.ver==='Enabled'&&b.obj.length)],['Apague o objeto e recupere-o removendo o delete marker',()=>S.buckets.some(b=>b.restored&&b.obj.some(o=>!o.vs[0].del))]],
 h:'Abra as versões do objeto e apague a versão marcada como delete marker. A anterior volta a ser a atual.'},
{id:'site',g:'Construir',t:'Site estático público',d:'O caso em que o acesso público é intencional.',c:[
 ['Bucket com hospedagem de site ativa e o arquivo de índice presente',()=>S.buckets.some(b=>b.web&&b.obj.some(o=>o.key===b.web.ix&&!o.vs[0].del))],
 ['Qualquer pessoa consegue ler os objetos',()=>S.buckets.some(b=>b.web&&can('anon','s3:GetObject',b,b.web.ix))],
 ['Ninguém sem credenciais consegue gravar, apagar ou listar',()=>S.buckets.some(b=>b.web&&can('anon','s3:GetObject',b,b.web.ix)&&['s3:PutObject','s3:DeleteObject','s3:ListBucket'].every(a=>!can('anon',a,b)))]],
 h:'Primeiro desligue o Block Public Access. Depois salve uma policy com Principal "*" e só s3:GetObject em arn:aws:s3:::bucket/*. Em produção, prefira CloudFront com o bucket privado.'},
{id:'role',g:'Construir',t:'Least privilege com role na EC2',d:'A instância lê um bucket sem chaves estáticas e sem poder fazer mais nada.',c:[
 ['Crie uma role confiável para o EC2 e associe a uma instância',()=>S.instances.some(i=>by('iam',i.role)?.trust==='ec2.amazonaws.com')],
 ['A role lê objetos de um bucket',()=>S.instances.some(i=>i.role&&S.buckets.some(b=>can(i.role,'s3:GetObject',b)))],
 ['A role não grava nem apaga objetos, e não lê outros buckets',()=>S.instances.some(i=>i.role&&S.buckets.some(b=>can(i.role,'s3:GetObject',b)&&!can(i.role,'s3:PutObject',b)&&!can(i.role,'s3:DeleteObject',b)&&!can(i.role,'s3:GetObject',{...b,name:'outro-bucket-qualquer',policy:''})))]],
 h:'Use uma política inline com s3:GetObject em arn:aws:s3:::seu-bucket/*. AmazonS3ReadOnlyAccess não passa, porque lê todos os buckets.'},
{id:'vpce',g:'Construir',t:'S3 sem passar pela internet',d:'Uma instância isolada acessa o S3 por um gateway endpoint, sem custo de NAT.',c:[
 ['Crie um gateway endpoint de S3 associado a uma route table',()=>S.vpces.some(e=>e.svc==='s3'&&e.rts.length)],['Uma instância sem rota para a internet lê um bucket',()=>S.instances.some(i=>!goes(i)&&S.buckets.some(b=>trace(i.id,b.id,'tcp',443).ok))]],
 h:'O endpoint só vale para as route tables que você selecionar. A instância também precisa de uma role com s3:GetObject.'},
{id:'inc-web',g:'Diagnosticar',t:'Incidente: o site não abre',d:'Alguém mexeu na rede e o site da VPC "incidente-web" parou. Há mais de uma causa.',c:[
 ['A instância web-1 responde HTTP para a internet',()=>incI('inc-web')&&web(incI('inc-web'))],['Sem expor a porta 22 para a internet',()=>incI('inc-web')&&web(incI('inc-web'))&&!web(incI('inc-web'),22)]],
 h:'Use "Testar rede" da internet para web-1 na porta 80. Ele para na primeira falha: corrija e teste de novo. São três causas.',
 go(){
  const v=A.vpc({name:'incidente-web',cidr:'10.50.0.0/16'});v.inc=this.id;const s=A.subnet({name:'web-a',vpc:v.id,cidr:'10.50.1.0/24',auto:true});A.igw({name:'incidente-igw',vpc:v.id});
  const r=A.rt({name:'web-rt',vpc:v.id});A.rtSubs(r.id,[s.id]);const g=A.sg({name:'web',desc:'HTTP do site',vpc:v.id});A.sgRule(g.id,{dir:'in',p:'tcp',a:80,src:'10.50.0.0/16'});
  const n=A.nacl({name:'web-nacl',vpc:v.id});A.naclRule(n.id,{n:100,dir:'in',p:'tcp',a:80,cidr:'0.0.0.0/0',allow:true});A.naclRule(n.id,{n:100,dir:'out',p:'tcp',a:443,cidr:'0.0.0.0/0',allow:true});A.naclSubs(n.id,[s.id]);
  A.instance({name:'web-1',subnet:s.id,sgs:[g.id]}).inc=this.id;
 }},
{id:'inc-nat',g:'Diagnosticar',t:'Incidente: worker sem saída',d:'O worker privado da VPC "incidente-nat" não baixa dependências, apesar de existir um NAT gateway.',c:[
 ['A instância worker-1 alcança a internet na porta 443',()=>incI('inc-nat')&&goes(incI('inc-nat'))],['O worker continua em subnet privada e sem IP público',()=>incI('inc-nat')&&goes(incI('inc-nat'))&&!incI('inc-nat').pub&&!isPub(by('subnets',incI('inc-nat').subnet))]],
 h:'Olhe em que subnet o NAT gateway está. Não dá para mover um NAT: crie outro no lugar certo e troque a rota.',
 go(){
  const v=A.vpc({name:'incidente-nat',cidr:'10.60.0.0/16'});v.inc=this.id;const p=A.subnet({name:'publica-a',vpc:v.id,cidr:'10.60.1.0/24',auto:true}),s=A.subnet({name:'privada-a',vpc:v.id,cidr:'10.60.2.0/24'}),g=A.igw({name:'incidente-nat-igw',vpc:v.id}),r=A.rt({name:'publica-rt',vpc:v.id}),t=A.rt({name:'privada-rt',vpc:v.id});
  A.route(r.id,'0.0.0.0/0',g.id);A.rtSubs(r.id,[p.id]);A.rtSubs(t.id,[s.id]);A.route(t.id,'0.0.0.0/0',A.nat({name:'nat-1',subnet:s.id}).id);A.instance({name:'worker-1',subnet:s.id,listen:''}).inc=this.id;
 }},
{id:'inc-iam',g:'Diagnosticar',t:'Incidente: AccessDenied no S3',d:'A role de relatórios recebe AccessDenied ao ler o bucket "relatorios-incidente".',c:[
 ['A role consegue ler objetos do bucket',()=>incIam((r,b)=>can(r,'s3:GetObject',b))],['A role consegue listar o bucket',()=>incIam((r,b)=>can(r,'s3:ListBucket',b))],
 ['Requisições sem TLS continuam negadas e a role não apaga objetos',()=>incIam((r,b)=>can(r,'s3:GetObject',b)&&!can(r,'s3:GetObject',b,'x',{tls:false})&&!can(r,'s3:DeleteObject',b))]],
 h:'Há um problema em cada lado: na política da role e na bucket policy. Use "Testar IAM" e leia o motivo de cada negação.',
 go(){
  const n='relatorios-incidente-'+hex(6),a='arn:aws:s3:::'+n,b=A.bucket({name:n});b.inc=true;A.put(b.id,'2026/fechamento.csv',30,'mes,total\n10,1200\n11,1350\n');
  A.policy(b.id,doc({Sid:'NegarSemTLS',Effect:'Deny',Principal:'*',Action:'s3:*',Resource:[a,a+'/*'],Condition:{Bool:{'aws:SecureTransport':'false'}}},{Sid:'NegarLeitura',Effect:'Deny',Principal:'*',Action:'s3:GetObject',Resource:a+'/*'}));
  const r=A.iam({kind:'role',name:'relatorios-role-'+hex(4)});r.inc=true;A.inline(r.id,'ler-relatorios',doc({Effect:'Allow',Action:['s3:GetObject','s3:ListBucket'],Resource:a}));
 }}
];
function clearInc(id){
 const o=S.vpcs.find(v=>v.inc===id);
 if(o){const u=inV('subnets',o.id).map(s=>s.id);S.instances=S.instances.filter(i=>!u.includes(i.subnet));S.nats=S.nats.filter(n=>!u.includes(n.subnet));A.del('vpcs',o.id)}
 if(id==='inc-iam'){const r=S.iam.filter(x=>x.inc).map(x=>x.id);S.instances.forEach(i=>{if(r.includes(i.role))i.role=''});S.buckets=S.buckets.filter(b=>!b.inc);S.iam=S.iam.filter(x=>!x.inc)}
}

/* ---- Terraform ---- */
function terraform(){
 const used={},names={},out=[],s=x=>JSON.stringify(String(x)).replace(/\$\{/g,'$$${');
 const T={vpcs:'aws_vpc',subnets:'aws_subnet',rts:'aws_route_table',igws:'aws_internet_gateway',nats:'aws_nat_gateway',sgs:'aws_security_group',nacls:'aws_network_acl',instances:'aws_instance',buckets:'aws_s3_bucket',vpces:'aws_vpc_endpoint',iam:'aws_iam_role'};
 const N=(t,r)=>{if(names[r.id])return names[r.id];const b=((r.name||t.replace('aws_','')).normalize('NFD').replace(/[\u0300-\u036f]/g,'').replace(/[^\w]+/g,'_').toLowerCase()).replace(/^(\d)/,'_$1');let n=b,i=2;while(used[t+n])n=b+'_'+i++;used[t+n]=1;return names[r.id]=n};
 const defV=id=>by('vpcs',id)?.def,skip=(c,r)=>c==='vpcs'?r.def:c==='igws'||c==='subnets'?defV(r.vpc):r.main||r.def;
 const ref=(c,id,a='id')=>{const r=by(c,id);if(!r||skip(c,r))return s(id);const t=r.kind==='user'?'aws_iam_user':T[c];return`${t}.${N(t,r)}.${a}`},list=(c,l)=>'['+l.map(i=>ref(c,i)).join(', ')+']';
 const X=(t,n,body)=>out.push(`resource "${t}" "${n}" {\n${body.filter(Boolean).map(l=>l.replace(/^/gm,'  ')).join('\n')}\n}`),B=(c,r,body)=>X(T[c],N(T[c],r),body);
 const tg=r=>r.name&&`tags = { Name = ${s(r.name)} }`,js=x=>`jsonencode(${JSON.stringify(JSON.parse(x),null,2).replace(/\$\{/g,'$$${')})`;
 const rt=o=>/^nat/.test(o.tgt)?['nat_gateway_id',ref('nats',o.tgt)]:['gateway_id',ref('igws',o.tgt)];
 S.vpcs.filter(v=>!v.def).forEach(v=>B('vpcs',v,[`cidr_block           = ${s(v.cidr)}`,`enable_dns_hostnames = ${v.dnsHost}`,tg(v)]));
 S.subnets.filter(x=>!skip('subnets',x)).forEach(x=>B('subnets',x,[`vpc_id                  = ${ref('vpcs',x.vpc)}`,`cidr_block              = ${s(x.cidr)}`,`availability_zone       = ${s(x.az)}`,`map_public_ip_on_launch = ${x.auto}`,tg(x)]));
 S.igws.filter(x=>!skip('igws',x)).forEach(x=>B('igws',x,[x.vpc&&`vpc_id = ${ref('vpcs',x.vpc)}`,tg(x)]));
 S.nats.forEach(x=>{const n=N(T.nats,x);X('aws_eip',n,['domain = "vpc"']);B('nats',x,[`allocation_id = aws_eip.${n}.id`,`subnet_id     = ${ref('subnets',x.subnet)}`,tg(x)])});
 S.rts.filter(r=>!r.main).forEach(r=>{const n=N(T.rts,r);B('rts',r,[`vpc_id = ${ref('vpcs',r.vpc)}`,...r.routes.map(o=>{const[k,v]=rt(o);return`route {\n  cidr_block = ${s(o.dst)}\n  ${k} = ${v}\n}`}),tg(r)]);r.subs.forEach((u,i)=>X('aws_route_table_association',`${n}_${i+1}`,[`route_table_id = ${ref('rts',r.id)}`,`subnet_id      = ${ref('subnets',u)}`]))});
 S.rts.filter(r=>r.main&&!defV(r.vpc)).forEach((r,i)=>r.routes.forEach((o,j)=>{const[k,v]=rt(o);X('aws_route',`main_${i+1}_${j+1}`,[`route_table_id         = ${ref('vpcs',r.vpc,'main_route_table_id')}`,`destination_cidr_block = ${s(o.dst)}`,`${k} = ${v}`])}));
 S.vpces.forEach(e=>B('vpces',e,[`vpc_id            = ${ref('vpcs',e.vpc)}`,`service_name      = "com.amazonaws.${REG}.${e.svc}"`,`vpc_endpoint_type = "Gateway"`,`route_table_ids   = ${list('rts',e.rts)}`,tg(e)]));
 S.sgs.filter(g=>!g.def).forEach(g=>{const n=N(T.sgs,g);B('sgs',g,[`name        = ${s(g.name)}`,`description = ${s(g.desc)}`,`vpc_id      = ${ref('vpcs',g.vpc)}`]);
  g.rules.forEach((r,i)=>X(`aws_vpc_security_group_${r.dir==='in'?'ingress':'egress'}_rule`,`${n}_${i+1}`,[`security_group_id = ${ref('sgs',g.id)}`,`ip_protocol       = ${s(r.p)}`,...(r.p==='-1'?[]:[`from_port         = ${r.a??-1}`,`to_port           = ${r.b??-1}`]),/^sg-/.test(r.src)?`referenced_security_group_id = ${ref('sgs',r.src)}`:`cidr_ipv4         = ${s(r.src)}`]))});
 S.nacls.filter(n=>!n.def).forEach(n=>B('nacls',n,[`vpc_id     = ${ref('vpcs',n.vpc)}`,`subnet_ids = ${list('subnets',n.subs)}`,...n.rules.map(r=>`${r.dir==='in'?'ingress':'egress'} {\n  rule_no    = ${r.n}\n  action     = "${r.allow?'allow':'deny'}"\n  protocol   = "${r.p}"\n  cidr_block = "${r.cidr}"\n  from_port  = ${r.a??0}\n  to_port    = ${r.b??0}${r.p==='icmp'?'\n  icmp_type  = -1\n  icmp_code  = -1':''}\n}`),tg(n)]));
 S.iam.forEach(e=>{const t='aws_iam_'+e.kind,n=N(t,e);
  X(t,n,[`name = ${s(e.name)}`,e.kind==='role'&&`assume_role_policy = jsonencode({\n  Version = "2012-10-17"\n  Statement = [{\n    Effect    = "Allow"\n    Action    = ${/^pods/.test(e.trust)?'["sts:AssumeRole", "sts:TagSession"]':'"sts:AssumeRole"'}\n    Principal = { Service = "${e.trust}" }\n  }]\n})`]);
  e.managed.forEach((m,i)=>X(t+'_policy_attachment',`${n}_${i+1}`,[`${e.kind}       = ${t}.${n}.name`,`policy_arn = "arn:aws:iam::aws:policy/${m}"`]));
  e.inline.forEach((p,i)=>X(t+'_policy',`${n}_${i+1}`,[`name   = ${s(p.name)}`,`${e.kind}   = ${t}.${n}.name`,`policy = ${js(p.doc)}`]));
  if(S.instances.some(i=>i.role===e.id))X('aws_iam_instance_profile',n,[`name = ${s(e.name)}`,`role = ${t}.${n}.name`])});
 if(S.instances.length)out.push('data "aws_ssm_parameter" "al2023" {\n  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"\n}');
 S.instances.forEach(i=>B('instances',i,['ami                         = data.aws_ssm_parameter.al2023.value',`instance_type               = "${i.type}"`,`subnet_id                   = ${ref('subnets',i.subnet)}`,`vpc_security_group_ids      = ${list('sgs',i.sgs)}`,`associate_public_ip_address = ${i.wantPub}`,by('iam',i.role)&&`iam_instance_profile        = aws_iam_instance_profile.${N('aws_iam_role',by('iam',i.role))}.name`,tg(i)]));
 S.buckets.forEach(b=>{const n=N(T.buckets,b),id=`bucket = aws_s3_bucket.${n}.id`;B('buckets',b,[`bucket = ${s(b.name)}`]);
  X('aws_s3_bucket_public_access_block',n,[id,...['block_public_acls','ignore_public_acls','block_public_policy','restrict_public_buckets'].map((k,i)=>`${k} = ${b.bpa[i]}`)]);
  if(b.ver)X('aws_s3_bucket_versioning',n,[id,`versioning_configuration {\n  status = "${b.ver}"\n}`]);
  if(b.enc!=='AES256')X('aws_s3_bucket_server_side_encryption_configuration',n,[id,`rule {\n  apply_server_side_encryption_by_default {\n    sse_algorithm = "aws:kms"\n  }\n}`]);
  if(b.policy)X('aws_s3_bucket_policy',n,[id,`policy = ${js(b.policy)}`,`depends_on = [aws_s3_bucket_public_access_block.${n}]`]);
  if(b.life.length)X('aws_s3_bucket_lifecycle_configuration',n,[id,...b.life.map(l=>`rule {\n  id     = ${s(l.name)}\n  status = "Enabled"\n  filter {\n    prefix = ${s(l.prefix)}\n  }${l.days?`\n  transition {\n    days          = ${l.days}\n    storage_class = "${l.cls}"\n  }`:''}${l.exp?`\n  expiration {\n    days = ${l.exp}\n  }`:''}${l.nc?`\n  noncurrent_version_expiration {\n    noncurrent_days = ${l.nc}\n  }`:''}\n}`)]);
  if(b.web)X('aws_s3_bucket_website_configuration',n,[id,`index_document {\n  suffix = ${s(b.web.ix)}\n}`,b.web.er&&`error_document {\n  key = ${s(b.web.er)}\n}`])});
 return`terraform {\n  required_providers {\n    aws = {\n      source = "hashicorp/aws"\n    }\n  }\n}\n\nprovider "aws" {\n  region = "${REG}"\n}\n\n`+(out.join('\n\n')||'# Crie recursos no console para ver o código aqui.');
}

/* ---- exportar solução: texto pronto para colar em um LLM ---- */
const LAB_KIND={publica:'net',nat:'net',multiaz:'net',sg:'net',nacl:'net',s3sec:'s3',restore:'s3',site:'s3'};
// Os recursos não guardam para qual laboratório foram criados; esta é a seleção inicial, que a pessoa pode ajustar.
function exportPick(id){
 const l=LABS.find(x=>x.id===id),k=LAB_KIND[id]||'all',ids=a=>a.map(x=>x.id);
 if(l.go)return[...ids(S.vpcs.filter(v=>v.inc===id)),...(id==='inc-iam'?ids([...S.buckets,...S.iam].filter(x=>x.inc)):[])];
 const v=k==='s3'?[]:S.vpcs.filter(v=>!v.inc&&(!v.def||[...S.instances,...S.nats].some(i=>vpcOf(i)===v.id)));
 const roles=S.instances.filter(i=>v.some(x=>x.id===vpcOf(i))).map(i=>i.role);
 return[...ids(v),...(k==='net'?[]:ids(S.buckets.filter(b=>!b.inc))),...ids(S.iam.filter(x=>!x.inc&&(k==='all'||roles.includes(x.id))))];
}
function exportConfig(pick){
 const on=x=>pick.includes(x.id),ref=(c,id)=>{const r=by(c,id);return r?{id,name:r.name||null}:{id,missing:true}},base=r=>({id:r.id,name:r.name||null});
 const pt=r=>r.p==='-1'||r.p==='icmp'?'all':r.a===r.b?String(r.a):`${r.a}-${r.b}`,pp=r=>r.p==='-1'?'all':r.p;
 const vpcs=S.vpcs.filter(on).map(v=>{
  const sn=inV('subnets',v.id),mine=x=>vpcOf(x)===v.id;
  return{...base(v),cidr_block:v.cidr,is_default:v.def,enable_dns_hostnames:v.dnsHost,
   internet_gateway:S.igws.filter(g=>g.vpc===v.id).map(base)[0]||null,
   subnets:sn.map(s=>({...base(s),cidr_block:s.cidr,availability_zone:s.az,map_public_ip_on_launch:s.auto,has_route_to_internet_gateway:isPub(s),route_table:ref('rts',rtOf(s).id),network_acl:ref('nacls',naclOf(s).id)})),
   route_tables:inV('rts',v.id).map(r=>({...base(r),is_main:r.main,associated_subnets:r.subs.map(s=>ref('subnets',s)),routes:[{destination:v.cidr,target:'local'},...S.vpces.filter(e=>e.rts.includes(r.id)).map(e=>({destination:`prefix list: ${e.svc}`,target:e.id})),...r.routes.map(o=>({destination:o.dst,target:o.tgt,status:alive(o.tgt)?'active':'blackhole'}))]})),
   nat_gateways:S.nats.filter(mine).map(n=>({...base(n),subnet:ref('subnets',n.subnet),public_ip:n.ip})),
   gateway_endpoints:inV('vpces',v.id).map(e=>({...base(e),service:e.svc,route_tables:e.rts.map(r=>ref('rts',r))})),
   security_groups:inV('sgs',v.id).map(g=>{const f=d=>g.rules.filter(r=>r.dir===d).map(r=>({protocol:pp(r),ports:pt(r),[d==='in'?'source':'destination']:/^sg-/.test(r.src)?ref('sgs',r.src):r.src}));return{...base(g),description:g.desc,is_default:!!g.def,inbound:f('in'),outbound:f('out')}}),
   network_acls:inV('nacls',v.id).map(n=>{const f=d=>[...n.rules.filter(r=>r.dir===d).sort((a,b)=>a.n-b.n).map(r=>({rule_number:r.n,action:r.allow?'allow':'deny',protocol:pp(r),ports:pt(r),cidr:r.cidr})),{rule_number:'*',action:'deny',protocol:'all',ports:'all',cidr:'0.0.0.0/0'}];return{...base(n),is_default:!!n.def,associated_subnets:n.subs.map(s=>ref('subnets',s)),inbound:f('in'),outbound:f('out')}}),
   instances:S.instances.filter(mine).map(i=>({...base(i),state:i.state,instance_type:i.type,subnet:ref('subnets',i.subnet),private_ip:i.priv,public_ip:i.pub||null,security_groups:i.sgs.map(g=>ref('sgs',g)),iam_role:i.role?ref('iam',i.role):null,listening_ports:i.listen}))};
 });
 const loose=S.igws.filter(g=>!g.vpc).map(base);
 return{region:REG,vpcs,...(vpcs.length&&loose.length?{detached_internet_gateways:loose}:{}),
  s3_buckets:S.buckets.filter(on).map(b=>({name:b.name,versioning:b.ver||'Disabled',default_encryption:b.enc==='AES256'?'SSE-S3':'SSE-KMS',block_public_access:{BlockPublicAcls:b.bpa[0],IgnorePublicAcls:b.bpa[1],BlockPublicPolicy:b.bpa[2],RestrictPublicBuckets:b.bpa[3]},bucket_policy:b.policy?JSON.parse(b.policy):null,
   lifecycle_rules:b.life.map(r=>({name:r.name,prefix:r.prefix,...(r.days?{transition:{days:r.days,storage_class:r.cls}}:{}),...(r.exp?{expiration_days:r.exp}:{}),...(r.nc?{noncurrent_expiration_days:r.nc}:{})})),static_website:b.web?{index_document:b.web.ix,error_document:b.web.er||null}:null,
   objects:b.obj.map(o=>({key:o.key,versions:o.vs.map(v=>v.del?{version_id:v.id,delete_marker:true}:{version_id:v.id,size_bytes:v.size,storage_class:v.cls})}))})),
  iam:S.iam.filter(on).map(x=>({type:x.kind,name:x.name,...(x.trust?{trusted_service:x.trust}:{}),managed_policies:x.managed,inline_policies:x.inline.map(p=>({name:p.name,document:JSON.parse(p.doc)}))}))};
}
function exportTests(pick){
 const out=[],add=(t,r)=>out.push(`- ${t}: ${r.ok?'alcançável':`bloqueado em "${r.st.at(-1).t}". ${r.st.at(-1).d}`}`);
 for(const i of S.instances.filter(i=>pick.includes(vpcOf(i)))){
  for(const p of i.listen)add(`Internet → ${nm(i)}, TCP ${p}`,trace('internet',i.id,'tcp',p));
  add(`${nm(i)} → internet, TCP 443`,trace(i.id,'internet','tcp',443));
  for(const o of S.instances)if(o!==i&&vpcOf(o)===vpcOf(i))for(const p of o.listen)add(`${nm(i)} → ${nm(o)}, TCP ${p}`,trace(i.id,o.id,'tcp',p));
  for(const b of S.buckets)if(pick.includes(b.id))add(`${nm(i)} → S3 ${b.name}, s3:GetObject`,trace(i.id,b.id,'tcp',443));
 }
 return out.length>40?[...out.slice(0,40),`- Outros ${out.length-40} testes foram omitidos.`]:out;
}
function exportText(id,pick,ask=''){
 const l=LABS.find(x=>x.id===id),ok=l.c.map(c=>!!c[1]()),n=ok.filter(Boolean).length,t=exportTests(pick);
 return`# Minha solução para um laboratório de AWS

## O que eu quero de você

${ask.trim()||'Revise a minha solução como um engenheiro de nuvem experiente. Diga se ela resolve o desafio, o que está errado ou arriscado, o que eu mudaria em produção e quais conceitos eu deveria estudar melhor. Explique o porquê de cada ponto.'}

## Contexto: a aplicação

Fiz este exercício no Console de treino, um simulador de estudo que roda no navegador e imita o console da AWS. Nada foi criado em uma conta real. A proposta é praticar VPC, EC2, S3 e IAM sem custo: eu crio os recursos, testo a rede e as permissões, e o simulador confere os passos de cada laboratório.

Leve em conta as simplificações:

- Só existem estes serviços: VPC, subnets, route tables, internet e NAT gateways, gateway endpoints (S3 e DynamoDB), security groups, NACLs, EC2, S3 e IAM. ALB/NLB, EBS, peering, Transit Gateway e endpoints de interface não são simulados, então não estarão na configuração.
- A região é sempre ${REG}, com 3 zonas de disponibilidade, e só há IPv4.
- "listening_ports" representa os processos que estariam rodando na instância. Não é uma configuração da AWS.
- "has_route_to_internet_gateway" é calculado pelo simulador a partir das rotas.

## O desafio: ${l.t}

Tipo: ${l.g==='Construir'?'construir do zero':'diagnosticar um ambiente que já veio com defeitos'}.

${l.d}

Dica oferecida pelo simulador: ${l.h}

### Passos, conferidos pelo simulador (${n} de ${ok.length} atendidos agora)

${l.c.map((c,i)=>`- [${ok[i]?'x':' '}] ${c[0]}`).join('\n')}

A conferência olha a conta inteira, não só os recursos listados abaixo.${S.done[id]&&n<ok.length?' Este laboratório já foi concluído antes, e os recursos mudaram desde então.':''}

## Testes de rede calculados pelo simulador

${t.join('\n')||'Nenhuma instância na seleção exportada.'}

## Configuração da solução

O conteúdo dos objetos do S3 não foi incluído.

\`\`\`json
${JSON.stringify(exportConfig(pick),null,2)}
\`\`\`
`;
}
