'use strict';
const t = require('node:test');
const a = require('node:assert/strict');
const {inspectGroupAdmin} = require('../../src/js/adapters/whatsapp/odisseu-group-admin.cjs');

const gid = '12345-98765@g.us';
const phone = '51001@c.us';
const lid = '72037@lid';
const self = '51002@c.us';
const selfLid = '90049@lid';
const member = (id, admin = false, owner = false) => ({id:{_serialized:id},isAdmin:admin,isSuperAdmin:owner});
function mock(participants, options = {}) {
  const chat = {id:{_serialized:options.group || gid},participants};
  const message = {
    from:gid,author:options.actor || phone,
    client:{info:{wid:{_serialized:self}},getContactLidAndPhone:options.resolve},
    getChat:options.chat || (async () => chat),
  };
  return message;
}

t('um admin e o dono do grupo são reconhecidos por ID atual, sem consulta de aliases', async () => {
  for (const flags of [[true,false],[false,true]]) {
    const m = mock([member(phone,...flags)],{resolve:()=>a.fail('exact membership is sufficient')});
    a.equal((await inspectGroupAdmin(m)).actor,'admin');
  }
});

t('cruza o par oficial nos dois sentidos, inclusive para conferir o cargo do bot', async () => {
  const resolve = async ids => ids[0] === self ? [{lid:selfLid,pn:self}] : [{lid,pn:phone}];
  const first = await inspectGroupAdmin(mock([member(lid,true),member(selfLid,true)], {resolve}),{checkBot:true});
  a.equal(first.actor,'admin');
  a.equal(first.bot,'admin');
  const second = await inspectGroupAdmin(mock([member(phone,true)],{resolve,actor:lid}));
  a.equal(second.actor,'admin');
});

t('o cargo atual prevalece, inclusive para pessoa que perdeu o cargo', async () => {
  const m = mock([member(phone,false)],{resolve:()=>a.fail('denial must not consult alternatives')});
  a.equal((await inspectGroupAdmin(m)).actor,'not-admin');
  const viaAlias = mock([member(lid,false)],{resolve:async()=>[{lid,pn:phone}]});
  a.equal((await inspectGroupAdmin(viaAlias)).actor,'not-admin');
});

t('falha de verificação não concede acesso nem afirma que a pessoa deixou de ser admin', async () => {
  const other = '51003@c.us';
  const cases = [
    mock([member(other,true)],{resolve:async()=>{throw Error('whatsapp unavailable');}}),
    mock([{id:{_serialized:phone}}]),
    mock([member(lid,true)],{resolve:async()=>[{lid,pn:other}]}),
    mock([member(phone,true),member(phone,false)]),
  ];
  for (const message of cases) a.equal((await inspectGroupAdmin(message)).actor,'unavailable');
});

t('a lista deve pertencer ao grupo e estar disponível; tenta novamente em falhas transitórias', async () => {
  let reads = 0;
  const retry = mock([], {chat:async()=> {
    if (++reads < 2) throw Error('temporarily offline');
    return {id:{_serialized:gid},participants:[member(phone,true)]};
  }});
  a.equal((await inspectGroupAdmin(retry)).actor,'admin');
  a.equal(reads,2);
  a.equal((await inspectGroupAdmin(mock([member(phone,true)],{group:'34567@g.us'}))).actor,'unavailable');
  a.equal((await inspectGroupAdmin(mock([]))).actor,'unavailable');
});

t('o bot precisa do cargo para remoção e a lista explícita de operadores é preservada', async () => {
  const noBotRole = await inspectGroupAdmin(mock([member(phone,true),member(self,false)]),{checkBot:true});
  a.equal(noBotRole.actor,'admin');
  a.equal(noBotRole.bot,'not-admin');
  const dm = {from:phone};
  a.equal((await inspectGroupAdmin(dm)).actor,'not-admin');
  a.equal((await inspectGroupAdmin(dm,{configured:[phone]})).actor,'admin');
  a.equal((await inspectGroupAdmin(dm,{configured:[phone],requireGroup:true})).actor,'not-admin');
  const configured = await inspectGroupAdmin(mock([member(self,false)]),{configured:[phone],checkBot:true});
  a.equal(configured.actor,'admin');
  a.equal(configured.bot,'not-admin');
});

t('normaliza Wid estruturado no autor, grupo e participante sem recorrer ao .env', async () => {
  const m=mock([{id:{user:'51001',server:'c.us'},isAdmin:true,isSuperAdmin:false}],
    {actor:{user:'51001',server:'c.us'}});
  m.from={user:'12345-98765',server:'g.us'};
  a.equal((await inspectGroupAdmin(m)).actor,'admin');
});

t('atualiza só o grupo do comando quando a lista comum não reconhece o admin', async () => {
  const m=mock([member('51003@c.us',true)]);
  let refreshes=0;
  m.client.pupPage={evaluate:async (_reader,group)=>{
    a.equal(group,gid);
    refreshes++;
    return {id:group,participants:[member(phone,true)]};
  }};
  a.equal((await inspectGroupAdmin(m)).actor,'admin');
  a.equal(refreshes,1);
  m.client.pupPage.evaluate=async (_reader,group)=>({id:group,participants:[member(phone,false)]});
  a.equal((await inspectGroupAdmin(m)).actor,'not-admin');
});

t('não reabre cargo negado ou contraditório via uma leitura alternativa', async () => {
  const cases=[
    [member(phone,false)],
    [member(phone,true),member(phone,false)],
  ];
  for (const participants of cases) {
    const m=mock(participants);
    m.client.pupPage={evaluate:()=>a.fail('do not override denial or inconsistent roles')};
    a.equal((await inspectGroupAdmin(m)).actor, participants.length===1?'not-admin':'unavailable');
  }
});

t('metadados de outro grupo ou indisponíveis não concedem permissão', async () => {
  const m=mock([member('51003@c.us',true)]);
  m.client.pupPage={evaluate:async()=>({id:'55555-66666@g.us',participants:[member(phone,true)]})};
  a.equal((await inspectGroupAdmin(m)).actor,'unavailable');
});

t('o adaptador consulta o cargo no metadado atualizado, mesmo quando a primeira leitura não o tem', async () => {
  const m=mock([member('51003@c.us',true)]);
  const previous=global.window;
  let refreshed=false;
  const snapshot=()=>({
    id:{_serialized:gid},
    ...(refreshed ? {
      groupMetadata:{serialize:()=>({participants:
        [{id:{user:'51001',server:'c.us'},isAdmin:true,isSuperAdmin:false}]})}
    } : {}),
  });
  global.window={
    WWebJS:{getChat:async(id,options)=>{
      a.equal(id,gid);
      a.deepEqual(options,{getAsModel:false});
      return snapshot();
    }},
    require:name=>{
      a.equal(name,'WAWebGroupQueryJob');
      return {queryAndUpdateGroupMetadataById:async({id})=>{a.equal(id,gid);refreshed=true;}};
    },
  };
  try {
    m.client.pupPage={evaluate:async(fn,group)=>fn(group)};
    a.equal((await inspectGroupAdmin(m)).actor,'admin');
    a.equal(refreshed,true);
  } finally {
    if(previous===undefined) delete global.window;
    else global.window=previous;
  }
});

t('consultas simultâneas podem dividir só a leitura em andamento, sem preservar cargo antigo', async () => {
  const m=mock([member('51003@c.us',true)]);
  let calls=0;
  let role=true;
  m.client.pupPage={evaluate:async(_fn,id)=>{
    calls++;
    await new Promise(resolve=>setTimeout(resolve,10));
    return {id,participants:[member(phone,role)]};
  }};
  const first=await Promise.all([inspectGroupAdmin(m),inspectGroupAdmin(m)]);
  a.deepEqual(first.map(r=>r.actor),['admin','admin']);
  a.equal(calls,1);
  role=false;
  a.equal((await inspectGroupAdmin(m)).actor,'not-admin');
  a.equal(calls,2);
});

t('ban atualiza metadados quando autor é admin mas o cargo do bot está ausente', async () => {
  const m=mock([member(phone,true)]);
  const original=await m.getChat();
  original.removeParticipants=()=>a.fail('authorization must not remove anyone');
  let reads=0;
  m.client.pupPage={evaluate:async (_reader,group)=>{
    if (!group) return null; // self accessor unavailable; official contact fallback
    reads++;
    return {id:group,participants:[member(phone,true),member(selfLid,true)]};
  }};
  m.client.getContactLidAndPhone=async ids=>ids[0]===self?[{pn:self,lid:selfLid}]:[];
  const result=await inspectGroupAdmin(m,{checkBot:true,requireGroup:true});
  a.equal(result.actor,'admin');
  a.equal(result.bot,'admin');
  a.equal(result.chat,original);
  a.equal(reads,1);
  m.client.pupPage.evaluate=async (_reader,group)=>({id:group,participants:[member(phone,false),member(self,true)]});
  a.equal((await inspectGroupAdmin(m,{checkBot:true})).actor,'not-admin');
});

t('ban não transforma cargo do bot negado ou contraditório em autorização por refresh', async () => {
  for(const participants of [[member(phone,true),member(self,false)],
    [member(phone,true),member(self,true),member(self,false)]]) {
    const m=mock(participants);
    m.client.pupPage={evaluate:()=>a.fail('no refresh after bot denial')};
    const result=await inspectGroupAdmin(m,{checkBot:true});
    a.notEqual(result.bot,'admin');
  }
});

t('alvo do ban exige participante único e mapeamento oficial no mesmo grupo', async () => {
  const {resolveGroupMember}=require('../../src/js/adapters/whatsapp/odisseu-group-admin.cjs');
  const m=mock([member(phone,true),member(self,true),member(lid)]);
  m.client.getContactLidAndPhone=async ids=>ids[0]==='51009@c.us'?[{pn:'51009@c.us',lid}]:[];
  const verified=await inspectGroupAdmin(m,{checkBot:true});
  a.equal(await resolveGroupMember(m,verified,'51009@c.us'),lid);
  a.equal(await resolveGroupMember(m,verified,'9999@c.us'),null);
  a.equal(await resolveGroupMember(m,verified,gid),null);
  a.equal(await resolveGroupMember(m,{...verified,bot:'not-admin'},lid),null);
  a.equal(await resolveGroupMember({...m,from:'456@g.us'},verified,lid),null);
  a.equal(await resolveGroupMember(m,{...verified,participants:[member(lid),member(lid)]},lid),null);
});

t('status 200 precisa de confirmação posterior do grupo sem PN/LID do alvo', async () => {
  const {confirmGroupRemoval}=require('../../src/js/adapters/whatsapp/odisseu-group-admin.cjs');
  const m=mock([member(phone,true),member(self,true),member(lid)]);
  m.client.getContactLidAndPhone=async()=>[{pn:'51009@c.us',lid}];
  const verified=await inspectGroupAdmin(m,{checkBot:true});
  let entries=[member(phone,true),member(self,true),member('51009@c.us')];
  m.client.pupPage={evaluate:async(_fn,id)=>({id,participants:entries})};
  a.equal(await confirmGroupRemoval(m,verified,'51009@c.us',lid),false);
  entries=[member(phone,true),member(self,true)];
  a.equal(await confirmGroupRemoval(m,verified,'51009@c.us',lid),true);
  m.client.getContactLidAndPhone=async()=>[];
  a.equal(await confirmGroupRemoval(m,verified,'51009@c.us',lid),false);
});

t('ban reconhece o LID da própria sessão sem depender de consulta de contatos', async () => {
  const m=mock([member(phone,true),member(selfLid,true)]);
  m.client.getContactLidAndPhone=async()=>[];
  const previous=global.window;
  global.window={require:name=>{
    a.equal(name,'WAWebUserPrefsMeUser');
    return {getMaybeMePnUser:()=>({user:'51002',server:'c.us'}),
      getMaybeMeLidUser:()=>({_serialized:selfLid})};
  }};
  try {
    m.client.pupPage={evaluate:async(fn,...args)=>args.length ? null : fn()};
    const result=await inspectGroupAdmin(m,{checkBot:true,requireGroup:true});
    a.equal(result.actor,'admin');
    a.equal(result.bot,'admin');
  } finally {
    if(previous===undefined) delete global.window;
    else global.window=previous;
  }
});

t('ban mantém a negativa do bot e rejeita identidades próprias contraditórias ou de sessão trocada', async () => {
  const cases=[
    {entries:[member(phone,true),member(self,true),member(selfLid,false)],
     own:{pn:self,lid:selfLid}, expected:'unavailable'},
    {entries:[member(phone,true),member(self,false),member(selfLid,true)],
     own:{pn:self,lid:selfLid}, expected:'not-admin'},
    {entries:[member(phone,true),member(selfLid,true)],
     own:{pn:'59999@c.us',lid:selfLid}, expected:'unavailable'},
    {entries:[member(phone,true),member(selfLid,true)],
     own:{pn:self,lid:'90049@c.us'}, expected:'unavailable'},
    {entries:[member(phone,true),member(selfLid,false)],
     own:{pn:self,lid:selfLid}, expected:'not-admin'},
  ];
  for(const {entries,own,expected} of cases){
    const m=mock(entries,{resolve:async()=>[]});
    m.client.pupPage={evaluate:async(_fn,group)=>group?{id:group,participants:entries}:own};
    const result=await inspectGroupAdmin(m,{checkBot:true,requireGroup:true});
    a.equal(result.actor,'admin');
    a.equal(result.bot,expected);
  }
});

t('ban não usa identidades próprias para liberar autor comum e não adivinha aliases', async () => {
  const m=mock([member(phone,false),member(selfLid,true)]);
  m.client.pupPage={evaluate:()=>a.fail('actor denied before any bot query')};
  const result=await inspectGroupAdmin(m,{checkBot:true});
  a.equal(result.actor,'not-admin');
  a.equal(result.bot,'unavailable');
  const missing=mock([member(phone,true),member('51002@lid',true)],{resolve:async()=>[]});
  missing.client.pupPage={evaluate:async()=>null};
  a.equal((await inspectGroupAdmin(missing,{checkBot:true})).bot,'unavailable');
});

t('ban completa PN/LID ausente da própria sessão somente pelo mapeamento oficial', async () => {
  for (const [cached, alternative, snapshot] of [
    [self, selfLid, {pn:self,lid:null}],
    [selfLid, self, {pn:null,lid:selfLid}],
  ]) {
    const m=mock([member(phone,true),member(alternative,true)]);
    m.client.info.wid={_serialized:cached};
    m.client.pupPage={evaluate:async(_fn,group)=>group?{id:group,participants:(await m.getChat()).participants}:snapshot};
    m.client.getContactLidAndPhone=async ids=>{a.deepEqual(ids,[cached]);return [{pn:self,lid:selfLid}]};
    const r=await inspectGroupAdmin(m,{checkBot:true,requireGroup:true});
    a.equal(r.actor,'admin');
    a.equal(r.bot,'admin');
    a.equal(r.chat,await m.getChat());
  }
});
t('ban mantém recusa com par parcial sem mapeamento, mapeamento incorreto ou cargo negado', async () => {
  for (const [role,mapping,expected] of [
    [true,[], 'unavailable'],
    [true,[{pn:'59999@c.us',lid:selfLid}], 'unavailable'],
    [false,[{pn:self,lid:selfLid}], 'not-admin'],
    [undefined,[{pn:self,lid:selfLid}], 'unavailable'],
  ]) {
    const other={id:{_serialized:selfLid}};
    if(role!==undefined){other.isAdmin=role;other.isSuperAdmin=false;}
    const m=mock([member(phone,true),other]);
    m.client.pupPage={evaluate:async(_fn,group)=>group?{id:group,participants:(await m.getChat()).participants}:{pn:self,lid:null}};
    m.client.getContactLidAndPhone=async()=>mapping;
    const r=await inspectGroupAdmin(m,{checkBot:true});
    a.equal(r.bot,expected);
  }
});
t('ban não usa outra consulta quando a sessão já confirmou duas identidades divergentes', async () => {
  const m=mock([member(phone,true),member('55555@lid',true)]);
  m.client.pupPage={evaluate:async(_fn,group)=>group?{id:group,participants:(await m.getChat()).participants}:{pn:self,lid:selfLid}};
  m.client.getContactLidAndPhone=async()=>a.fail('do not override complete self identity');
  a.equal((await inspectGroupAdmin(m,{checkBot:true})).bot,'unavailable');
});

t('ban usa o cargo nativo do próprio grupo quando os aliases não conseguem confirmar a sessão', async () => {
  const m=mock([member(phone,true),member(selfLid,true)],{resolve:async()=>[]});
  const previous=global.window;let refreshCount=0,roleReads=0;const group=await m.getChat();group.removeParticipants=()=>a.fail('read-only role verification');
  global.window={require:name=>{
    if(name==='WAWebUserPrefsMeUser')return {getMaybeMePnUser:()=>({_serialized:self}),getMaybeMeLidUser:()=>null};
    a.equal(name,'WAWebGroupQueryJob');return {queryAndUpdateGroupMetadataById:async({id})=>{a.equal(id,gid);refreshCount++;}};
  },WWebJS:{getChat:async (id,opts)=>{a.equal(id,gid);a.deepEqual(opts,{getAsModel:false});return {id:{_serialized:gid},groupMetadata:{serialize:()=>({participants:[member(phone,true),member(selfLid,true)]})},iAmAdmin(){a.ok(refreshCount>0);roleReads++;return true;}};}}};
  try{m.client.pupPage={evaluate:async(fn,...args)=>fn(...args)};const r=await inspectGroupAdmin(m,{checkBot:true,requireGroup:true});a.equal(r.actor,'admin');a.equal(r.bot,'admin');a.equal(r.chat,group);a.equal(refreshCount,1);a.equal(roleReads,1);}finally{if(previous===undefined)delete global.window;else global.window=previous;}
});

t('cargo nativo não substitui negação, inconsistência de sessão ou grupo incorreto',async()=>{
 for(const scenario of [
  {own:{pn:self,lid:null},entries:[member(phone,true),member(selfLid,true)],native:false,expected:'not-admin'},
  {own:{pn:self,lid:null},entries:[member(phone,true),member(selfLid,true)],native:null,expected:'unavailable'},
  {own:{pn:'59999@c.us',lid:selfLid},entries:[member(phone,true),member(selfLid,true)],native:true,expected:'unavailable'},
  {own:{pn:self,lid:null},entries:[member(phone,true),member(selfLid,true)],native:true,other:true,expected:'unavailable'},
  {own:{pn:self,lid:null},entries:[member(phone,true),member(self,false)],native:true,expected:'not-admin'}]){
  const m=mock(scenario.entries,{resolve:async()=>[]});m.client.pupPage={evaluate:async(_fn,group)=>group?{id:scenario.other?'99999-88888@g.us':group,participants:scenario.entries,selfAdmin:scenario.native}:scenario.own};
  a.equal((await inspectGroupAdmin(m,{checkBot:true})).bot,scenario.expected);
 }
});

t('ausência de uma namespace não equivale a contradição da sessão atual; par oficial contraditório recusa',async()=>{
 for(const [mapping,expected] of [[[], 'admin'],[[{pn:self,lid:selfLid}],'admin'],[[{pn:self,lid:'99999@lid'}],'unavailable']]){
  const m=mock([member(phone,true),member(selfLid,true)],{resolve:async()=>mapping});m.client.pupPage={evaluate:async(_fn,group)=>group?{id:group,participants:(await m.getChat()).participants}:{pn:null,lid:selfLid}};
  a.equal((await inspectGroupAdmin(m,{checkBot:true})).bot,expected);
 }
});

t('uma confirmação nativa jamais supera uma linha do bot explicitamente negada na leitura atualizada',async()=>{
 const m=mock([member(phone,true)],{resolve:async()=>[]});m.client.pupPage={evaluate:async(_fn,group)=>group?{id:group,participants:[member(phone,true),member(self,false)],selfAdmin:true}:{pn:self,lid:null}};
 a.equal((await inspectGroupAdmin(m,{checkBot:true})).bot,'not-admin');
 m.client.pupPage={evaluate:async(_fn,group)=>group?{id:group,participants:[member(phone,true),member(self,true)],selfAdmin:false}:{pn:self,lid:null}};
 a.equal((await inspectGroupAdmin(m,{checkBot:true})).bot,'unavailable');
});


t('modo remoção nativa não exige cargo ou aliases do bot, mantém alvo exato', async () => {
  const {resolveGroupMember,confirmGroupRemoval}=require('../../src/js/adapters/whatsapp/odisseu-group-admin.cjs');
  for(const selfRows of [[],[member(self,false)],[member(self,true),member(selfLid,false)]]) {
    const m=mock([member(phone,true),member(lid),...selfRows]);
    const chat=await m.getChat();
    chat.removeParticipants=()=>a.fail('only the command may remove');
    m.client.getContactLidAndPhone=async ids=>{
      a.notEqual(ids[0],self);a.notEqual(ids[0],selfLid);
      return [{pn:'51009@c.us',lid}];
    };
    m.client.pupPage={evaluate:async (_reader,id,inspectSelf)=>{
      a.equal(id,gid);a.equal(inspectSelf,false);
      return {id,participants:[member(phone,true)]};
    }};
    const verified=await inspectGroupAdmin(m,{requireGroup:true,forRemoval:true});
    a.equal(verified.actor,'admin');a.equal(verified.bot,'unavailable');
    a.equal(verified.removalAuthority,'whatsapp-native');a.equal(verified.chat,chat);
    a.equal(await resolveGroupMember(m,verified,'51009@c.us'),lid);
    a.equal(await confirmGroupRemoval(m,verified,'51009@c.us',lid),true);
    a.equal(await resolveGroupMember(m,{...verified,actor:'not-admin'},lid),null);
  }
});

t('modo remoção exige solicitante autorizado e GroupChat real; não muda !bloquear', async () => {
  const {resolveGroupMember}=require('../../src/js/adapters/whatsapp/odisseu-group-admin.cjs');
  const m=mock([member(phone,true),member(lid)]);
  const configured=[phone];
  a.equal((await inspectGroupAdmin(m,{configured})).chat,null);
  a.equal((await inspectGroupAdmin(m,{configured,forRemoval:true})).chat,null);
  const chat=await m.getChat();chat.removeParticipants=()=>a.fail('no removal');
  const verified=await inspectGroupAdmin(m,{configured,forRemoval:true,requireGroup:true});
  a.equal(await resolveGroupMember(m,verified,lid),lid);
  chat.participants=[member(phone,false),member(lid)];
  const denied=await inspectGroupAdmin(m,{forRemoval:true,requireGroup:true});
  a.equal(denied.actor,'not-admin');
  a.equal(await resolveGroupMember(m,denied,lid),null);
  a.equal(await resolveGroupMember({...m,from:'456@g.us'},verified,lid),null);
  const dm=mock([member(phone,true)]);dm.from=phone;
  a.equal((await inspectGroupAdmin(dm,{configured,forRemoval:true,requireGroup:true})).actor,'not-admin');
});

t('alvo ausente exige refresh do grupo e revalida o administrador solicitante', async () => {
  const {resolveGroupMember}=require('../../src/js/adapters/whatsapp/odisseu-group-admin.cjs');
  const m=mock([member(phone,true)]);
  const chat=await m.getChat();chat.removeParticipants=()=>a.fail('no removal');
  m.client.getContactLidAndPhone=async ids=>ids[0]==='51009@c.us'?[{pn:'51009@c.us',lid}]:[];
  const v=await inspectGroupAdmin(m,{forRemoval:true,requireGroup:true});
  let actorAdmin=true;
  m.client.pupPage={evaluate:async(_fn,id,inspectSelf)=>{
    a.equal(id,gid);a.equal(inspectSelf,false);
    return {id,participants:[member(phone,actorAdmin),member(lid)]};
  }};
  a.equal(await resolveGroupMember(m,v,'51009@c.us'),lid);
  actorAdmin=false;
  a.equal(await resolveGroupMember(m,v,'51009@c.us'),null);
  a.equal(await resolveGroupMember({...m,author:'999@c.us'},v,'51009@c.us'),null);
  m.client.pupPage.evaluate=async()=>({id:'456@g.us',participants:[member(phone,true),member(lid)]});
  a.equal(await resolveGroupMember(m,v,'51009@c.us'),null);
});

t('autor de grupo pode vir somente de msg.id.participant; igualdade mantém caminho exato', async () => {
  for (const actor of [undefined, lid, {_serialized:lid}]) {
    const m=mock([member(lid,true)],{resolve:()=>a.fail('exact transport membership')});
    m.author=actor;
    m.id={remote:{_serialized:gid},participant:{user:'72037',server:'lid'}};
    a.equal((await inspectGroupAdmin(m)).actor,'admin');
  }
  const m=mock([member(lid,false)]);
  m.author=undefined;
  m.id={participant:lid};
  a.equal((await inspectGroupAdmin(m)).actor,'not-admin');
});

t('author e participant PN/LID diferentes exigem o par oficial e cargos coerentes', async () => {
  for(const [entries,expected] of [
    [[member(lid,true)],'admin'],
    [[member(phone,true)],'admin'],
    [[member(lid,false)],'not-admin'],
    [[member(phone,false)],'not-admin'],
    [[member(phone,true),member(lid,false)],'unavailable'],
    [[member(phone,true),{id:lid}],'unavailable'],
  ]) {
    for(const [author,participant] of [[phone,lid],[lid,phone]]) {
      const m=mock(entries,{actor:author,resolve:async ids=>{
        a.deepEqual(ids,[author]); return [{pn:phone,lid}];
      }});
      m.id={remote:gid,participant};
      a.equal((await inspectGroupAdmin(m)).actor,expected);
    }
  }
});

t('sem par oficial, nunca concede acesso por dígitos, autor alternativo ou ADMIN_NUMBERS', async () => {
  for(const scenario of [
    {author:phone,participant:'51001@lid',mapping:[]},
    {author:phone,participant:lid,mapping:[{pn:'9999@c.us',lid}]},
    {author:phone,participant:'9999@c.us',mapping:[]},
    {author:phone,participant:gid,mapping:[]},
    {author:phone,participant:{bogus:true},mapping:[]},
    {author:gid,participant:lid,mapping:[]},
    {author:phone,participant:lid,mapping:[{pn:phone,lid},{pn:phone,lid}]},
    {author:phone,participant:phone,remote:'5678@g.us',mapping:[]}
  ]) {
    const m=mock([member(phone,true),member(lid,true)],{actor:scenario.author,resolve:async()=>scenario.mapping});
    m.id={participant:scenario.participant,remote:scenario.remote};
    m.getChat=()=>a.fail('contradictory identity must not inspect group');
    m.client.pupPage={evaluate:()=>a.fail('must not reopen contradictory identity')};
    a.equal((await inspectGroupAdmin(m,{configured:[phone],forRemoval:true,requireGroup:true})).actor,'unavailable');
  }
  const m=mock([member(phone,true)]);
  m.author=undefined; m.id={remote:gid};
  a.equal((await inspectGroupAdmin(m,{configured:[gid,self],forRemoval:true,requireGroup:true})).actor,'unavailable');
});

t('modo remoção vincula evidência PN/LID verificada ao alvo e revalida no refresh', async () => {
  const {resolveGroupMember,confirmGroupRemoval}=require('../../src/js/adapters/whatsapp/odisseu-group-admin.cjs');
  const target='51009@c.us', targetLid='70009@lid';
  const m=mock([member(lid,true)], {resolve:async ids=>{
    if(ids[0]===phone) return [{pn:phone,lid}];
    if(ids[0]===target) return [{pn:target,lid:targetLid}];
    return [];
  }});
  m.id={remote:gid,participant:lid};
  const chat=await m.getChat();chat.removeParticipants=()=>a.fail('verification is read-only');
  let entries=[member(phone,true),member(targetLid)];
  m.client.pupPage={evaluate:async(_fn,id,inspectSelf)=>{
    a.equal(id,gid);a.equal(inspectSelf,false);return {id,participants:entries};
  }};
  const v=await inspectGroupAdmin(m,{forRemoval:true,requireGroup:true});
  a.equal(v.actor,'admin');
  a.equal(await resolveGroupMember(m,v,target),targetLid);
  for(const changed of [{...m,id:{participant:'999@lid'}},{...m,author:undefined},{...m,id:{participant:lid,remote:'5678@g.us'}}]) {
    a.equal(await resolveGroupMember(changed,v,target),null);
    a.equal(await confirmGroupRemoval(changed,v,target,targetLid),false);
  }
  entries=[member(phone,true),member(lid,false),member(targetLid)];
  a.equal(await resolveGroupMember(m,v,target),null);
  entries=[member(phone,true)];
  a.equal(await confirmGroupRemoval(m,v,target,targetLid),true);
});

t('alvo citado usa author/participant somente do mesmo grupo e não aceita contradição', async () => {
  const {resolveQuotedGroupSender}=require('../../src/js/adapters/whatsapp/odisseu-group-admin.cjs');
  const target='51009@c.us', targetLid='70009@lid';
  const m=mock([member(phone,true)],{resolve:async ids=>ids[0]===target?[{pn:target,lid:targetLid}]:[]});
  a.equal(await resolveQuotedGroupSender(m,{from:gid,id:{participant:targetLid}}),targetLid);
  a.equal(await resolveQuotedGroupSender(m,{from:gid,author:target,id:{remote:gid,participant:targetLid}}),target);
  a.equal(await resolveQuotedGroupSender(m,{from:gid,author:target,id:{participant:'51009@lid'}}),null);
  a.equal(await resolveQuotedGroupSender(m,{from:gid,author:target,id:{participant:'99999@c.us'}}),null);
  a.equal(await resolveQuotedGroupSender(m,{from:'34567@g.us',author:target}),null);
  a.equal(await resolveQuotedGroupSender(m,{from:gid}),null);
});

// The pinned 1.34.6 getChatModel uses groupMetadata.serialize().participants
// and WAWebLidMigrationUtils.toPn. Exercise the page callback itself, not a
// fabricated already-normalized result.
t('ban quoted PN missing from cached group resolves exact refreshed LID via official row projection', async()=>{
  const {resolveGroupMember,resolveQuotedGroupSender,confirmGroupRemoval}=require('../../src/js/adapters/whatsapp/odisseu-group-admin.cjs');
  const target='51009@c.us', targetLid='70009@lid';
  const m=mock([member(phone,true)],{resolve:async()=>[]});
  const chat=await m.getChat();chat.removeParticipants=()=>a.fail('no actual removal');
  const v=await inspectGroupAdmin(m,{requireGroup:true,forRemoval:true});
  const quoted={from:gid,id:{remote:gid,participant:{_serialized:target}},author:target};
  a.equal(await resolveQuotedGroupSender(m,quoted),target);
  let rows=[member(phone,true),member(targetLid)],refreshes=0;
  const prev=global.window;
  global.window={
    WWebJS:{getChat:async(id,opts)=>{
      a.equal(id,gid);a.deepEqual(opts,{getAsModel:false});
      // Native collection has .get(), but no .serialize() method!
      return {id:{_serialized:gid},groupMetadata:{participants:{get:()=>null},serialize:()=>({participants:rows})}};
    }},
    require(name){
      if(name==='WAWebGroupQueryJob')return {queryAndUpdateGroupMetadataById:async({id})=>{a.equal(id,gid);refreshes++;}};
      if(name==='WAWebLidMigrationUtils')return {toPn:wid=>wid._serialized===targetLid?{_serialized:target}:wid};
      throw Error('unexpected native module');
    }
  };
  try{
    m.client.pupPage={evaluate:async(fn,...args)=>fn(...args)};
    a.equal(await resolveGroupMember(m,v,target),targetLid);
    a.equal(refreshes,1);
    rows=[member(phone,true),member(targetLid),member(target)];
    a.equal(await resolveGroupMember(m,v,target),null,'ambiguous projected rows');
    rows=[member(phone,false),member(targetLid)];
    a.equal(await resolveGroupMember(m,v,target),null,'demoted actor must fail closed');
    rows=[member(phone,true),member(targetLid)];
    m.client.getContactLidAndPhone=async ids=>{a.deepEqual(ids,[target]);return [{pn:target,lid:targetLid}];};
    a.equal(await confirmGroupRemoval(m,v,target,targetLid),false,'still present via raw LID');
    rows=[member(phone,true)];
    a.equal(await confirmGroupRemoval(m,v,target,targetLid),true,'absence confirmed with full pair');
  }finally{if(prev===undefined)delete global.window;else global.window=prev;}
});

t('ban retries a missing official target pair only after refreshing exact group',async()=>{
  const {resolveGroupMember}=require('../../src/js/adapters/whatsapp/odisseu-group-admin.cjs');
  const target='51009@c.us', targetLid='70009@lid';let refreshed=false,calls=0;
  const m=mock([member(phone,true)],{resolve:async ids=>{
    a.deepEqual(ids,[target]);calls++;return refreshed?[{pn:target,lid:targetLid}]:[];
  }});
  const chat=await m.getChat();chat.removeParticipants=()=>a.fail('no real removal');
  const v=await inspectGroupAdmin(m,{requireGroup:true,forRemoval:true});
  m.client.pupPage={evaluate:async(_fn,id,inspectSelf)=>{
    a.equal(id,gid);a.equal(inspectSelf,false);refreshed=true;return {id,participants:[member(phone,true),member(targetLid)]};
  }};
  a.equal(await resolveGroupMember(m,v,target),targetLid);
  a.equal(calls,2);
});

t('refreshed legacy collection serialization works only when the native metadata method is absent',async()=>{
  const m=mock([member('51003@c.us',true)],{resolve:async()=>[]});
  const previous=global.window;
  let metadata,legacyReads=0;
  const legacy=(rows)=>({participants:{serialize(){legacyReads++;return rows;}}});
  global.window={WWebJS:{getChat:async(id,opts)=>{a.equal(id,gid);a.deepEqual(opts,{getAsModel:false});return {id:{_serialized:gid},groupMetadata:metadata};}},
    require(name){if(name==='WAWebGroupQueryJob')return {queryAndUpdateGroupMetadataById:async({id})=>a.equal(id,gid)};throw Error('unexpected module');}};
  try{
    m.client.pupPage={evaluate:async(fn,...args)=>fn(...args)};
    metadata=legacy([member(phone,true)]);a.equal((await inspectGroupAdmin(m)).actor,'admin');
    metadata=legacy([member(phone,false)]);a.equal((await inspectGroupAdmin(m)).actor,'not-admin');
    metadata=legacy([member(phone,true),member(phone,false)]);a.equal((await inspectGroupAdmin(m)).actor,'unavailable');
    const before=legacyReads;
    metadata={...legacy([member(phone,true)]),serialize:()=>({participants:[member(phone,false)]})};
    a.equal((await inspectGroupAdmin(m)).actor,'not-admin');
    metadata={...legacy([member(phone,true)]),serialize:()=>({participants:[member(phone,true),member(phone,false)]})};
    a.equal((await inspectGroupAdmin(m)).actor,'unavailable');
    metadata={...legacy([member(phone,true)]),serialize:()=>({participants:null})};
    a.equal((await inspectGroupAdmin(m)).actor,'unavailable');
    metadata={...legacy([member(phone,true)]),serialize:()=>{throw Error('native unavailable');}};
    a.equal((await inspectGroupAdmin(m)).actor,'unavailable');
    metadata={...legacy([member(phone,true)]),serialize:null};
    a.equal((await inspectGroupAdmin(m)).actor,'unavailable');
    a.equal(legacyReads,before,'never reopen native negative, ambiguous or invalid data with alternate serialization');
  }finally{if(previous===undefined)delete global.window;else global.window=previous;}
});
