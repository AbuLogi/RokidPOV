// Structural checks for this app's DEX 035 file. Does not replace ART's type
// verifier or check availability of system APIs on the target hardware.
// Format references: https://source.android.com/docs/core/runtime/dex-format
// and https://source.android.com/docs/core/runtime/dalvik-bytecode
'use strict';
const fs = require('node:fs');
const crypto = require('node:crypto');
const d = fs.readFileSync(__dirname+'/classes.dex');
const u2 = p=>d.readUInt16LE(p), u4 = p=>d.readUInt32LE(p);
let where = 'DEX header';
function check(ok,msg){ if(!ok) throw Error(where+' / '+msg); }
function leb(at,signed=false){
  let v=0;
  for(let shift=0;shift<35;shift+=7){
    const b=d.readUInt8(at.p++);
    v+=(b&127)*2**shift;
    if(b<128) return signed && (b&64) ? v-2**(shift+7) : v;
  }
  check(false,'invalid LEB128');
}
check(d.subarray(0,8).equals(Buffer.from('dex\n035\0')), 'magic');
check(u4(32)===d.length && u4(36)===112 && u4(40)===0x12345678,'size/endian');
check(!u4(44)&&!u4(48),'link section');
check(crypto.createHash('sha1').update(d.subarray(32)).digest().equals(d.subarray(12,32)),'signature');
let a=1,b=0;
for(const x of d.subarray(12)){a=(a+x)%65521;b=(a+b)%65521;}
check(a+65536*b===u4(8),'adler32');
const mapOff=u4(52),data=u4(108),map=new Map();
check(data>=112 && !(data%4) && data+u4(104)===d.length && mapOff>=data,'data');
let last=-1;
for(let i=0;i<u4(mapOff);i++){
  const o=mapOff+4+12*i,kind=u2(o),size=u4(o+4),off=u4(o+8);
  check(!map.has(kind) && size && u2(o+2)===0 && off>last && off<d.length,'invalid map entry '+kind);
  check(kind===0x2000||kind>=0x2002||!(off%4),'map alignment '+kind);
  if(kind>=0x1000) check(off>=data,'data item before data');
  if(last!==-1) lastItem.end=off;
  var lastItem={size,off,end:d.length,items:new Map()};
  map.set(kind,lastItem);
  last=off;
}
function section(kind,size,off,len){
  const row=map.get(kind);
  if(!size) return check(!off&&!row,'empty section '+kind);
  check(row&&row.size===size&&row.off===off&&off+len<=row.end,'map/header mismatch '+kind);
}
section(0,1,0,112);
section(0x1000,1,mapOff,4+12*u4(mapOff));
function span(kind,start,end){
  const row=map.get(kind);
  check(row && start>=row.off && end>start && end<=row.end,'item outside section '+kind+' @'+start);
  row.items.set(start,end);
}
function cmp(x,y){
  for(let i=0;i<Math.min(x.length,y.length);i++) if(x[i]!==y[i]) return x[i]<y[i]?-1:1;
  return x.length-y.length;
}
function table(kind,width,reader){
  const count=u4(48+8*kind),base=u4(52+8*kind);
  section(kind,count,base,width*count);
  let previous;
  return Array.from({length:count},(_,i)=>{
    where='table '+kind+' index '+i;
    const [key,item]=reader(base+i*width);
    if(previous) check(cmp(previous,key)<0,'not sorted or duplicate '+key);
    previous=key;
    return item;
  });
}
function get(pool,i){check(i>=0&&i<pool.length,'invalid pool index '+i+' of '+pool.length);return pool[i];}
const strings=table(1,4,o=>{
  const start=u4(o), at={p:start}, size=leb(at);
  let text='';
  while(d.readUInt8(at.p)){
    let c=d[at.p++];
    if(c>=128){
      check(c>=192&&c<240,'modified UTF-8');
      const n=c>=224?2:1;
      c&=n===2?15:31;
      for(let i=0;i<n;i++){
        const b=d.readUInt8(at.p++); check((b&192)===128,'continuation');
        c=c*64+(b&63);
      }
    }
    text+=String.fromCharCode(c);
  }
  check(text.length===size,'UTF-16 length');
  span(0x2002,start,at.p+1);
  return [[text],text];
});
const types=table(2,4,o=>{
  const type=get(strings,u4(o));
  check(/^(?:V|\[*(?:[ZBCSIFDJ]|L[^.;]+;))$/.test(type),'type '+type);
  return [[u4(o)],type];
});
function typeList(off){
  if(!off) return [];
  const n=u4(off);
  check(off%4===0,'type list alignment');
  span(0x1001,off,off+4+n*2);
  return Array.from({length:n},(_,i)=>{
    const id=u2(off+4+i*2);
    check(get(types,id)!=='V','void argument');
    return id;
  });
}
const short=t=>'L['.includes(t[0])?'L':t;
const words=t=>t==='J'||t==='D'?2:1;
const category=t=>t==='V'?0:short(t)==='L'?3:words(t);
const protos=table(3,12,o=>{
  const r=u4(o+4), ret=get(types,r), ids=typeList(u4(o+8)), params=ids.map(i=>types[i]);
  check(get(strings,u4(o))===[ret,...params].map(short).join(''),'shorty');
  return [[r,...ids],{ret,params,argc:params.reduce((s,t)=>s+words(t),0)}];
});
function member(o,pool){
  const c=u2(o),i=u2(o+2),n=u4(o+4);
  return [[c,n,i],{owner:get(types,c),name:get(strings,n),type:get(pool,i)}];
}
const fields=table(4,8,o=>member(o,types)), methods=table(5,8,o=>member(o,protos));
let instructions=0,functions=0,tries=0,branches=0;
const calls=[],definitions=new Map();
function code(off,method,flags){
  functions++;
  const regs=u2(off),ins=u2(off+2),outs=u2(off+4),nt=u2(off+6),n=u4(off+12),base=off+16;
  check(!(off%4)&&regs>=ins&&n>0&&base+2*n<=d.length,'code header');
  check(ins===method.type.argc+((flags&8)?0:1),'ins_size');
  const opAt=new Map(),targets=[],exceptions=new Set();
  const u=i=>u2(base+2*i),s=i=>d.readInt16LE(base+2*i),l=i=>d.readInt32LE(base+2*i);
  let result=0,pc=0,stop=false;
  const label=method.owner+'->'+method.name;
  for(;pc<n;){
    const w=u(pc),op=w&255,h=w>>8,x=h&15,y=h>>4;
    where=label+' @'+pc+' opcode 0x'+op.toString(16);
    opAt.set(pc,op); instructions++;
    const between=(lo,hi)=>op>=lo&&op<=hi, reg=(r,width=1)=>check(r>=0&&r+width<=regs,'register v'+r+' of '+regs);
    const branch=delta=>{
      check(delta!==0||op===42,'branch to self');
      targets.push([pc,pc+delta]);branches++;
    };
    let size=1,nextResult=0;
    stop=between(14,17)||between(39,42);
    if(op===0) check(w===0,'embedded payload not supported');
    else if(between(1,9)){
      const width=between(4,6)?2:1;
      size=1+(op-1)%3;
      reg(size===1?x:size===2?h:u(pc+1),width);reg(size===1?y:u(pc+size-1),width);
    }else if(between(10,12)){
      check(result===op-9,'move-result type/order');reg(h,op===11?2:1);
    }else if(op===13||op===29||op===30||op===39) reg(h);
    else if(between(14,17)){
      check(category(method.type.ret)===op-14,'return type');
      if(op!==14) reg(h,op===16?2:1);
    }else if(op===18) reg(x);
    else if(between(19,28)||op===31||op===34){
      size=op===24?5:[20,23,27].includes(op)?3:2;reg(h,between(22,25)?2:1);
      if(op===26||op===27)get(strings,op===26?u(pc+1):l(pc+1));
      if([28,31,34].includes(op))get(types,u(pc+1));
    }else if(op===32||op===33||op===35){
      reg(x);reg(y);if(op!==33){size=2;get(types,u(pc+1));}
    }else if(op===36||op===37||between(110,114)||between(116,120)){
      size=3;
      const range=op===37||op>=116, packed=u(pc+2), count=range?h:y;
      check(range||count<=5,'invoke format');
      const args=range?Array.from({length:count},(_,i)=>packed+i):[packed&15,(packed>>4)&15,(packed>>8)&15,packed>>12,x].slice(0,count);
      args.forEach(r=>reg(r));
      if(op<=37){check(get(types,u(pc+1)).startsWith('['),'array type');nextResult=3;}
      else{
        const mid=u(pc+1),m=get(methods,mid),staticCall=op===113||op===119;
        calls.push({mid,staticCall,where});
        let pos=staticCall?0:1;
        check(count<=outs&&count===m.type.argc+pos,'argument count on '+m.owner+'->'+m.name);
        for(const t of m.type.params){
          if(words(t)===2) check(args[pos]+1===args[pos+1],'wide argument');
          pos+=words(t);
        }
        nextResult=category(m.type.ret);
      }
    }else if(between(40,42)){
      size=op-39;branch(op===40?((h<<24)>>24):op===41?s(pc+1):l(pc+1));
    }else if(between(50,61)){
      size=2;if(op<56){reg(x);reg(y);}else reg(h);
      branch(s(pc+1));
    }else if(between(45,49)||between(68,81)||between(144,175)){
      size=2;reg(h);reg(u(pc+1)&255);reg(u(pc+1)>>8);
    }else if(between(82,109)){
      size=2;
      const type=get(fields,u(pc+1)).type,k=(op-82)%7;
      check(k===({Z:3,B:4,C:5,S:6,L:2,J:1,D:1}[short(type)]??0),'field opcode for '+type);
      if(op<96){reg(x,words(type));reg(y);}else reg(h,words(type));
    }else if(between(123,143)||between(176,207)||between(208,215)){
      if(op>=208)size=2;reg(x);reg(y);
    }else if(between(216,226)){size=2;reg(h);reg(u(pc+1)&255);}
    else check(false,'unexpected opcode in this app');
    result=nextResult;pc+=size;
  }
  check(pc===n && stop,'truncated instruction or end fall-through');
  for(const [from,target] of targets){
    const op=opAt.get(target);
    check(op!==undefined&&(op<10||op>13),'invalid branch '+from+' -> '+target);
  }
  where=label;
  let end=base+2*n;
  if(nt){
    tries+=nt;
    if(n&1){check(!u2(end),'alignment');end+=2;}
    const start=end+8*nt, cursor={p:start},nh=leb(cursor),handlers=new Set();
    function handler(){
      const addr=leb(cursor);
      check(opAt.has(addr),'catch handler target '+addr);exceptions.add(addr);
    }
    for(let i=0;i<nh;i++){
      handlers.add(cursor.p-start);
      const cnt=leb(cursor,true);
      for(let j=0;j<Math.abs(cnt);j++){get(types,leb(cursor));handler();}
      if(cnt<=0)handler();
    }
    let prev=0;
    for(let i=0;i<nt;i++){
      const o=end+i*8,p=u4(o),q=p+u2(o+4);
      check(p>=prev&&p<q&&opAt.has(p)&&(q===n||opAt.has(q)),'try boundaries '+p+'..'+q);
      check(handlers.has(u2(o+6)),'bad handler offset '+u2(o+6));
      prev=q;
    }
    end=cursor.p;
  }
  for(const [offset,op] of opAt)if(op===13)check(exceptions.has(offset),'move-exception at '+offset);
  span(0x2001,off,end);
}
const classes=table(6,32,o=>{
  const owner=get(types,u4(o));
  if(u4(o+8)!==0xffffffff)get(types,u4(o+8));
  typeList(u4(o+12));
  if(u4(o+16)!==0xffffffff)get(strings,u4(o+16));
  const start=u4(o+24),cursor={p:start};
  if(start){
    const counts=Array.from({length:4},()=>leb(cursor)),seen=new Set();
    counts.forEach((count,k)=>{
      let idx=0;
      for(let i=0;i<count;i++){
        where=owner+' group '+k+' #'+i;
        const delta=leb(cursor),flags=leb(cursor);idx+=delta;
        check(!i||delta,'unsorted members');
        const member=get(k<2?fields:methods,idx), key=(k<2?'f':'m')+idx;
        check(member.owner===owner&&!seen.has(key),'member '+member.name);
        seen.add(key);
        if(k<2)check(!!(flags&8)===(k===0),'static field flag');
        else{
          definitions.set(idx,flags);
          check(!!(flags&0x1000a)===(k===2),'method kind '+member.name);
          const off=leb(cursor);
          check(!!off===!(flags&0x500),'native/abstract method');
          if(off)code(off,member,flags);
        }
      }
    });
    span(0x2000,start,cursor.p);
  }
  return [[o],owner];
});
for(const call of calls){
  where=call.where;
  if(definitions.has(call.mid))check(!!(definitions.get(call.mid)&8)===call.staticCall,'static mismatch');
}
for(const kind of [0x1001,0x2000,0x2001,0x2002]){
  const row=map.get(kind);
  if(!row)continue;
  where='section 0x'+kind.toString(16);
  const items=[...row.items.entries()].sort((a,b)=>a[0]-b[0]);
  check(items.length===row.size&&items[0][0]===row.off,'item count or first offset');
  let end=row.off;
  for(const [s,e] of items){
    if(kind===0x1001||kind===0x2001)end=(end+3)&~3;
    check(s===end,'overlap or gap @'+s+' expected '+end);end=e;
  }
}
console.log('DEX structure OK', {classes,functions,instructions,tries,branches,calls:calls.length,strings:strings.length});
