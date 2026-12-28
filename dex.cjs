// Minimal Dalvik assembler for the Local POV activity. Standard Node.js, no dependencies.
const crypto=require("node:crypto")
const cat=(...xs)=>Buffer.concat(xs.flat(Infinity)), b=(...n)=>Buffer.from(n)
function u(n){let v=Buffer.alloc(4);v.writeUInt32LE(n>>>0);return v}
function h(n){let v=Buffer.alloc(2);v.writeUInt16LE(n&65535);return v}
function leb(n){if(!Number.isInteger(n)||n<0)throw Error('uleb '+n);return n<128?b(n):cat(b(128|(n&127)),leb(n>>>7))}
const cmp=(a,b)=>a<b?-1:a>b?1:0
function dex(self,parent,interfaces){
 const S=[],T=[],P=[],F=[],M=[],defs=[]
 function add(arr,key,obj){let old=arr.find(x=>x.key===key);if(old)return old
  let ref={key,...obj,get i(){return arr.indexOf(ref)}};arr.push(ref);return ref}
 const str=s=>add(S,s,{}),typ=t=>add(T,t,{s:str(t)})
 const short=t=>t.length>1?'L':t
 function proto(r,ps){
  return add(P,'('+ps.join('')+')'+r,{r:typ(r),ps:ps.map(typ),s:str(short(r)+ps.map(short).join(''))})}
 const field=(name,t,owner=self)=>add(F,owner+'.'+name+':'+t,{owner:typ(owner),name:str(name),t:typ(t)})
 function method(owner,name,r,ps){
  let p=proto(r,ps);return add(M,owner+'.'+name+p.key,{owner:typ(owner),name:str(name),p})}
 const cls=typ(self),sup=typ(parent),itfs=interfaces.map(typ)
 const val=x=>typeof x==='function'?x():x
 function def(name,r,params,fn){
  const m=method(self,name,r,params),code=[],labels={},catches=[]
  const emit=(...w)=>code.push(...w),check=(a,v=16)=>{if(!Number.isInteger(a)||a<0||a>=v)throw Error(name+' bad operand '+a);return a}
  let outs=0
  const ab=(op,a,d)=>op|(check(a)<<8)|(check(d)<<12),aa=(op,a)=>op|(check(a)<<8)
  function branch(op,to){let at=code.length;emit(op,()=>{if(!(to in labels))throw Error(to);let n=labels[to]-at;if(!n||Math.abs(n)>32767)throw Error('offset');return n})}
  function invoke(kind,owner,name,ret,ps,args,result){
   let ref=method(owner,name,ret,ps)
   let count=ps.reduce((n,p)=>n+(['J','D'].includes(p)?2:1),kind==='s'?0:1)
   if(count!==args.length)throw Error('wrong args '+ref.key)
   outs=Math.max(outs,count)
   let [a=0,d=0,e=0,f=0,g=0]=args.map(x=>check(x))
   let op={v:0x6e,super:0x6f,d:0x70,s:0x71,i:0x72}[kind]
   if(op===undefined)throw Error(kind)
   if(count>5){if(!args.every((n,i)=>n===a+i))throw Error('noncontiguous');emit((op+6)|(count<<8),()=>ref.i,a)}else emit(ab(op,g,count),()=>ref.i,a|d<<4|e<<8|f<<12)
   if(result!==undefined){if(ret==='V')throw Error(name);emit(aa(ret.length>1?12:ret==='J'?11:10,result))}
  }
  function typeOp(op,a,t){let ref=typ(t);emit(aa(op,a),()=>ref.i)}
  fn({
   label:l=>{if(l in labels)throw Error('duplicate '+l);labels[l]=code.length},
   guard:(start,end,handler,t='Ljava/lang/Exception;')=>catches.push({start,end,handler,t:typ(t)}),
   err:a=>emit(aa(13,a)),
   call:invoke,init:(t,ps,args)=>invoke('d',t,'<init>','V',ps,args),
   make:(a,t)=>typeOp(0x22,a,t),cast:(a,t)=>typeOp(0x1f,a,t),
   instance:(a,d,t)=>{let ref=typ(t);emit(ab(0x20,a,d),()=>ref.i)},
   arr:(a,d,t)=>{let ref=typ(t);emit(ab(0x23,a,d),()=>ref.i)},
   aput:(a,d,e)=>emit(aa(0x4d,a),check(d)|check(e)<<8),
   aget:(a,d,e)=>emit(aa(0x44,a),check(d)|check(e)<<8),
   length:(a,d)=>emit(ab(0x21,a,d)),
   wide:(a,n)=>emit(aa(0x16,a),n),num:(a,n)=>n>=-32768&&n<=32767?emit(aa(0x13,a),n):emit(aa(0x14,a),n&65535,n>>>16),
   string:(a,s)=>{let ref=str(s);emit(aa(0x1a,a),()=>ref.i)},
   get:(a,d,f)=>emit(ab(f.t.key.length>1?0x54:0x52,a,d),()=>f.i),
   put:(a,d,f)=>emit(ab(f.t.key.length>1?0x5b:0x59,a,d),()=>f.i),
   move:(a,d)=>emit(ab(7,a,d)),mov:(a,d)=>emit(ab(1,a,d)),
   go:l=>branch(0x29,l),z:(a,l)=>branch(aa(0x38,a),l),nz:(a,l)=>branch(aa(0x39,a),l),
   eq:(a,d,l)=>branch(ab(0x32,a,d),l),ne:(a,d,l)=>branch(ab(0x33,a,d),l),
   ge:(a,d,l)=>branch(ab(0x35,a,d),l),lt:(a,d,l)=>branch(ab(0x34,a,d),l),
   inc:(a,n=1)=>emit(aa(0xd8,a),a|(n&255)<<8),
   ret:()=>emit(14),obj:a=>emit(aa(17,a)),int:a=>emit(aa(15,a))
  })
  let direct=name==='<init>'
  defs.push({m,direct,flags:direct?65537:1,encode(){
   let words=code.map(w=>h(val(w))),handlers=[leb(catches.length)],tries=[]
   for(const c of catches){
    const offset=cat(handlers).length,st=labels[c.start],end=labels[c.end]
    if(!(end>st))throw Error('bad try')
    tries.push(cat(u(st),h(end-st),h(offset)))
    handlers.push(cat(b(1),leb(c.t.i),leb(labels[c.handler])))
   }
   return cat(h(16),h(1+params.length),h(outs),h(tries.length),u(0),u(words.length),words,
    tries.length?[words.length%2?h(0):b(),tries,handlers]:[])
  }})
 }
 function build(){
  S.sort((a,b)=>cmp(a.key,b.key));T.sort((a,b)=>a.s.i-b.s.i)
  P.sort((a,b)=>{let d=a.r.i-b.r.i;if(d)return d
   for(let i=0;i<Math.min(a.ps.length,b.ps.length);i++)if(a.ps[i]!==b.ps[i])return a.ps[i].i-b.ps[i].i
   return a.ps.length-b.ps.length})
  F.sort((a,b)=>a.owner.i-b.owner.i||a.name.i-b.name.i||a.t.i-b.t.i)
  M.sort((a,b)=>a.owner.i-b.owner.i||a.name.i-b.name.i||a.p.i-b.p.i)
  defs.sort((a,b)=>a.m.i-b.m.i)
  const map=[],chunks=[]
  let pos=0
  function mark(type,count){if(count)map.push([type,count,pos]);return pos}
  const reserve=(type,count,width)=>{let off=mark(type,count);pos+=count*width;return [u(count),u(count?off:0)]}
  reserve(0,1,112)
  const sizes=[reserve(1,S.length,4),reserve(2,T.length,4),reserve(3,P.length,12),reserve(4,F.length,8),reserve(5,M.length,8),reserve(6,1,32)]
  const data=pos
  function push(buf){let start=pos;chunks.push(buf);pos+=buf.length;return start}
  function align(){while(pos%4)push(b(0))}
  const lists=new Map()
  function list(ts){if(!ts.length)return 0
   let key=ts.map(t=>t.i).join(',')
   if(!lists.has(key)){align();lists.set(key,push(cat(u(ts.length),ts.map(t=>h(t.i)))))}
   return lists.get(key)}
  let first=pos,io=list(itfs);P.forEach(p=>p.off=list(p.ps))
  if(lists.size)map.push([0x1001,lists.size,first])
  mark(0x2002,S.length)
  for(let s of S){if(/[^\x01-\x7f]/.test(s.key))throw Error('Only ASCII literals supported')
   s.off=push(cat(leb(s.key.length),Buffer.from(s.key),b(0)))}
  align();mark(0x2001,defs.length)
  for(let d of defs){align();d.off=push(d.encode())}
  let direct=defs.filter(d=>d.direct),virt=defs.filter(d=>!d.direct),own=F.filter(f=>f.owner===cls)
  function members(arr,ref,encode){let prev=0;return arr.map(x=>{let idx=ref(x).i,delta=idx-prev;prev=idx;return [leb(delta),encode(x)]})}
  const ms=arr=>members(arr,d=>d.m,d=>[leb(d.flags),leb(d.off)])
  let co=mark(0x2000,1)
  push(cat(leb(0),leb(own.length),leb(direct.length),leb(virt.length),members(own,x=>x,()=>leb(0x42)),ms(direct),ms(virt)))
  align();let mo=mark(0x1000,1)
  push(cat(u(map.length),map.map(([type,n,off])=>[h(type),h(0),u(n),u(off)])))
  let body=cat(Buffer.from('dex\n035\0'),Buffer.alloc(24),u(pos),u(112),u(0x12345678),u(0),u(0),u(mo),sizes,u(pos-data),u(data),
   S.map(s=>u(s.off)),T.map(t=>u(t.s.i)),P.map(p=>[u(p.s.i),u(p.r.i),u(p.off)]),
   F.map(f=>[h(f.owner.i),h(f.t.i),u(f.name.i)]),M.map(m=>[h(m.owner.i),h(m.p.i),u(m.name.i)]),
   [cls.i,1,sup.i,io,-1,0,co,0].map(u),chunks)
  if(body.length!==pos)throw Error('size')
  crypto.createHash('sha1').update(body.subarray(32)).digest().copy(body,12)
  let a=1,c=0;for(let x of body.subarray(12)){a=(a+x)%65521;c=(c+a)%65521}
  body.writeUInt32LE((c*65536+a)>>>0,8);return body
 }
 return {field,def,build}
}
module.exports=dex
