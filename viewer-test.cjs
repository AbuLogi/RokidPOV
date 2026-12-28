// Runs the actual viewer JavaScript against a mock document and local camera responses.
const assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm')
const source=fs.readFileSync(__dirname+'/viewer.html','utf8').split('<script>')[1].split('</script>')[0]
const elements={},q=k=>elements[k]??={style:{},blur(){},removeAttribute(k){delete this[k]}}
const events={},requests=[]
let code=403
const context={
 document:{querySelector:q},window:{addEventListener(k,f){events[k]=f}},
 setTimeout(){},clearTimeout(){},innerWidth:390,innerHeight:775,
 AbortController,URL,fetch:async(url,opts)=>{requests.push([url,opts.method]);return {status:code,blob:async()=>new Blob(['local'])}}
}
vm.runInNewContext(source,context)
async function submit(c){
 code=c;q('input').value='12345678';q('form').onsubmit({preventDefault(){}})
 await new Promise(r=>setImmediate(r))
 assert.deepEqual(requests.pop(),['/frame/12345678','POST'])
 assert.equal(q('input').value,'')
}
;module.exports=(async()=>{
 await submit(403);assert.match(q('#error').textContent,/PIN/)
 await submit(429);assert.match(q('#error').textContent,/attempts/)
 await submit(503);assert.equal(q('output').hidden,false)
 await submit(200);assert.match(q('img').src,/^blob:/);assert.equal(q('output').hidden,true)
 q('#rotate').onclick();assert.equal(q('img').style.width,'775px')
 q('#fit').onclick({target:q('#fit')});assert.equal(q('img').style.objectFit,'cover')
 q('#end').onclick();assert.equal(q('section').hidden,true);assert.equal(q('img').src,undefined)
 return 'Viewer mock tests passed'
})()
if(require.main===module)module.exports.then(console.log,e=>{console.error(e);process.exitCode=1})
