import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import vm from 'node:vm'
const html=readFileSync(new URL('./dist/index.html',import.meta.url),'utf8')
function part(start,end){
  const a=html.indexOf(start), b=html.indexOf(end,a)
  assert.ok(a>=0&&b>a)
  return html.slice(a,b)
}

test('device links and attention use local status without starting any actions',()=>{
  for(const name of ['dash','sharing','storage']){
    assert.ok(html.includes('href="#'+name+'"'))
    assert.equal(html.split('id="'+name+'"').length,2)
  }
  const reason=vm.runInNewContext(part('function deviceAttention','function renderDash(')+';deviceAttention')
  const near={expires_at:1200}
  const status={credentials:[near],pending:[]}
  assert.match(reason(status,1000),/week/)
  assert.match(reason(status,1200),/expired/)
  assert.equal(reason({...status,credentials:[{...near,disabled:true}]},1200),'')
  assert.match(reason({...status,pending:[near]},1000),/Pairing/)
  assert.match(reason({error:'offline'},1000),/unavailable/)
})
test('slow refresh coalesces repeated requests to one follow-up',async()=>{
  const pending=[]
  const refresh=vm.runInNewContext(part('let refreshing =','async function refreshOnce')+';refresh',
    {refreshOnce:()=>new Promise(resolve=>pending.push(resolve))})
  const first=refresh()
  for(let i=0;i<30;i++)assert.equal(refresh(),first)
  assert.equal(pending.length,1)
  pending.shift()()
  await first
  assert.equal(pending.length,1)
  pending.shift()()
})
