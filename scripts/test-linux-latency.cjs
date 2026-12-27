// Exercise the embedded viewer with synthetic timings. No desktop required.
const assert = require('node:assert/strict');
const html = require('node:fs').readFileSync(require('node:path').join(__dirname, '../src/desktop.html'), 'utf8');
const events = [];
const canvas = {dispatchEvent(e) { events.push(e.detail); }};
class CustomEvent {
  constructor(name, options) {
    assert.equal(name, 'subtty-latency');
    this.detail = options.detail;
  }
}
const source = html.slice(html.indexOf('const latencyTrace ='), html.indexOf('function pairInput('));
const {traceLinux, latencyTrace} = require('node:vm').runInNewContext(
  source + '\n({traceLinux, latencyTrace})', {canvas, CustomEvent});
const meta = {timing_us:{encode:2000}, period_us:33333, input_generation:31,
  linux:{pipeline_us:15000}, transport:{id:7, acks:[]}};
traceLinux(meta, 0);
assert.equal(events.length, 0);
meta.timing_us.encode = 48000;
meta.transport.acks.push({id:6,generation:30,ack_us:148000,tcp_us:40000});
traceLinux(meta, 2000);
assert.deepEqual(events.map(e => [e.id,e.stage,e.generation]),
  [[7,'encode',31],[6,'tcp_us',30],[6,'ack_us',30]]);
for (let i=0; i<100; i++) traceLinux(meta, 0);
assert.equal(latencyTrace.length, 64);
assert.ok(latencyTrace.every(e => Object.keys(e).sort().join() === 'budget,generation,id,stage,us'));
console.log('Viewer timing thresholds, ACK correlation and bounded history passed');

// Old agents omit input_timing. Both reply formats must still pair with frames.
(async () => {
  const seen = [], paired = [], statusEl = {};
  let now = 0;
  const reply = {ok:true, input_generation:41};
  const post = require('node:vm').runInNewContext(
    html.slice(html.indexOf('let latestInputTiming;'), html.indexOf('function sendKey(')) + '\npostInput',
    {
      canvas:{width:1, dispatchEvent:e=>seen.push(e)}, loginPanel:{hidden:true},
      performance:{now:()=>now++}, macNotice:{hidden:true}, statusEl,
      fetch:async()=>({ok:true, json:async()=>reply}), x11Stream:true,
      recordLatency(){}, pairInput:id=>paired.push(id),
      CustomEvent:class { constructor(name,{detail}) { this.name=name; this.detail=detail; } }
    });
  await post({});
  assert.equal(seen.length, 0);
  reply.input_generation++;
  reply.input_timing = {session_us:33, reused:true, previous_generation:41};
  await post({});
  assert.deepEqual(statusEl, {});
  assert.deepEqual(paired, [41,42]);
  assert.equal(seen.length, 1);
  assert.equal(seen[0].name, 'subtty-input-timing');
  assert.deepEqual({...seen[0].detail}, {...reply.input_timing,generation:42,browser_headers_us:1000,browser_body_us:1000,browser_us:2000});
  console.log('Legacy and instrumented input replies passed');
})().catch(err => { console.error(err); process.exitCode=1; });

// Feedback is a one-shot hint. Either the ACK or the frame may arrive first.
(async () => {
  const bodies=[];
  const api=require('node:vm').runInNewContext(
    html.slice(html.indexOf('function pairInput('),html.indexOf('function sendKey('))+
      '\n({pairInput,feedbackFrames,postInput})',{
        inputTimes:new Map(),painted:new Map(),x11Stream:true,document:{hidden:false},
        canvas:{width:1,dispatchEvent(){}},CustomEvent:class {},loginPanel:{hidden:true},
        recordLatency(){},performance:{now:()=>0},statusEl:{},macNotice:{hidden:true},
        fetch:async(_,init)=>{bodies.push(JSON.parse(init.body));return {ok:true,json:async()=>({})}}
      });
  for(const reverse of [false,true]){
    api.feedbackFrames.set(7,42);
    for(const ack of [reverse,!reverse]) api.pairInput(7,ack?10:50,ack);
    await api.postInput({op:'click'});
    assert.deepEqual(bodies.at(-1).x11_feedback,[42,7,40000]);
    await api.postInput({op:'key'});
    assert.equal(bodies.at(-1).x11_feedback,undefined);
  }
  api.pairInput(8,10,true);
  api.pairInput(8,20,false);
  await api.postInput({});
  assert.deepEqual(bodies.at(-1),{});
  console.log('Confirmed browser feedback, both arrival orders and one-shot delivery passed');
})().catch(err=>{console.error(err);process.exitCode=1});
