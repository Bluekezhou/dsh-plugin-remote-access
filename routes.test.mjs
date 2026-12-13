import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {pathToFileURL} from 'node:url';
import {createRoutes} from './routes.mjs';
const plugin='dsh-plugin-auto-memory';
const center={method:'POST',path:'/api/auto-memory/center',marker:'x-auto-memory-center'};
const dream={method:'POST',path:'/api/auto-memory/dream',marker:'x-auto-memory-dream'};

test('namespaces and exact paths only; never partially register invalid declarations',()=>{
  const routes=createRoutes();
  for(const patch of [{method:'GET'},{marker:'authorization'},{marker:'x-other-client'},{path:'/api/other/center'},
    {path:'/_vpn-admin'},{path:'/api/auto-memory/*'},{path:center.path+'?x=1'},{path:center.path+'/'},
    {path:center.path+'/%2e'},{path:center.path+'/..'},{marker:'x-auto-memory-test\n'},{upstream:'https://example.org'}]){
    assert.throws(()=>routes.register(plugin,[dream,{...center,...patch}]));
    assert.equal(routes.get(dream.path),undefined);
  }
  assert.throws(()=>routes.register('dsh-plugin-forwarded',[{method:'POST',path:'/api/forwarded/a',marker:'x-forwarded-for'}]));
  assert.throws(()=>routes.service.register([center]));
  const off=routes.register(plugin,[center]);
  assert.throws(()=>routes.register(plugin,[dream,center]));
  assert.equal(routes.snapshot().conflicts,1);assert.equal(routes.get(dream.path),undefined);
  off();routes.register(plugin,[center]);off();assert.equal(routes.get(center.path).legacy,false);
});

test('legacy ownership is restored, never overridden with a different header',()=>{
  const routes=createRoutes(),task={...center,path:'/api/auto-memory/tasks',marker:'x-auto-memory-task'};
  assert.throws(()=>routes.register(plugin,[{...task,marker:'x-auto-memory-other'}]));
  const off=routes.register(plugin,[task]);assert.equal(routes.get(task.path).legacy,false);
  off();assert.equal(routes.get(task.path).legacy,true);
});

test('installed Cordis traces optional consumer ownership and disposes on both lifetimes',{skip:!process.env.DSH_INSTALL_DIR},async t=>{
  const load=createRequire(process.env.DSH_INSTALL_DIR+'/package.json');
  const {Context}=await import(pathToFileURL(load.resolve('@deepseek-ai/cordis')));
  const root=new Context();t.after(()=>root.fiber.dispose());
  const routes=createRoutes();
  const consumer=root.plugin(ctx=>{
    ctx.fiber.entry={options:{name:plugin}};
    ctx.inject(['remoteAccessRoutes'],scope=>{scope.remoteAccessRoutes.register([center]);});
  });
  await consumer;
  assert.equal(routes.get(center.path),undefined);
  const provide=()=>root.plugin(ctx=>{ctx.provide('remoteAccessRoutes',routes.service);});
  const gateway=provide();await gateway;await new Promise(resolve=>setImmediate(resolve));
  assert.equal(routes.get(center.path)?.plugin,plugin);
  await gateway.dispose();assert.equal(routes.get(center.path),undefined);
  await provide();await new Promise(resolve=>setImmediate(resolve));
  assert.equal(routes.get(center.path)?.plugin,plugin);
  await consumer.dispose();assert.equal(routes.get(center.path),undefined);
});
