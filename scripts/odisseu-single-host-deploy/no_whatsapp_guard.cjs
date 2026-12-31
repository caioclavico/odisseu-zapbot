'use strict';
// Test-only preload for original public application images. It arms before
// loading the bundle. ANY attempted Client or LocalAuth construction is fatal.
const Module = require('node:module');
const original = Module._load;
const wrapped = new WeakMap();
if (process.env.WHATSAPP_TRANSPORT !== 'disabled') process.exit(90);
function deny(name) {
  return new Proxy(function(){}, {
    apply(){ process.stderr.write('OFFLINE_SMOKE_WHATSAPP_CONSTRUCTOR_REFUSED '+name+'\n'); process.exit(91); },
    construct(){ process.stderr.write('OFFLINE_SMOKE_WHATSAPP_CONSTRUCTOR_REFUSED '+name+'\n'); process.exit(91); }
  });
}
const denied = { Client:deny('Client'), LocalAuth:deny('LocalAuth') };
Module._load = function(request, parent, isMain) {
  const result = original.apply(this,arguments);
  if (request === 'whatsapp-web.js' || /\/node_modules\/whatsapp-web\.js(?:\/|$)/.test(request)) {
    if (!result || typeof result !== 'object') process.exit(92);
    if (!wrapped.has(result)) {
      wrapped.set(result,new Proxy(result,{get(target,key,receiver){
        return Object.hasOwn(denied,key) ? denied[key] : Reflect.get(target,key,receiver);
      }}));
      process.stdout.write('OFFLINE_SMOKE_WHATSAPP_IMPORT_GUARDED\n');
    }
    return wrapped.get(result);
  }
  return result;
};
process.stdout.write('OFFLINE_SMOKE_CONSTRUCTOR_GUARD_ARMED\n');
