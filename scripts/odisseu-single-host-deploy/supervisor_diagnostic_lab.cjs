'use strict';
// Prototype for a terminal supervisor reason before any process exit. This
// module is NOT wired into the real production supervisor or mounted there.
const fs=require('node:fs');
const path=require('node:path');
const PHASES=new Set(['WITNESS_READ','WITNESS_VERIFY','RELEASE_VERIFY','CHILD_START','CHILD_EXIT','CHILD_ERROR','STOP_SIGNAL']);
const REASONS=new Set(['refused','missing','expired','invalid','exit','spawn-error','signal']);
const SIGNALS=new Set(['SIGTERM','SIGINT','SIGKILL','SIGABRT']);
function record(dir,phase,reason,{code=null,signal=null}={}) {
  if(!PHASES.has(phase)||!REASONS.has(reason)||!(code===null||(Number.isInteger(code)&&code>=0&&code<=255))||!(signal===null||SIGNALS.has(signal)))throw new Error('diagnostic-invalid-enum');
  // Fixture-owned private existing directory, never arbitrary raw input.
  const resolved=fs.realpathSync(dir),st=fs.lstatSync(dir);
  if (resolved!==dir||!st.isDirectory()||st.uid!==process.getuid()||(st.mode&0o777)!==0o700)throw new Error('diagnostic-directory');
  const name=path.join(dir,'terminal.json');
  const data=Buffer.from(JSON.stringify({scope:'synthetic-supervisor-diagnostic-v1',role:'node',phase,reason,code,signal})+'\n');
  if(data.length>512)throw new Error('diagnostic-size');
  // Unique terminal record per incarnation, no overwrite or append of raw
  // errors. Durable file and directory before the process exits.
  const fd=fs.openSync(name,fs.constants.O_WRONLY|fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_NOFOLLOW,0o600);
  try{fs.writeFileSync(fd,data);fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
  const d=fs.openSync(dir,fs.constants.O_RDONLY|fs.constants.O_DIRECTORY|fs.constants.O_NOFOLLOW);
  try{fs.fsyncSync(d);}finally{fs.closeSync(d);}
}
module.exports={record};
