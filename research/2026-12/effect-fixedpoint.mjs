// Research prototype; NOT normative or guest evidence.
// Retrofitting Effect Handlers onto OCaml (PLDI 2021), https://doi.org/10.1145/3453483.3454039
// Legacy oreslang-static-analysis.rs#3 and atto-source.java#1295 cover bounded effect IR and actor-state effects. This standalone finite call-graph oracle supplies independent recursion test cases; no authority grant.
// Run: node research/2026-12/effect-fixedpoint.mjs
function test(){
 const assert=(v,m)=>{if(!v)throw Error(m)};
function infer(graph){
 const nodes=Object.entries(graph),effects=new Map(),callers=new Map(),universe=new Set();
 if(nodes.length>64)throw Error("node budget");
 for(const [id,n] of nodes){
  if(!n||!Array.isArray(n.local)||!Array.isArray(n.calls)||n.local.length>32)throw Error("invalid node");
  for(const effect of n.local){if(typeof effect!=="string"||!effect.length)throw Error("invalid effect");universe.add(effect);}
  effects.set(id,new Set(n.local));callers.set(id,new Set());
 }
 if(universe.size>32)throw Error("effect budget");
 let edges=0;
 for(const [id,n] of nodes){
  edges+=n.calls.length;if(edges>256)throw Error("edge budget");
  for(const c of n.calls){if(typeof c!=="string"||!effects.has(c))throw Error("unknown call");callers.get(c).add(id);}
 }
 // Each queued (node,effect) fact is new. At most 64*32 facts and 256*32 edge visits.
 const work=[];for(const [id,set] of effects)for(const e of set)work.push([id,e]);
 for(let i=0;i<work.length;i++){
  const [callee,e]=work[i];for(const caller of callers.get(callee)){const target=effects.get(caller);if(!target.has(e)){target.add(e);work.push([caller,e]);}}
 }
 return Object.fromEntries([...effects].map(([id,s])=>[id,[...s].sort()]));
}
function boundedEffectTests(infer){
 const check=(p,m)=>{if(!p)throw Error(m)};
 function reference(g,id){const seen=new Set(),out=new Set(),queue=[id];while(queue.length){const n=queue.pop();if(seen.has(n))continue;seen.add(n);for(const e of g[n].local)out.add(e);queue.push(...g[n].calls)}return [...out].sort()}
 let count=0;for(let edges=0;edges<512;edges++)for(let mask=0;mask<8;mask++){const g={};for(let i=0;i<3;i++)g[i]={local:mask&(1<<i)?["effect"+i]:[],calls:[0,1,2].filter(j=>edges&(1<<(3*i+j))).map(String)};const got=infer(g);for(let i=0;i<3;i++){check(JSON.stringify(got[i])===JSON.stringify(reference(g,String(i))),"fixed point");count++}}
 const empty={local:[],calls:[]};
 const invalid=[{a:{local:[],calls:["missing"]}},{a:{local:[null],calls:[]}},{a:{local:[],calls:Array(257).fill("a")}},{a:{local:Array.from({length:33},(_,i)=>String(i)),calls:[]}},{a:{local:"network",calls:[]}},Object.fromEntries(Array.from({length:65},(_,i)=>[String(i),empty])),{a:{local:[],calls:[null]}}];
 let rejected=0;for(const g of invalid){try{infer(g)}catch{rejected++}}check(rejected===invalid.length,"fail closed on invalid graphs");
 const chain=Object.fromEntries(Array.from({length:64},(_,i)=>[String(i),{local:i===63?["suspend"]:[],calls:i===63?["0"]:[String(i+1)]}]));
 const result=infer(chain);check(Object.values(result).every(s=>s.length===1&&s[0]==="suspend"),"64-node recursive propagation");
 return {comparisons:count,additionalCases:invalid.length+1,scope:"finite effect set inference, not authority or handler semantics"};
}
 console.log(JSON.stringify(boundedEffectTests(infer)));
 // Guarded-wait classification, independent of compiler admission.
 // UNKNOWN represents a conservatively modeled external call; pure rows
 // do not constitute a full compositional ownership or termination proof.
 function guardedWaitTests(){
   const mask=1|2|4|8|64;
   const tags=[0,1,2,4,8,16,32,64];
   const deny=(held,bits)=>held&&(bits&mask)!==0;
   let comparisons=0,omittedSuspend=0,omittedUnknown=0;
   for(let edges=0;edges<512;edges++){
     const reach=Array.from({length:3},(_,i)=>Array.from({length:3},(_,j)=>i===j||!!(edges&(1<<(3*i+j)))));
     for(let k=0;k<3;k++)for(let i=0;i<3;i++)for(let j=0;j<3;j++)reach[i][j]||=reach[i][k]&&reach[k][j];
     // Four assignments per node: neutral, bounded wait, UNKNOWN, lock.
     for(let assignment=0;assignment<64;assignment++){
       const local=Array.from({length:3},(_,i)=>[0,8,64,1][(assignment>>(2*i))&3]);
       const graph=Object.fromEntries(local.map((bits,i)=>[String(i),{
         local:tags.filter(bit=>bit&&(bits&bit)).map(String),
         calls:[0,1,2].filter(j=>edges&(1<<(3*i+j))).map(String)
       }]));
       const got=infer(graph);
       for(let i=0;i<3;i++){
         const actual=got[i].reduce((bits,x)=>bits|Number(x),0);
         const expected=local.reduce((bits,x,j)=>bits|(reach[i][j]?x:0),0);
         assert(actual===expected,"transitive wait summary");
         for(const held of [false,true]){
           const want=held&&local.some((x,j)=>reach[i][j]&&x!==0);
           assert(deny(held,actual)===want,"guarded effect admission");
           comparisons++;
           if(want&&!(held&&(actual&(mask&~8))))omittedSuspend++;
           if(want&&!(held&&(actual&(mask&~64))))omittedUnknown++;
         }
       }
     }
   }
   assert(omittedSuspend>0&&omittedUnknown>0,"mutant survived");
   for(const bits of tags)assert(deny(true,bits)===[1,2,4,8,64].includes(bits),"single-effect mask");
   return {comparisons,omittedSuspend,omittedUnknown,scope:"abstract may-effect hazard only; NOT_EXECUTED Rust or guest"};
 }
 console.log(JSON.stringify(guardedWaitTests()));

 function reference(g,id){const seen=new Set(),out=new Set(),queue=[id];while(queue.length){const n=queue.pop();if(seen.has(n))continue;seen.add(n);for(const e of g[n].local)out.add(e);queue.push(...g[n].calls)}return [...out].sort()}
 let count=0;for(let edges=0;edges<512;edges++)for(let mask=0;mask<8;mask++){const g={};for(let i=0;i<3;i++)g[i]={local:mask&(1<<i)?["effect"+i]:[],calls:[0,1,2].filter(j=>edges&(1<<(3*i+j))).map(String)};const got=infer(g);for(let i=0;i<3;i++){assert(JSON.stringify(got[i])===JSON.stringify(reference(g,String(i))),"fixed point");count++}}
 let rejected=false;try{infer({a:{local:[],calls:["missing"]}})}catch{rejected=true}assert(rejected,"unknown call");return {cases:count,scope:"all directed graphs of 3 nodes and 8 local effect assignments; no source integration"};
}
console.log(JSON.stringify(test()));
