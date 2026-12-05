// Research prototype; NOT normative or guest evidence.
// Retrofitting Effect Handlers onto OCaml (PLDI 2021), https://doi.org/10.1145/3453483.3454039
// Legacy oreslang-static-analysis.rs#3 and atto-source.java#1295 cover bounded effect IR and actor-state effects. This standalone finite call-graph oracle supplies independent recursion test cases; no authority grant.
// Run: node research/2026-12/effect-fixedpoint.mjs
function test(){
 const assert=(v,m)=>{if(!v)throw Error(m)};
 function infer(graph){
  const effects=new Map(Object.entries(graph).map(([id,n])=>[id,new Set(n.local)]));
  for(const n of Object.values(graph))for(const c of n.calls)if(!effects.has(c))throw Error("unknown call");
  let changed=true;while(changed){changed=false;for(const [id,n] of Object.entries(graph))for(const c of n.calls)for(const e of effects.get(c))if(!effects.get(id).has(e)){effects.get(id).add(e);changed=true;}}
  return Object.fromEntries([...effects].map(([id,s])=>[id,[...s].sort()]));
 }
 function reference(g,id){const seen=new Set(),out=new Set(),queue=[id];while(queue.length){const n=queue.pop();if(seen.has(n))continue;seen.add(n);for(const e of g[n].local)out.add(e);queue.push(...g[n].calls)}return [...out].sort()}
 let count=0;for(let edges=0;edges<512;edges++)for(let mask=0;mask<8;mask++){const g={};for(let i=0;i<3;i++)g[i]={local:mask&(1<<i)?["effect"+i]:[],calls:[0,1,2].filter(j=>edges&(1<<(3*i+j))).map(String)};const got=infer(g);for(let i=0;i<3;i++){assert(JSON.stringify(got[i])===JSON.stringify(reference(g,String(i))),"fixed point");count++}}
 let rejected=false;try{infer({a:{local:[],calls:["missing"]}})}catch{rejected=true}assert(rejected,"unknown call");return {cases:count,scope:"all directed graphs of 3 nodes and 8 local effect assignments; no source integration"};
}
console.log(JSON.stringify(test()));
