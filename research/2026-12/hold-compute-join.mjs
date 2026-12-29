// Abstract acyclic single-acquisition interval only. No runtime cost proof.
// Enumerate all forward-edge graphs on five nodes, weighted by 1 or 3.
function verify(){
  const n=5, pairs=[];
  for(let i=0;i<n;i++)for(let j=i+1;j<n;j++)pairs.push([i,j]);
  const assert=(ok,msg)=>{if(!ok)throw Error(msg)};
  let graphs=0,assignments=0,checks=0,paths=0,mutants={minJoin:0,resetJoin:0};
  for(let g=0;g<2**pairs.length;g++){
    const next=Array.from({length:n},()=>[]);
    pairs.forEach(([i,j],k)=>{if(g&(1<<k))next[i].push(j)});
    const all=[];
    function walk(path){
      const i=path.at(-1);
      if(!next[i].length){all.push(path);return}
      for(const j of next[i])walk([...path,j]);
    }
    walk([0]);
    if(new Set(all.flat()).size!==n)continue;
    graphs++;
    for(let bits=0;bits<2**n;bits++){
      const costs=Array.from({length:n},(_,i)=>(bits&(1<<i))?3:1);
      const expected=Math.max(...all.map(p=>p.reduce((a,i)=>a+costs[i],0)));
      function join(mode){
        const inCost=Array(n).fill(null);inCost[0]=0;
        let out=0;
        for(let i=0;i<n;i++){
          const cur=inCost[i]+costs[i];
          if(!next[i].length)out=Math.max(out,cur);
          for(const j of next[i]){
            if(inCost[j]===null)inCost[j]=cur;
            else if(mode==="minJoin")inCost[j]=Math.min(inCost[j],cur);
            else if(mode==="resetJoin")inCost[j]=0;
            else inCost[j]=Math.max(inCost[j],cur);
          }
        }
        return out;
      }
      assert(join("max")===expected,"path differential");
      for(const m of Object.keys(mutants))if(join(m)!==expected)mutants[m]++;
      assignments++;checks++;paths+=all.length;
    }
  }
  assert(Object.values(mutants).every(x=>x>0),"mutation survived");
  return {scope:"DECLARED_ACYCLIC_HOLD_COMPUTE_ONLY",graphs,assignments,checks,paths,mutants};
}
console.log(JSON.stringify(verify()));
