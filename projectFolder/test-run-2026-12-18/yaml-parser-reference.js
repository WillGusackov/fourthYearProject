/* Minimal YAML reader for the block-style output Kubernetes writes.
   Not a general YAML parser: no anchors, aliases, tags, multi-line plain
   scalars or non-empty flow collections, none of which appear in must-gather. */
function parseYaml(text){
  const raw=text.split("\n");
  let i=0;
  const at=n=>{const l=raw[n];return {ind:l.length-l.trimStart().length,t:l.trimStart()}};
  const peek=()=>{
    while(i<raw.length){
      const {ind,t}=at(i);
      if(t===""||t[0]==="#"||t==="---"||t==="..."){i++;continue}
      return {ind,t};
    }
    return null;
  };
  /* index of the ":" that ends a key, or -1 */
  const keyEnd=s=>{
    let q=0;
    for(let k=0;k<s.length;k++){
      const c=s[k];
      if(q){ if(c===q&&!(q==="'"&&s[k+1]==="'"))q=0; else if(q==="'"&&c==="'"&&s[k+1]==="'")k++; continue }
      if(c==='"'||c==="'"){q=c;continue}
      if(c===":"&&(k+1===s.length||s[k+1]===" "))return k;
    }
    return -1;
  };
  const quoteClosed=(s,q)=>{
    for(let k=1;k<s.length;k++){
      const c=s[k];
      if(q==='"'){if(c==="\\"){k++;continue}if(c==='"')return true}
      else{if(c==="'"){if(s[k+1]==="'"){k++;continue}return true}}
    }
    return false;
  };
  const unquote=s=>{
    if(s[0]==='"'){try{return JSON.parse(s)}catch{return s.slice(1,-1).replace(/\\(.)/g,(m,c)=>({n:"\n",t:"\t",r:"\r"}[c]??c))}}
    return s.slice(1,-1).replace(/''/g,"'");
  };
  const scalar=s=>{
    s=s.trim();
    if(s===""||s==="null"||s==="~")return null;
    if(s[0]==='"'||s[0]==="'")return unquote(s);
    if(s==="true")return true;
    if(s==="false")return false;
    if(/^-?\d+$/.test(s))return +s;
    if(/^-?(\d+\.\d*|\.\d+)$/.test(s))return +s;
    return s;
  };
  const blockScalar=(head,parent)=>{
    const fold=head[0]===">";
    const chomp=(head.match(/[+-]/)||[""])[0];
    const exp=head.match(/\d+/);
    let ind=exp?parent+ +exp[0]:null;
    const out=[];
    while(i<raw.length){
      const l=raw[i];
      if(l.trim()===""){out.push("");i++;continue}
      const li=l.length-l.trimStart().length;
      if(ind===null){if(li<=parent)break;ind=li}
      if(li<ind)break;
      out.push(l.slice(ind));i++;
    }
    while(out.length&&out[out.length-1]==="")out.pop();
    let s;
    if(fold){
      s="";
      for(let k=0;k<out.length;k++){
        const more=out[k+1]!==undefined;
        s+=out[k];
        if(more)s+=(out[k]===""||out[k+1]===""||/^\s/.test(out[k+1]))?"\n":" ";
      }
    } else s=out.join("\n");
    if(chomp!=="-"&&s!=="")s+="\n";
    return s;
  };
  const value=(rest,parent)=>{
    rest=rest.trim();
    if(rest==="{}"){i++;return {}}
    if(rest==="[]"){i++;return []}
    if(rest[0]==="|"||rest[0]===">"){i++;return blockScalar(rest,parent)}
    if(rest!==""){
      i++;
      /* a quoted scalar may run over several lines; the breaks fold to spaces */
      if((rest[0]==='"'||rest[0]==="'")&&!quoteClosed(rest,rest[0])){
        while(i<raw.length){
          const l=raw[i];i++;
          if(l.trim()===""){rest+="\\n";continue}
          rest=rest.replace(/\s+$/,"")+" "+l.trimStart();
          if(quoteClosed(rest,rest[0]))break;
        }
      }
      /* a plain scalar may continue on following, more indented lines */
      if(rest[0]!=='"'&&rest[0]!=="'"){
        while(i<raw.length){
          const l=raw[i];
          if(l.trim()==="")break;
          const li=l.length-l.trimStart().length;
          if(li<=parent)break;
          const t=l.trimStart();
          if(t[0]==="#")break;
          if(t[0]==="-"&&(t.length===1||t[1]===" "))break;
          if(keyEnd(t)>=0)break;
          rest+=" "+t;i++;
        }
      }
      return scalar(rest);
    }
    i++;
    const p=peek();
    if(!p)return null;
    if(p.ind>parent)return block(p.ind);
    /* a block sequence may sit at the same indent as the key it belongs to */
    if(p.ind===parent&&p.t[0]==="-"&&(p.t.length===1||p.t[1]===" "))return seq(parent);
    return null;
  };
  const block=ind=>{
    const p=peek();
    if(!p||p.ind<ind)return null;
    return p.t[0]==="-"&&(p.t.length===1||p.t[1]===" ")?seq(ind):map(ind);
  };
  const map=ind=>{
    const o={};
    for(;;){
      const p=peek();
      if(!p||p.ind!==ind)break;
      if(p.t[0]==="-"&&(p.t.length===1||p.t[1]===" "))break;
      const ke=keyEnd(p.t);
      if(ke<0)break;
      const rawKey=p.t.slice(0,ke);
      const key=(rawKey[0]==='"'||rawKey[0]==="'")?unquote(rawKey):rawKey;
      o[key]=value(p.t.slice(ke+1),ind);
    }
    return o;
  };
  const seq=ind=>{
    const a=[];
    for(;;){
      const p=peek();
      if(!p||p.ind!==ind)break;
      if(!(p.t[0]==="-"&&(p.t.length===1||p.t[1]===" ")))break;
      const after=p.t.slice(1);
      const lead=after.length-after.trimStart().length;
      const rest=after.trimStart();
      if(rest===""){i++;const q=peek();a.push(q&&q.ind>ind?block(q.ind):null);continue}
      const inner=ind+1+lead;
      /* a block scalar under "- " is indented relative to the dash, not the item */
      if(rest[0]==="|"||rest[0]===">"){i++;a.push(blockScalar(rest,ind));continue}
      if(keyEnd(rest)>=0){raw[i]=" ".repeat(inner)+rest;a.push(map(inner))}
      else{raw[i]=" ".repeat(inner)+rest;a.push(value(rest,ind))}
    }
    return a;
  };
  const p=peek();
  return p?block(p.ind):null;
}
module.exports={parseYaml};
