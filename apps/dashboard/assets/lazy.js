/* Optional screens keep their scripts out of the landing page's first request. */
(function(root){
  'use strict';
  const groups={
    code:{styles:['code-highlight.css'],scripts:['vendor/prism-core.min.js','vendor/prism-clike.min.js','vendor/prism-javascript.min.js','vendor/prism-typescript.min.js','vendor/prism-python.min.js','vendor/prism-json.min.js','code-highlight.js']},
    // Rule titles for the DAST tab's decision line.
    verdicts:{styles:[],scripts:['verdict-catalog-data.js']},
    guide:{styles:['pipeline-guide.css'],scripts:['sast-catalog-data.js','sast-catalog.js','verdict-catalog-data.js','verdict-catalog.js','pipeline-diagrams.js','pipeline-guide-content.js','pipeline-guide.js']}
  };
  const pending=new Map(),complete=new Set();
  let versions={};try{versions=JSON.parse(document.getElementById('hyena-asset-versions')?.textContent||'{}');}catch{}
  const url=file=>'assets/'+file+(versions[file]?'?v='+versions[file]:'');
  function load(name){
    if(complete.has(name))return Promise.resolve();
    if(pending.has(name))return pending.get(name);
    const group=groups[name];
    const promise=(async()=>{
      await Promise.all(group.styles.map(file=>new Promise((resolve,reject)=>{
        if(document.querySelector('link[data-lazy-file="'+file+'"]'))return resolve();
        const link=document.createElement('link');link.rel='stylesheet';link.href=url(file);
        link.dataset.lazyFile=file;
        link.onload=resolve;link.onerror=()=>{link.remove();reject(new Error($t('Could not load the page styles')));};document.head.append(link);
      })));
      for(const file of group.scripts)await new Promise((resolve,reject)=>{
        if(document.querySelector('script[data-lazy-file="'+file+'"]'))return resolve();
        const script=document.createElement('script');script.dataset.lazyFile=file;script.src=url(file);
        script.onload=resolve;script.onerror=()=>{script.remove();reject(new Error($t('Could not load the page script')));};document.head.append(script);
      });
      complete.add(name);
    })().finally(()=>pending.delete(name));
    pending.set(name,promise);return promise;
  }
  root.HyenaAssets={load,ready:name=>complete.has(name)};
})(window);
