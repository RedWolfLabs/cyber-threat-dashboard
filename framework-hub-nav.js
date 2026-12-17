/* RedWolf Labs 7.1 sidebar placement fix */
(()=>{'use strict';
const id='redwolf-framework-hub-link';
const existing=document.getElementById(id);if(existing)existing.remove();
const nodes=[...document.querySelectorAll('a,button,[role="button"]')];
const normalize=s=>(s||'').replace(/\s+/g,' ').trim().toLowerCase();
const client=nodes.find(el=>normalize(el.textContent).includes('client management'));
const framework=nodes.find(el=>normalize(el.textContent).includes('frameworks & controls'));
const ref=client||framework;
if(!ref){console.warn('RedWolf Framework Hub: sidebar reference not found');return;}
const link=document.createElement('a');link.id=id;link.href='./framework-hub.html';link.textContent='▣ Framework Assessment & Analytics';
link.className=ref.className;link.setAttribute('aria-label','Framework Assessment and Analytics');
link.style.cssText=ref.getAttribute('style')||'';
link.style.display='block';link.style.textDecoration='none';
if(!link.style.padding)link.style.padding='12px 10px';
if(!link.style.color)link.style.color='#b9d8ff';
if(!link.style.borderRadius)link.style.borderRadius='8px';
const parent=ref.parentElement;
// If reference is inside a one-link wrapper, clone the wrapper's structure.
if(parent && parent.children.length===1 && parent.parentElement && !['NAV','ASIDE'].includes(parent.tagName)){
 const wrap=parent.cloneNode(false);wrap.appendChild(link);parent.insertAdjacentElement('afterend',wrap);
}else ref.insertAdjacentElement('afterend',link);
})();

