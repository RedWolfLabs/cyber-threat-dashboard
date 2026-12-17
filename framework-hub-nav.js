/* RedWolf Labs 7.1: additive navigation; no nested frames */
(()=>{'use strict';if(document.getElementById('redwolf-framework-hub-link'))return;
const target='./framework-hub.html';
const candidates=[...document.querySelectorAll('aside,nav,[class*="sidebar"],[id*="sidebar"]')];
let host=candidates.find(el=>el.querySelector('a[href]')&&el.getBoundingClientRect().height>100);
if(!host){const links=[...document.querySelectorAll('a[href]')];const old=links.find(a=>/client management|framework mapping|cis v8/i.test(a.textContent));host=old?.parentElement||document.body;}
const anchor=document.createElement('a');anchor.id='redwolf-framework-hub-link';anchor.href=target;anchor.textContent='▣ Framework Assessment & Analytics';anchor.setAttribute('aria-label','Framework Assessment and Analytics Hub');
const sample=host.querySelector('a[href]');if(sample&&sample!==anchor){anchor.className=sample.className;anchor.style.cssText=sample.getAttribute('style')||'';}
anchor.style.display='block';anchor.style.padding=anchor.style.padding||'11px 12px';anchor.style.margin='4px 0';anchor.style.color=anchor.style.color||'#b7d8ff';anchor.style.textDecoration='none';anchor.style.borderRadius='8px';
const existing=[...host.querySelectorAll('a')].find(a=>/client management/i.test(a.textContent));if(existing)existing.insertAdjacentElement('afterend',anchor);else host.appendChild(anchor);
})();
