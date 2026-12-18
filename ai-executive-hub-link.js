/* RedWolf Labs: AI RMF Executive link, standalone navigation only. */
(()=>{'use strict';if(document.getElementById('rw-ai-executive-link'))return;
const links=[...document.querySelectorAll('a[href]')];
const history=links.find(a=>(a.getAttribute('href')||'').includes('nist-ai-rmf-history.html'));
const assessment=links.find(a=>(a.getAttribute('href')||'').includes('nist-ai-rmf-assessment.html'));
const anchor=history||assessment;
if(!anchor){console.warn('AI RMF section not found; no navigation changed.');return}
const link=document.createElement('a');link.id='rw-ai-executive-link';link.textContent='Executive Dashboard';link.className=anchor.className;link.href='./nist-ai-rmf-executive.html'+location.search;
if(anchor.hasAttribute('data-page'))link.setAttribute('data-page','nist-ai-rmf-executive.html');
anchor.insertAdjacentElement('afterend',link);
})();
