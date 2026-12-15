/* RedWolf Labs: additive four-dimension control overview.
   Load AFTER the existing inline CIS analytics script. */
(function () {
  'use strict';
  if (typeof groups === 'undefined' || typeof all === 'undefined' || typeof dims === 'undefined' || typeof calc !== 'function' || typeof renderDetails !== 'function') {
    console.warn('CIS control overview: expected analytics engine not found.');
    return;
  }
  let mode = 'single';
  const originalDetails = renderDetails;
  const escapeText = value => String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const pct = value => value == null ? 'N/A' : value.toFixed(1) + '%';
  const dimensionLabel = d => d.label;
  const heat = document.getElementById('heat');
  const details = document.getElementById('detail');
  const gaps = document.getElementById('gaps');
  if (!heat || !details || !gaps) return;

  function overview() {
    const subset = all.filter(s => s.control === chosen);
    const summary = dims.map(d => ({d, ...calc(subset, d)}));
    const headings = '<tr><th>Safeguard</th>' + dims.map(d => '<th>' + escapeText(d.label) + '</th>').join('') + '</tr>';
    const body = subset.map(s => '<tr><th scope="row">' + escapeText(s.id) + '</th>' + dims.map(d => {
      const value = records[s.id]?.[d.key] || 'Not assessed';
      return '<td>' + escapeText(value) + '</td>';
    }).join('') + '</tr>').join('');
    details.innerHTML = '<h3>Control ' + chosen + ': ' + escapeText(groups[chosen - 1]) + '</h3>' +
      '<p class="small muted">All four assessment dimensions for this Control. Select a colored heatmap cell to return to the existing single-dimension breakdown.</p>' +
      '<div class="cis-overview-cards">' + summary.map(x =>
        '<div class="cis-overview-card"><strong>' + escapeText(dimensionLabel(x.d)) + '</strong><span class="cis-overview-score">' + pct(x.score) + '</span>' +
        '<small>' + x.applicable + ' assessed · ' + x.na + ' N/A · ' + x.missing + ' unassessed</small></div>'
      ).join('') + '</div>' +
      '<div class="cis-overview-scroll"><table class="cis-overview-table">' + headings + body + '</table></div>';
    gaps.innerHTML = '<h3>Control ' + chosen + ': All-Dimension Gaps</h3>' +
      summary.map(x => {
        const below = subset.filter(s => {
          const value = records[s.id]?.[x.d.key];
          return value !== 'Not Applicable' && (!value || x.d.choices.indexOf(value) < 3);
        }).length;
        return '<div class="row"><strong>' + escapeText(x.d.label) + '</strong><p class="small muted">' + below + ' unassessed or below the fourth maturity level · ' + x.na + ' N/A</p></div>';
      }).join('');
  }
  renderDetails = function () {
    if (mode === 'all') overview();
    else originalDetails();
  };

  heat.addEventListener('click', event => {
    const cell = event.target.closest('button[data-c]');
    if (cell) { mode = 'single'; return; }
    const label = event.target.closest('[data-control-overview]');
    if (!label) return;
    chosen = Number(label.dataset.controlOverview);
    mode = 'all';
    renderDetails();
    heat.querySelectorAll('[data-control-overview]').forEach(x => x.classList.toggle('cis-overview-selected', Number(x.dataset.controlOverview) === chosen));
  }, true);
  function makeClickable() {
    const elements = Array.from(heat.children);
    // Heatmap has five header elements, then five cells per Control.
    if (elements.length < 5 + groups.length * 5) return;
    groups.forEach((_, i) => {
      const label = elements[5 + i * 5];
      if (!label || label.hasAttribute('data-control-overview')) return;
      label.dataset.controlOverview = String(i + 1);
      label.classList.add('cis-overview-label');
      label.setAttribute('role', 'button');
      label.setAttribute('tabindex', '0');
      label.setAttribute('aria-label', 'Show all four dimensions for Control ' + (i + 1));
      label.addEventListener('keydown', e => {
        if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); label.click(); }
      });
    });
  }
  makeClickable();
  new MutationObserver(makeClickable).observe(heat, {childList:true});
})();
