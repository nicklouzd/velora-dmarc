/* Velora Up — free SPF / DKIM / DMARC checker.
   Runs entirely in the browser against Google DNS-over-HTTPS (dns.google).
   No data is sent to us: the queries go from the visitor's browser to Google DNS.
   The checkDomain() core is environment-agnostic so it can be self-tested in Node. */
'use strict';

var DOH_ENDPOINT = 'https://dns.google/resolve';
var DKIM_SELECTORS = ['default', 'google', 'selector1', 'selector2', 'zmail', 'k1', 's1', 'mail'];
var CONTACT_EMAIL = 'admin@veloraup.com';

function normalizeDomain(input) {
  if (!input) return '';
  var d = String(input).trim().toLowerCase();
  d = d.replace(/^https?:\/\//, '');
  d = d.replace(/\/.*$/, '');
  d = d.replace(/:\d+$/, '');
  d = d.replace(/\.$/, '');
  return d;
}

function isPlausibleDomain(d) {
  return /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(d) && d.length <= 253;
}

/* dns.google returns TXT data as one or more quoted chunks: "\"chunk1\" \"chunk2\"".
   Strip the quotes and join the chunks to get the real record string. */
function joinTxtData(data) {
  return String(data).replace(/"/g, '');
}

function txtRecords(json) {
  var out = [];
  if (!json || !json.Answer) return out;
  for (var i = 0; i < json.Answer.length; i++) {
    var a = json.Answer[i];
    if (a.type === 16 && typeof a.data === 'string') out.push(joinTxtData(a.data));
  }
  return out;
}

function dohTxt(name) {
  var url = DOH_ENDPOINT + '?name=' + encodeURIComponent(name) + '&type=TXT';
  return fetch(url, { headers: { 'Accept': 'application/dns-json' } })
    .then(function (r) {
      if (!r.ok) throw new Error('DNS lookup failed (HTTP ' + r.status + ')');
      return r.json();
    });
}

function parseTags(record) {
  var tags = {};
  var parts = record.split(';');
  for (var i = 0; i < parts.length; i++) {
    var p = parts[i].trim();
    if (!p) continue;
    var eq = p.indexOf('=');
    if (eq > 0) tags[p.slice(0, eq).trim().toLowerCase()] = p.slice(eq + 1).trim();
  }
  return tags;
}

function checkDmarc(domain) {
  return dohTxt('_dmarc.' + domain).then(function (json) {
    var records = txtRecords(json);
    var rec = null;
    for (var i = 0; i < records.length; i++) {
      if (/^v=DMARC1/i.test(records[i].trim())) { rec = records[i].trim(); break; }
    }
    if (!rec) {
      return {
        check: 'DMARC', rating: 'red', title: 'No DMARC record',
        detail: 'This domain publishes no DMARC record. Anyone can send email that claims to be from this domain, and the domain owner receives no reports about it.',
        record: null, policy: null
      };
    }
    var tags = parseTags(rec);
    var p = (tags.p || '').toLowerCase();
    var pct = tags.pct ? parseInt(tags.pct, 10) : 100;
    var base = { check: 'DMARC', record: rec, policy: p || null };
    if (p === 'reject') {
      base.rating = 'green';
      base.title = pct < 100 ? 'Enforced: reject (partial, pct=' + pct + '%)' : 'Enforced: reject';
      base.detail = pct < 100
        ? 'Receivers are told to refuse forged mail, but only for ' + pct + '% of it. The ramp plan finishes the job: pct=100 at p=reject.'
        : 'Receivers are told to refuse email that fails authentication. Forged mail using this domain is blocked.';
      return base;
    }
    if (p === 'quarantine') {
      base.rating = 'yellow';
      base.title = pct < 100 ? 'Partly enforced: quarantine (pct=' + pct + '%)' : 'Partly enforced: quarantine';
      base.detail = 'Forged mail is sent to spam rather than refused' + (pct < 100 ? ', and only for ' + pct + '% of mail' : '') + '. Better than nothing; p=reject is the finish line.';
      return base;
    }
    if (p === 'none') {
      base.rating = 'yellow';
      base.title = 'Monitoring only (p=none)';
      base.detail = 'A DMARC record exists, but it asks receivers to deliver forged mail anyway and only send reports. That is the correct first step of a ramp — on its own it stops nothing.';
      return base;
    }
    base.rating = 'red';
    base.title = 'DMARC record found but no valid policy (p=)';
    base.detail = 'The record publishes no usable p= policy, so receivers get no instruction. Treat it as unenforced.';
    return base;
  });
}

function checkSpf(domain) {
  return dohTxt(domain).then(function (json) {
    var records = txtRecords(json);
    var rec = null;
    for (var i = 0; i < records.length; i++) {
      if (/^v=spf1(\s|$)/i.test(records[i].trim())) { rec = records[i].trim(); break; }
    }
    if (!rec) {
      return {
        check: 'SPF', rating: 'red', title: 'No SPF record',
        detail: 'This domain publishes no SPF record, so receivers have no list of servers allowed to send its mail. Any server can claim to send for it.',
        record: null, ending: null
      };
    }
    var m = rec.match(/([+\-~?])all(\s|$)/i);
    var ending = m ? m[1] + 'all' : null;
    var base = { check: 'SPF', record: rec, ending: ending };
    if (ending === '-all') {
      base.rating = 'green'; base.title = 'Hard fail (-all)';
      base.detail = 'Servers not listed in this record are told to be refused. That is the strict setting — make sure every real sender is listed before relying on it.';
    } else if (ending === '~all') {
      base.rating = 'yellow'; base.title = 'Softfail (~all)';
      base.detail = 'Unlisted servers are marked suspicious but still delivered. Common while a domain is being set up; -all is the strict end state once every sender is listed.';
    } else if (ending === '?all') {
      base.rating = 'red'; base.title = 'Neutral (?all)';
      base.detail = 'The record takes no position on unlisted servers. Receivers learn almost nothing from it.';
    } else if (ending === '+all') {
      base.rating = 'red'; base.title = 'Pass-all (+all) — dangerous';
      base.detail = 'This record authorises every server on the internet to send mail for the domain. It should be fixed immediately.';
    } else {
      base.rating = 'yellow'; base.title = 'Record present, no "all" mechanism';
      base.detail = 'The record lists senders but gives no explicit instruction for unlisted ones. Receivers fall back to guessing.';
    }
    return base;
  });
}

function checkDkim(domain) {
  var attempts = DKIM_SELECTORS.map(function (sel) {
    return dohTxt(sel + '._domainkey.' + domain).then(function (json) {
      var records = txtRecords(json);
      for (var i = 0; i < records.length; i++) {
        var r = records[i];
        if (/p=[A-Za-z0-9+/=]{20,}/.test(r) || /^v=DKIM1/i.test(r.trim())) {
          return { selector: sel, record: r };
        }
      }
      return null;
    }).catch(function () { return null; });
  });
  return Promise.all(attempts).then(function (results) {
    var found = [];
    for (var i = 0; i < results.length; i++) if (results[i]) found.push(results[i]);
    if (found.length) {
      return {
        check: 'DKIM', rating: 'green', title: 'Key published (' + found.map(function (f) { return f.selector; }).join(', ') + ')',
        detail: 'A DKIM public key is published under the ' + found.map(function (f) { return '"' + f.selector + '"'; }).join(', ') + ' selector' + (found.length > 1 ? 's' : '') + ', so receivers can verify signed mail. A published key does not prove every sender signs — the paid report checks each sender.',
        record: found[0].record, found: found
      };
    }
    return {
      check: 'DKIM', rating: 'yellow', title: 'No key found for common selectors',
      detail: 'We checked the common selectors (' + DKIM_SELECTORS.join(', ') + ') and found no key. That does not prove DKIM is missing — your provider may use a custom selector. The paid before-report identifies each sender and its selector.',
      record: null, found: []
    };
  });
}

function summarize(domain, dmarc, spf, dkim) {
  var bits = [];
  bits.push(spf.rating === 'red' && !spf.record ? 'no SPF record'
    : 'SPF ending in ' + (spf.ending || 'no explicit policy'));
  bits.push(dkim.found && dkim.found.length ? 'a DKIM key published' : 'no DKIM key on common selectors');
  var dmarcBit = !dmarc.record ? 'no DMARC record at all'
    : dmarc.policy === 'reject' ? 'DMARC enforced at p=reject'
    : dmarc.policy === 'quarantine' ? 'DMARC only at p=quarantine'
    : 'DMARC in monitor-only mode (p=none)';
  var verdict = !dmarc.record
    ? 'Anyone can send email claiming to be from this domain, and nothing pushes back.'
    : dmarc.policy === 'reject'
      ? 'Forged mail claiming to be from this domain is refused. This is the end state we ramp clients to.'
      : 'Forged mail claiming to be from this domain would still be delivered.';
  return domain + ' has ' + bits[0] + ', ' + bits[1] + ', and ' + dmarcBit + '. ' + verdict;
}

function checkDomain(input) {
  var domain = normalizeDomain(input);
  if (!isPlausibleDomain(domain)) {
    return Promise.reject(new Error('That does not look like a domain. Enter something like yourbusiness.com'));
  }
  return Promise.all([checkDmarc(domain), checkSpf(domain), checkDkim(domain)])
    .then(function (r) {
      return { domain: domain, dmarc: r[0], spf: r[1], dkim: r[2], summary: summarize(domain, r[0], r[1], r[2]) };
    })
    .catch(function (e) {
      throw new Error('Lookup failed — the domain may not exist, or DNS is unreachable right now. (' + e.message + ')');
    });
}

/* ---------- Browser wiring (skipped under Node) ---------- */
if (typeof document !== 'undefined') {
  document.addEventListener('DOMContentLoaded', function () {
    var form = document.getElementById('check-form');
    if (!form) return;
    var input = document.getElementById('check-domain');
    var button = document.getElementById('check-button');
    var status = document.getElementById('check-status');
    var results = document.getElementById('check-results');

    function esc(s) {
      return String(s == null ? '' : s)
        .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;');
    }

    function card(r) {
      return '<div class="result-card rating-' + esc(r.rating) + '">' +
        '<div class="result-head"><span class="result-name">' + esc(r.check) + '</span>' +
        '<span class="badge badge-' + esc(r.rating) + '">' + esc(r.rating.toUpperCase()) + '</span></div>' +
        '<p class="result-title">' + esc(r.title) + '</p>' +
        '<p class="result-detail">' + esc(r.detail) + '</p>' +
        (r.record ? '<code class="result-record">' + esc(r.record) + '</code>' : '') +
        '</div>';
    }

    form.addEventListener('submit', function (ev) {
      ev.preventDefault();
      var domain = normalizeDomain(input.value);
      button.disabled = true;
      status.textContent = 'Reading public DNS records for ' + (domain || '…') + ' — about 5 seconds.';
      results.innerHTML = '';
      checkDomain(input.value).then(function (res) {
        status.textContent = '';
        var mailto = 'mailto:' + CONTACT_EMAIL +
          '?subject=' + encodeURIComponent('DMARC fix for ' + res.domain) +
          '&body=' + encodeURIComponent('Hi, I ran the free check on ' + res.domain + '. Please send the free before report.\n\nMy sending services (mailbox / newsletters / invoicing): ');
        results.innerHTML =
          '<p class="summary">' + esc(res.summary) + '</p>' +
          '<div class="result-grid">' + card(res.dmarc) + card(res.spf) + card(res.dkim) + '</div>' +
          '<div class="cta-box"><p><strong>Want us to fix it for you?</strong> US$149 flat per domain, files only, no access needed — ' +
          'you publish the records yourself, we never touch your DNS or mailbox.</p>' +
          '<a class="button" href="' + mailto + '">Email us your domain for the free before report</a></div>' +
          '<div class="upsell">' +
          '<p class="tag">Full Audit Report — US$29</p>' +
          '<h3>Your free check flagged what\'s missing. The full report shows what each gap means — and what the fix looks like.</h3>' +
          '<p>The free check reads your public DNS and flags what\'s missing. The full <strong>Domain Security Report (US$29)</strong> goes further:</p>' +
          '<ul>' +
          '<li>A per-record diagnosis of your DMARC, SPF and DKIM — what each finding means for your domain, in plain English</li>' +
          '<li>Your sending services, identified from public records, with the authentication status of each one</li>' +
          '<li>A preview of the exact fix records for your domain (key values masked)</li>' +
          '<li>The fix priority order and the 30-day step-up outline to p=reject</li>' +
          '<li>Numbered, dated and reproducible — every finding can be re-checked from public DNS in under a minute</li>' +
          '</ul>' +
          '<p><strong>US$29 — 100% credited toward the fix.</strong> If you order the US$149 Setup Pack afterwards, the $29 comes off in full: you pay US$120 more, not US$149.</p>' +
          '<a class="button" href="https://www.paypal.com/ncp/payment/46QHLB3FYQ2GS">Get the full diagnosis &amp; fix preview — US$29</a>' +
          '<p class="fineprint">Delivered as a PDF report by email within one business day. We never ask for access to your DNS or mailbox. Correct records stop others from spoofing your domain; no report can guarantee inbox placement, and we don\'t claim otherwise.</p>' +
          '</div>';
      }).catch(function (e) {
        status.textContent = e.message;
      }).then(function () { button.disabled = false; });
    });
  });
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = { checkDomain: checkDomain, normalizeDomain: normalizeDomain, DKIM_SELECTORS: DKIM_SELECTORS };
}
