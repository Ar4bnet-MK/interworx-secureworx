<div class="ms-wrap">
{literal}
<style>
.ms-wrap{font-family:inherit}
.ms-nav{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 14px}
.ms-nav a{padding:6px 10px;border:1px solid #555;border-radius:4px;text-decoration:none}
.ms-nav a.ms-active{background:#0f766e;border-color:#0f766e;color:#fff}
.ms-badge{display:inline-block;padding:2px 8px;border-radius:4px;font-size:12px}
.ms-on{background:#e6f4ea;color:#137333}
.ms-off{background:#fce8e6;color:#c5221f}
.ms-warn{background:#fef7e0;color:#b06000}
.ms-muted{color:#888;font-size:12px}
.ms-card{border:1px solid #444;padding:12px;margin:10px 0;background:rgba(255,255,255,.04)}
.ms-table{width:100%;border-collapse:collapse;margin-top:12px}
.ms-table th,.ms-table td{border-bottom:1px solid #444;padding:8px;text-align:left;font-size:13px;vertical-align:top}
.ms-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px}
.ms-kpi{border:1px solid #444;padding:10px;border-radius:4px}
.ms-kpi .v{font-size:20px;font-weight:700;margin-top:4px}
.ms-hero{font-size:22px;font-weight:700}
.ms-brand{display:inline-block;margin-left:8px;padding:2px 8px;border:1px solid #0f766e;border-radius:4px;font-size:12px;font-weight:600;letter-spacing:.08em;vertical-align:middle}
button.ms-btn,a.ms-btn{display:inline-block;padding:8px 12px;margin:4px 8px 4px 0;border:1px solid #0f766e;color:inherit;text-decoration:none;border-radius:4px;background:transparent;cursor:pointer;font:inherit}
</style>
{/literal}
<div class="ms-nav">
  <a href="/nodeworx/secureworx">Dashboard</a>
  <a href="/nodeworx/secureworx/cve" class="ms-active">CVE Watch</a>
  <a href="/nodeworx/secureworx/install">Install Stack</a>
  {if $status.links.modsecurity}<a href="{$status.links.modsecurity}">ModSecurity</a>{/if}
  {if $status.links.fail2ban}<a href="{$status.links.fail2ban}">Fail2Ban</a>{/if}
</div>

<div class="ms-card">
  <div class="ms-hero">CVE Watch <span class="ms-brand">by MK</span></div>
  <p class="ms-muted">Live-from-source matching (OSV · wordpress.org · dnf/yum updateinfo). No CVE database is downloaded to this server — same model as Attack Inbox.</p>
</div>

{if $result}
<div class="ms-card">
  {if $result.ok}<span class="ms-badge ms-on">OK</span>{else}<span class="ms-badge ms-off">FAIL</span>{/if}
  <span class="ms-muted"> {$result.message|escape}</span>
</div>
{/if}

<div class="ms-grid">
  <div class="ms-kpi"><div class="ms-muted">Urgent</div><div class="v">{if $cve_dash.summary}{$cve_dash.summary.urgent}{else}—{/if}</div></div>
  <div class="ms-kpi"><div class="ms-muted">Host CVEs</div><div class="v">{if $cve_dash.summary}{$cve_dash.summary.host_cves}{else}—{/if}</div><div class="ms-muted">high/crit {$cve_dash.summary.host_high|default:0}</div></div>
  <div class="ms-kpi"><div class="ms-muted">Site findings</div><div class="v">{if $cve_dash.summary}{$cve_dash.summary.site_findings}{else}—{/if}</div><div class="ms-muted">high/crit {$cve_dash.summary.site_high|default:0}</div></div>
  <div class="ms-kpi"><div class="ms-muted">Last scan</div><div class="v" style="font-size:14px">{if $cve.ts}{$cve.ts|escape}{else}Never{/if}</div></div>
</div>

<div class="ms-card">
  <strong>Refresh</strong>
  <form method="post" action="/nodeworx/secureworx/cve" style="margin-top:8px">
    <input type="hidden" name="csrf" value="{$csrf|escape}" />
    <button class="ms-btn" type="submit" name="cve_op" value="refresh">Refresh now (4h cron also runs)</button>
    <button class="ms-btn" type="submit" name="cve_op" value="refresh_force">Force (clear answer cache)</button>
  </form>
  <p class="ms-muted">Cron: every 4 hours via <code>/etc/cron.d/iworx-secureworx-cve</code>. Answer caches TTL 24h.</p>
</div>

<div class="ms-card">
  <strong>Recommended host fixes</strong>
  <p class="ms-muted">What to run on this server (grouped by package). CVE IDs are listed under each fix.</p>
  {if $cve.host.fixes}
  <table class="ms-table">
    <tr><th>Package</th><th>CVEs</th><th>Fix (run as root)</th><th>Installs</th></tr>
    {foreach from=$cve.host.fixes item=fx}
    <tr>
      <td><strong>{$fx.package_name|escape}</strong><br /><span class="ms-muted">crit {$fx.critical|default:0} · imp {$fx.important|default:0}</span></td>
      <td>{$fx.cve_count|escape}<br /><span class="ms-muted">{$fx.sample_cves_text|escape}</span></td>
      <td><code>{$fx.fix_cmd|escape}</code></td>
      <td class="ms-muted">{$fx.fix_package|escape}</td>
    </tr>
    {/foreach}
  </table>
  {elseif $cve.host.items}
  <p class="ms-muted">Refresh CVE Watch to rebuild the fix summary.</p>
  {else}
  <p class="ms-muted">No outstanding host package fixes from vendor updateinfo.</p>
  {/if}
</div>

<div class="ms-card">
  <strong>Host package CVEs (detail)</strong>
  <p class="ms-muted">{if $cve.host.detail}{$cve.host.detail|escape}{else}Run refresh to query vendor updateinfo.{/if}</p>
  {if $cve.host.items}
  <table class="ms-table">
    <tr><th>CVE</th><th>Severity</th><th>Fix</th><th>NVD</th></tr>
    {foreach from=$cve.host.items item=it}
    <tr>
      <td>{$it.id|escape}</td>
      <td>{$it.severity|escape}</td>
      <td>
        {if $it.fix}{$it.fix|escape}<br />{/if}
        {if $it.fix_cmd}<code>{$it.fix_cmd|escape}</code>{elseif $it.package}<span class="ms-muted">{$it.package|escape}</span>{/if}
      </td>
      <td>{if $it.nvd}<a href="{$it.nvd|escape}" target="_blank" rel="noopener">NVD</a>{/if}</td>
    </tr>
    {/foreach}
  </table>
  {/if}
</div>

<div class="ms-card">
  <strong>Site CVE findings</strong>
  <p class="ms-muted">{if $cve.site.note}{$cve.site.note|escape}{/if}</p>
  {if $cve.site.findings}
  <table class="ms-table">
    <tr><th>Domain</th><th>App</th><th>Version</th><th>Finding</th><th>Sev</th><th>Fix</th></tr>
    {foreach from=$cve.site.findings item=f}
    <tr>
      <td>{$f.domain|escape}</td>
      <td>{$f.label|default:$f.app|escape}</td>
      <td>{$f.version|escape}</td>
      <td>{$f.cve|escape}<br /><span class="ms-muted">{$f.title|escape}</span>{if $f.nvd}<br /><a href="{$f.nvd|escape}" target="_blank" rel="noopener">advisory</a>{/if}</td>
      <td>{$f.severity|escape}</td>
      <td>{$f.fix|escape}<br /><span class="ms-muted">{$f.source|escape}</span></td>
    </tr>
    {/foreach}
  </table>
  {else}
  <p class="ms-muted">No critical/high site findings (or not scanned yet).</p>
  {/if}
</div>

<p class="ms-muted">SecureWorx v{$plugin_version|escape} · CVE Watch · by MK</p>
</div>
