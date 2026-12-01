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
.ms-table th,.ms-table td{border-bottom:1px solid #444;padding:8px;text-align:left;font-size:13px}
.ms-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px}
.ms-kpi{border:1px solid #444;padding:10px;border-radius:4px}
.ms-kpi .v{font-size:20px;font-weight:700;margin-top:4px}
.ms-hero{font-size:22px;font-weight:700;letter-spacing:.02em}
.ms-brand{display:inline-block;margin-left:8px;padding:2px 8px;border:1px solid #0f766e;border-radius:4px;font-size:12px;font-weight:600;letter-spacing:.08em;vertical-align:middle}
.ms-brandbar{margin:0 0 10px;font-size:13px;color:#888}
a.ms-btn{display:inline-block;padding:8px 12px;margin:4px 8px 4px 0;border:1px solid #0f766e;color:inherit;text-decoration:none;border-radius:4px}
</style>
{/literal}
<div class="ms-nav">
  <a href="/nodeworx/secureworx" class="ms-active">Dashboard</a>
  <a href="/nodeworx/secureworx/install">Install Stack</a>
  {if $status.links.modsecurity}<a href="{$status.links.modsecurity}">ModSecurity</a>{/if}
  {if $status.links.fail2ban}<a href="{$status.links.fail2ban}">Fail2Ban</a>{/if}
</div>

<div class="ms-brandbar"><strong>SecureWorx</strong> <span class="ms-brand">by MK</span></div>
<div class="ms-card">
  <div class="ms-hero">SecureWorx <span class="ms-brand">by MK</span></div>
  <p class="ms-muted">Global security hub by MK — ModSecurity (WAF) + Fail2Ban (bans) + firewall visibility.</p>
</div>

<div class="ms-grid">
  <div class="ms-kpi"><div class="ms-muted">Security score</div><div class="v">{$status.score.percent}%</div><div class="ms-muted">{$status.score.grade}</div></div>
  <div class="ms-kpi"><div class="ms-muted">Required checks</div><div class="v">{$status.score.required_ok}/{$status.score.required_total}</div></div>
  <div class="ms-kpi"><div class="ms-muted">Stack</div><div class="v">{if $status.state.stack_installed_at}<span class="ms-badge ms-on">Installed</span>{else}<span class="ms-badge ms-warn">Pending</span>{/if}</div></div>
</div>

{if $status.warnings}
<div class="ms-card">
  <strong>Attention</strong>
  {foreach from=$status.warnings item=w}
  <p class="ms-muted">• {$w|escape}</p>
  {/foreach}
  <p><a class="ms-btn" href="/nodeworx/secureworx/install">Install / repair stack</a></p>
</div>
{/if}

<div class="ms-card">
  <strong>Security features — On / Off</strong>
  <table class="ms-table">
    <tr><th>Feature</th><th>State</th><th>Detail</th></tr>
    {foreach from=$status.features item=f}
    <tr>
      <td>{$f.label|escape}{if $f.required} *{/if}</td>
      <td>{if $f.on}<span class="ms-badge ms-on">ON</span>{else}<span class="ms-badge ms-off">OFF</span>{/if}</td>
      <td class="ms-muted">{$f.detail|escape}</td>
    </tr>
    {/foreach}
  </table>
  <p class="ms-muted">* Required for a strong SecureWorx score.</p>
</div>

<div class="ms-card">
  <strong>Manage</strong>
  <p>
    {if $status.links.modsecurity}<a class="ms-btn" href="{$status.links.modsecurity}">Open ModSecurity</a>{/if}
    {if $status.links.fail2ban}<a class="ms-btn" href="{$status.links.fail2ban}">Open Fail2Ban</a>{/if}
    <a class="ms-btn" href="/nodeworx/secureworx/install">Install Stack</a>
  </p>
</div>
<p class="ms-muted">SecureWorx v{$plugin_version|escape} · by MK</p>
</div>
