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
.ms-code{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px}
button{padding:8px 12px;cursor:pointer;margin-right:8px;margin-top:8px}

.ms-brand{display:inline-block;margin-left:6px;padding:1px 7px;border:1px solid #0f766e;border-radius:4px;font-size:11px;font-weight:600;letter-spacing:.06em;vertical-align:middle}
.ms-brandbar{margin:0 0 10px;font-size:13px;color:#888}
</style>
{/literal}
<div class="ms-nav">
  <a href="/nodeworx/secureworx">Dashboard</a>
  <a href="/nodeworx/secureworx/cve">CVE Watch</a>
  <a href="/nodeworx/secureworx/install" class="ms-active">Install Stack</a>
</div>

<div class="ms-card">
  <strong>Install maximum security stack</strong>
  <p class="ms-muted">MK SecureWorx deploys <b>ModSecurity</b> (WAF) + <b>Fail2Ban</b> (auto-bans), enables the bridge, and auto-whitelists server IPs.</p>
  <p class="ms-muted">{$availability.detail|escape}</p>
  <span class="ms-badge ms-on">Ready</span>
  <p class="ms-muted">If companions are missing, SecureWorx <b>auto-downloads</b> them from GitHub Releases (Ar4bnet-MK). You do not need their repos.</p>
</div>

<form method="post" action="/nodeworx/secureworx/install" onsubmit="return confirm('Install/configure ModSecurity AND Fail2Ban now?');">
  <input type="hidden" name="csrf" value="{$csrf|escape}" />
  <button type="submit" name="stack_mode" value="fresh"{if !$availability.ready} disabled="disabled"{/if}>Fresh — Install both</button>
  <button type="submit" name="stack_mode" value="adopt"{if !$availability.ready} disabled="disabled"{/if}>Adopt — Integrate both</button>
</form>

{if $result}
<div class="ms-card">
  {if $result.ok}<span class="ms-badge ms-on">SUCCESS</span>{else}<span class="ms-badge ms-off">FAILED</span>{/if}
  {$result.message|escape}
  <table class="ms-table">
    <tr><th>Step</th><th>OK</th><th>Message</th></tr>
    {foreach from=$result.steps item=s}
    <tr>
      <td class="ms-code">{$s.step|escape}</td>
      <td>{if $s.ok}<span class="ms-badge ms-on">yes</span>{else}<span class="ms-badge ms-off">no</span>{/if}</td>
      <td class="ms-muted">{$s.message|escape}</td>
    </tr>
    {/foreach}
  </table>
  <p><a href="/nodeworx/secureworx">Back to dashboard</a></p>
</div>
{/if}

<div class="ms-card">
  <strong>Shell alternative</strong>
  <pre class="ms-code">bash /root/iworx-security-stack-install.sh fresh
# or from SecureWorx package:
./install.sh stack</pre>
</div>
<p class="ms-muted">SecureWorx v{$plugin_version|escape} · by MK</p>
</div>
