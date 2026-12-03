use super::state::AppState;
use super::views::layout;
use crate::audit;
use crate::objects;
use crate::tailscale::{User, UserClaims};
use crate::yubikey;
use axum::{
    extract::{Form, State},
    response::{Html, IntoResponse},
    Extension, Json,
};
use lmdb::Transaction;
use rand::RngExt;
use serde::Deserialize;
use v_htmlescape::escape_fmt;

// ── Admin dashboard ──────────────────────────────────────────────────────────

pub async fn admin_dashboard(
    State(state): State<AppState>,
    Extension(claims): Extension<UserClaims>,
) -> impl IntoResponse {
    let admin_user = claims.email.clone().unwrap_or_default();
    let base_dn = &state.config.base_dn;

    let csrf_token: String = {
        let mut rng = rand::rng();
        (&mut rng)
            .sample_iter(rand::distr::Alphanumeric)
            .take(32)
            .map(char::from)
            .collect()
    };

    // Fetch data in parallel-ish (cached so fast)
    let ts_users = state
        .tailscale
        .cached_list_users()
        .await
        .unwrap_or_default();
    let ts_devices = state
        .tailscale
        .cached_list_devices()
        .await
        .unwrap_or_default();
    let entries = objects::get_all_entries(
        &state.tailscale,
        Some((&state.env, state.yubikey_db)),
        base_dn,
    )
    .await;

    let total_users = ts_users.len();
    let total_devices = ts_devices.len();
    let total_entries = entries.len();
    let online_devices = ts_devices.iter().filter(|d| d.authorized).count();

    // ── Stats cards ──
    let stats_html = format!(
        r#"<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:1rem;margin-bottom:2rem;">
            <div style="background:var(--light-gray);padding:1.5rem;border:1px solid var(--text);">
                <div style="font-size:2rem;font-weight:bold;">{}</div>
                <div>Users</div>
            </div>
            <div style="background:var(--light-gray);padding:1.5rem;border:1px solid var(--text);">
                <div style="font-size:2rem;font-weight:bold;">{}</div>
                <div>Devices</div>
            </div>
            <div style="background:var(--light-gray);padding:1.5rem;border:1px solid var(--text);">
                <div style="font-size:2rem;font-weight:bold;">{}</div>
                <div>Authorized</div>
            </div>
            <div style="background:var(--light-gray);padding:1.5rem;border:1px solid var(--text);">
                <div style="font-size:2rem;font-weight:bold;">{}</div>
                <div>LDAP Entries</div>
            </div>
        </div>"#,
        total_users, total_devices, online_devices, total_entries
    );

    // ── Users table ──
    let mut users_rows = String::new();
    for u in &ts_users {
        let uid = u.login_name.split('@').next().unwrap_or(&u.login_name);
        let dn = format!("uid={},ou=people,{}", uid, base_dn);
        let creds_opt: Option<objects::UserCredentials> =
            state.env.begin_ro_txn().ok().and_then(|txn| {
                txn.get(state.yubikey_db, &dn.as_bytes())
                    .ok()
                    .and_then(|b| serde_json::from_slice::<objects::UserCredentials>(b).ok())
            });
        let keys = creds_opt.map(|c| c.keys).unwrap_or_default();

        let mut keys_display = String::new();
        if keys.is_empty() {
            keys_display
                .push_str("<span style=\"color:var(--gray);font-style:italic;\">None</span>");
        } else {
            keys_display.push_str("<ul style=\"list-style:none;padding:0;margin:0;\">");
            for k in &keys {
                let label_str = k.label.as_deref().unwrap_or("");
                let label_fmt = if !label_str.is_empty() {
                    format!(" ({})", escape_fmt(label_str))
                } else {
                    String::new()
                };
                keys_display.push_str(&format!(
                    "<li style=\"margin-bottom:0.25rem;display:flex;align-items:center;gap:0.5rem;\">
                        <code>{}</code>{}
                        <form action=\"/admin/keys/revoke\" method=\"post\" style=\"display:inline;margin-left:auto;\" onsubmit=\"return confirm('Revoke key {} from {}?');\">
                            <input type=\"hidden\" name=\"csrf\" value=\"{}\">
                            <input type=\"hidden\" name=\"target_user\" value=\"{}\">
                            <input type=\"hidden\" name=\"public_id\" value=\"{}\">
                            <button type=\"submit\" style=\"background:#d9534f;color:white;border:none;padding:0.15rem 0.4rem;font-size:0.75rem;cursor:pointer;\">Revoke</button>
                        </form>
                    </li>",
                    escape_fmt(&k.public_id),
                    label_fmt,
                    escape_fmt(&k.public_id),
                    escape_fmt(uid),
                    csrf_token,
                    escape_fmt(uid),
                    escape_fmt(&k.public_id)
                ));
            }
            keys_display.push_str("</ul>");
        }

        let action_form = format!(
            "<details>
                <summary style=\"cursor:pointer;font-size:0.85rem;color:var(--link);\">+ Add Key</summary>
                <form action=\"/admin/keys/register\" method=\"post\" style=\"margin-top:0.5rem;display:flex;flex-direction:column;gap:0.3rem;\">
                    <input type=\"hidden\" name=\"csrf\" value=\"{}\">
                    <input type=\"hidden\" name=\"target_user\" value=\"{}\">
                    <input type=\"text\" name=\"label\" placeholder=\"Label (optional)\" style=\"padding:0.25rem 0.4rem;font-size:0.8rem;\">
                    <input type=\"password\" name=\"otp\" placeholder=\"Touch YubiKey here\" required autocomplete=\"off\" style=\"padding:0.25rem 0.4rem;font-size:0.8rem;font-family:monospace;\">
                    <button type=\"submit\" style=\"padding:0.25rem 0.5rem;cursor:pointer;font-size:0.8rem;\">Register</button>
                </form>
            </details>",
            csrf_token,
            escape_fmt(uid)
        );

        users_rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td style=\"min-width:240px;\">{}</td><td style=\"min-width:180px;\">{}</td></tr>",
            escape_fmt(uid),
            escape_fmt(&u.login_name),
            escape_fmt(&u.role),
            escape_fmt(&u.status),
            keys_display,
            action_form
        ));
    }
    let users_table = format!(
        r#"<h2>Users</h2>
        <table>
            <thead><tr><th>UID</th><th>Login</th><th>Role</th><th>Status</th><th>Registered YubiKeys</th><th>Actions</th></tr></thead>
            <tbody>{}</tbody>
        </table>"#,
        users_rows
    );

    // ── Devices table ──
    let mut devices_rows = String::new();
    for d in &ts_devices {
        let hostname = if d.hostname.is_empty() {
            d.name.trim_end_matches('.').to_string()
        } else {
            d.hostname.clone()
        };
        let addrs = d.addresses.join(", ");
        let auth_badge = if d.authorized {
            "<span style=\"color:green;\">\u{2713}</span>"
        } else {
            "<span style=\"color:red;\">\u{2717}</span>"
        };
        let last_seen = d.last_seen.format("%Y-%m-%d %H:%M").to_string();
        let first_ip = d.addresses.first().map(|a| a.as_str()).unwrap_or(&d.id);
        let ts_device_url = format!("https://login.tailscale.com/admin/machines/{}", first_ip);
        devices_rows.push_str(&format!(
            "<tr><td><a href=\"{}\" target=\"_blank\">{}</a></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            ts_device_url,
            escape_fmt(&hostname),
            escape_fmt(&addrs),
            escape_fmt(&d.os),
            auth_badge,
            escape_fmt(&d.user),
            escape_fmt(&last_seen)
        ));
    }
    let devices_table = format!(
        r#"<h2>Devices</h2>
        <table>
            <thead><tr><th>Hostname</th><th>Addresses</th><th>OS</th><th>Auth</th><th>User</th><th>Last Seen</th></tr></thead>
            <tbody>{}</tbody>
        </table>"#,
        devices_rows
    );

    // ── LDAP entries summary ──
    let people_count = entries.keys().filter(|k| k.contains("ou=people")).count();
    let groups_count = entries.keys().filter(|k| k.contains("ou=groups")).count();
    let machines_count = entries.keys().filter(|k| k.contains("ou=machines")).count();
    let ldap_summary = format!(
        r#"<h2>LDAP Directory</h2>
        <p>Base DN: <code>{}</code></p>
        <table>
            <thead><tr><th>OU</th><th>Entry Count</th></tr></thead>
            <tbody>
                <tr><td>ou=people</td><td>{}</td></tr>
                <tr><td>ou=groups</td><td>{}</td></tr>
                <tr><td>ou=machines</td><td>{}</td></tr>
            </tbody>
        </table>"#,
        escape_fmt(base_dn),
        people_count,
        groups_count,
        machines_count
    );

    let body = format!(
        r#"<header>
            <strong>dit0</strong>
            <a href="/">Profile</a>
            <a href="/admin" class="active">Admin</a>
            <span style="margin-left:auto;">{}</span>
        </header>
        <div class="main-content">
            <h1>Admin Dashboard</h1>
            {}
            <h2>Audit Log</h2>
            <div style="display:flex;align-items:center;gap:0.5rem;margin-bottom:0.5rem;flex-wrap:wrap;" id="cal-controls">
                <button id="cal-zoom-out" title="Zoom out">&minus;</button>
                <span id="cal-level" style="min-width:60px;text-align:center;font-weight:bold;"></span>
                <button id="cal-zoom-in" title="Zoom in">+</button>
                <button id="cal-prev" title="Previous">&larr;</button>
                <span id="cal-title" style="min-width:180px;text-align:center;font-weight:bold;"></span>
                <button id="cal-next" title="Next">&rarr;</button>
                <button id="cal-today">Today</button>
            </div>
            <div class="graph-container" style="min-height:180px;overflow-x:auto;" id="cal-container"></div>
            <div style="display:grid;grid-template-columns:1fr 1fr;gap:1rem;margin:2rem 0;">
                <div class="graph-container" style="height:280px;" id="chart-types"></div>
                <div class="graph-container" style="height:280px;" id="chart-timeline"></div>
            </div>
            <div id="audit-table-container"></div>
            {}
            {}
            {}
        </div>
        <script src="https://d3js.org/d3.v7.min.js"></script>
        <script>
        (function() {{
            fetch('/admin/api/audit')
                .then(r => r.json())
                .then(events => {{
                    initCalendar(events);
                    renderTypePie(events);
                    renderTimeline(events);
                    renderTable(events);
                }});

            /* ── Interactive Calendar Heatmap ─────────────────────── */
            function initCalendar(events) {{
                const levels = ['year','month','week','day'];
                let levelIdx = 0;
                let anchor = new Date();

                function startOf(date, level) {{
                    const d = new Date(date);
                    if (level === 'year')  {{ d.setMonth(0,1); d.setHours(0,0,0,0); }}
                    if (level === 'month') {{ d.setDate(1); d.setHours(0,0,0,0); }}
                    if (level === 'week')  {{ const day = d.getDay(); d.setDate(d.getDate() - day); d.setHours(0,0,0,0); }}
                    if (level === 'day')   {{ d.setHours(0,0,0,0); }}
                    return d;
                }}

                function addPeriod(date, level, n) {{
                    const d = new Date(date);
                    if (level === 'year')  d.setFullYear(d.getFullYear() + n);
                    if (level === 'month') d.setMonth(d.getMonth() + n);
                    if (level === 'week')  d.setDate(d.getDate() + 7 * n);
                    if (level === 'day')   d.setDate(d.getDate() + n);
                    return d;
                }}

                function titleFor(date, level) {{
                    const fmt = d3.timeFormat;
                    if (level === 'year')  return fmt('%Y')(date);
                    if (level === 'month') return fmt('%B %Y')(date);
                    if (level === 'week')  {{
                        const end = addPeriod(date, 'day', 6);
                        return fmt('%d %b')(date) + ' – ' + fmt('%d %b %Y')(end);
                    }}
                    if (level === 'day')   return fmt('%A, %d %B %Y')(date);
                    return '';
                }}

                function render() {{
                    const level = levels[levelIdx];
                    d3.select('#cal-level').text(level);
                    const base = startOf(anchor, level);
                    d3.select('#cal-title').text(titleFor(base, level));

                    d3.select('#cal-container').selectAll('*').remove();

                    if (level === 'year')  renderYear(base, events);
                    if (level === 'month') renderMonth(base, events);
                    if (level === 'week')  renderWeek(base, events);
                    if (level === 'day')   renderDay(base, events);
                }}

                d3.select('#cal-zoom-in').on('click', () => {{ if (levelIdx < levels.length - 1) {{ levelIdx++; render(); }} }});
                d3.select('#cal-zoom-out').on('click', () => {{ if (levelIdx > 0) {{ levelIdx--; render(); }} }});
                d3.select('#cal-prev').on('click', () => {{ anchor = addPeriod(anchor, levels[levelIdx], -1); render(); }});
                d3.select('#cal-next').on('click', () => {{ anchor = addPeriod(anchor, levels[levelIdx],  1); render(); }});
                d3.select('#cal-today').on('click', () => {{ anchor = new Date(); render(); }});

                render();
            }}

            /* bucket helper: key = YYYY-MM-DD */
            function dayKey(d) {{ return d3.timeFormat('%Y-%m-%d')(d instanceof Date ? d : new Date(d * 1000)); }}
            function hourKey(d) {{ return d3.timeFormat('%Y-%m-%d %H')(d instanceof Date ? d : new Date(d * 1000)); }}

            function bucketByDay(events) {{
                const m = {{}};
                events.forEach(e => {{
                    const k = dayKey(e.ts);
                    if (!m[k]) m[k] = {{total:0, failure:0}};
                    m[k].total++;
                    if (e.result === 'failure') m[k].failure++;
                }});
                return m;
            }}
            function bucketByHour(events) {{
                const m = {{}};
                events.forEach(e => {{
                    const k = hourKey(e.ts);
                    if (!m[k]) m[k] = {{total:0, failure:0}};
                    m[k].total++;
                    if (e.result === 'failure') m[k].failure++;
                }});
                return m;
            }}

            function heatColor(count, maxCount, failRatio) {{
                if (count === 0) return 'var(--light-gray)';
                const intensity = Math.min(count / Math.max(maxCount, 1), 1);
                if (failRatio > 0.5) {{
                    const r = Math.round(200 + 55 * intensity);
                    const g = Math.round(230 - 180 * intensity);
                    const b = Math.round(230 - 180 * intensity);
                    return `rgb(${{r}},${{g}},${{b}})`;
                }}
                const r = Math.round(230 - 180 * intensity);
                const g = Math.round(230 - 30 * intensity);
                const b = Math.round(230 - 180 * intensity);
                return `rgb(${{r}},${{g}},${{b}})`;
            }}

            /* ── Year view: 53 columns x 7 rows like GitHub ───── */
            function renderYear(yearStart, events) {{
                const container = d3.select('#cal-container');
                const cellSize = 16;
                const gap = 2;
                const dayNames = ['S','M','T','W','T','F','S'];
                const yr = yearStart.getFullYear();
                const jan1 = new Date(yr, 0, 1);
                const dec31 = new Date(yr, 11, 31);
                const dayOfWeekJan1 = jan1.getDay();
                const totalDays = Math.round((dec31 - jan1) / 86400000) + 1;
                const weeks = Math.ceil((totalDays + dayOfWeekJan1) / 7);

                const margin = {{left: 24, top: 24}};
                const width = margin.left + weeks * (cellSize + gap) + 20;
                const height = margin.top + 7 * (cellSize + gap) + 20;

                const svg = container.append('svg').attr('width', width).attr('height', height);

                // Day labels
                dayNames.forEach((n, i) => {{
                    svg.append('text').attr('x', margin.left - 4).attr('y', margin.top + i * (cellSize + gap) + cellSize * 0.75)
                       .attr('text-anchor','end').attr('font-size',10).text(n);
                }});

                const buckets = bucketByDay(events);
                const maxCount = Math.max(...Object.values(buckets).map(b => b.total), 1);

                // Month labels
                const months = d3.timeMonths(jan1, new Date(yr + 1, 0, 1));
                months.forEach(m => {{
                    const daysSince = Math.round((m - jan1) / 86400000);
                    const col = Math.floor((daysSince + dayOfWeekJan1) / 7);
                    svg.append('text')
                       .attr('x', margin.left + col * (cellSize + gap))
                       .attr('y', margin.top - 6)
                       .attr('font-size', 10).text(d3.timeFormat('%b')(m));
                }});

                for (let d = 0; d < totalDays; d++) {{
                    const date = new Date(yr, 0, 1 + d);
                    const dow = date.getDay();
                    const weekNum = Math.floor((d + dayOfWeekJan1) / 7);
                    const key = dayKey(date);
                    const bucket = buckets[key] || {{total:0, failure:0}};
                    const failRatio = bucket.total > 0 ? bucket.failure / bucket.total : 0;

                    svg.append('rect')
                       .attr('x', margin.left + weekNum * (cellSize + gap))
                       .attr('y', margin.top + dow * (cellSize + gap))
                       .attr('width', cellSize).attr('height', cellSize)
                       .attr('rx', 2)
                       .attr('fill', heatColor(bucket.total, maxCount, failRatio))
                       .attr('stroke', '#ccc').attr('stroke-width', 0.5)
                       .style('cursor', 'pointer')
                       .on('click', () => {{
                           // Zoom into that day
                           d3.select('#cal-zoom-in').node().__data__ = date;
                           // hack: set anchor & level directly
                           // We rely on closure
                       }})
                       .append('title').text(`${{key}}: ${{bucket.total}} events (${{bucket.failure}} failures)`);
                }}
            }}

            /* ── Month view: grid of days ────────────────────── */
            function renderMonth(monthStart, events) {{
                const container = d3.select('#cal-container');
                const cellSize = 36;
                const gap = 3;
                const yr = monthStart.getFullYear();
                const mo = monthStart.getMonth();
                const daysInMonth = new Date(yr, mo + 1, 0).getDate();
                const startDow = new Date(yr, mo, 1).getDay();
                const cols = 7;
                const rows = Math.ceil((daysInMonth + startDow) / 7);

                const dayNames = ['Sun','Mon','Tue','Wed','Thu','Fri','Sat'];
                const margin = {{left: 10, top: 30}};
                const width = margin.left + cols * (cellSize + gap) + 10;
                const height = margin.top + rows * (cellSize + gap) + 10;

                const svg = container.append('svg').attr('width', width).attr('height', height);

                // headers
                dayNames.forEach((n, i) => {{
                    svg.append('text').attr('x', margin.left + i * (cellSize + gap) + cellSize / 2)
                       .attr('y', margin.top - 8).attr('text-anchor','middle').attr('font-size',11).text(n);
                }});

                const buckets = bucketByDay(events);
                const maxCount = Math.max(...Object.values(buckets).map(b => b.total), 1);

                for (let d = 0; d < daysInMonth; d++) {{
                    const date = new Date(yr, mo, d + 1);
                    const dow = (d + startDow) % 7;
                    const row = Math.floor((d + startDow) / 7);
                    const key = dayKey(date);
                    const bucket = buckets[key] || {{total:0, failure:0}};
                    const failRatio = bucket.total > 0 ? bucket.failure / bucket.total : 0;

                    const g = svg.append('g').style('cursor','pointer');
                    g.append('rect')
                       .attr('x', margin.left + dow * (cellSize + gap))
                       .attr('y', margin.top + row * (cellSize + gap))
                       .attr('width', cellSize).attr('height', cellSize)
                       .attr('rx', 3)
                       .attr('fill', heatColor(bucket.total, maxCount, failRatio))
                       .attr('stroke', '#aaa').attr('stroke-width', 0.5);
                    g.append('text')
                       .attr('x', margin.left + dow * (cellSize + gap) + cellSize / 2)
                       .attr('y', margin.top + row * (cellSize + gap) + cellSize / 2 + 4)
                       .attr('text-anchor','middle').attr('font-size',11)
                       .text(d + 1);
                    g.append('title').text(`${{key}}: ${{bucket.total}} events (${{bucket.failure}} failures)`);
                }}
            }}

            /* ── Week view: 7 columns x 24 hour rows ─────────── */
            function renderWeek(weekStart, events) {{
                const container = d3.select('#cal-container');
                const cellW = 80;
                const cellH = 18;
                const gap = 2;
                const margin = {{left: 44, top: 28}};
                const width = margin.left + 7 * (cellW + gap) + 10;
                const height = margin.top + 24 * (cellH + gap) + 10;

                const svg = container.append('svg').attr('width', width).attr('height', height);

                const dayNames = ['Sun','Mon','Tue','Wed','Thu','Fri','Sat'];
                for (let col = 0; col < 7; col++) {{
                    const d = new Date(weekStart);
                    d.setDate(d.getDate() + col);
                    svg.append('text')
                       .attr('x', margin.left + col * (cellW + gap) + cellW / 2)
                       .attr('y', margin.top - 8)
                       .attr('text-anchor','middle').attr('font-size',11)
                       .text(dayNames[d.getDay()] + ' ' + d.getDate());
                }}
                for (let row = 0; row < 24; row++) {{
                    svg.append('text')
                       .attr('x', margin.left - 4)
                       .attr('y', margin.top + row * (cellH + gap) + cellH * 0.75)
                       .attr('text-anchor','end').attr('font-size',9)
                       .text(String(row).padStart(2,'0'));
                }}

                const buckets = bucketByHour(events);
                const maxCount = Math.max(...Object.values(buckets).map(b => b.total), 1);

                for (let col = 0; col < 7; col++) {{
                    for (let row = 0; row < 24; row++) {{
                        const d = new Date(weekStart);
                        d.setDate(d.getDate() + col);
                        d.setHours(row, 0, 0, 0);
                        const key = hourKey(d);
                        const bucket = buckets[key] || {{total:0, failure:0}};
                        const failRatio = bucket.total > 0 ? bucket.failure / bucket.total : 0;

                        svg.append('rect')
                           .attr('x', margin.left + col * (cellW + gap))
                           .attr('y', margin.top + row * (cellH + gap))
                           .attr('width', cellW).attr('height', cellH)
                           .attr('rx', 2)
                           .attr('fill', heatColor(bucket.total, maxCount, failRatio))
                           .attr('stroke', '#ccc').attr('stroke-width', 0.5)
                           .append('title').text(`${{key}}:00 — ${{bucket.total}} events (${{bucket.failure}} failures)`);
                    }}
                }}
            }}

            /* ── Day view: 24 rows with 6x10-min buckets ─────── */
            function renderDay(dayStart, events) {{
                const container = d3.select('#cal-container');
                const cellW = 60;
                const cellH = 22;
                const gap = 2;
                const cols = 6; // 10-min buckets
                const margin = {{left: 44, top: 28}};
                const width = margin.left + cols * (cellW + gap) + 10;
                const height = margin.top + 24 * (cellH + gap) + 10;

                const svg = container.append('svg').attr('width', width).attr('height', height);

                // Column headers: :00, :10, :20, :30, :40, :50
                for (let c = 0; c < cols; c++) {{
                    svg.append('text')
                       .attr('x', margin.left + c * (cellW + gap) + cellW / 2)
                       .attr('y', margin.top - 8)
                       .attr('text-anchor','middle').attr('font-size',10)
                       .text(':' + String(c * 10).padStart(2,'0'));
                }}
                for (let row = 0; row < 24; row++) {{
                    svg.append('text')
                       .attr('x', margin.left - 4)
                       .attr('y', margin.top + row * (cellH + gap) + cellH * 0.7)
                       .attr('text-anchor','end').attr('font-size',10)
                       .text(String(row).padStart(2,'0'));
                }}

                // Bucket by 10-min
                const bucketMap = {{}};
                events.forEach(e => {{
                    const d = new Date(e.ts * 1000);
                    const k = d3.timeFormat('%Y-%m-%d %H')(d) + ':' + String(Math.floor(d.getMinutes() / 10) * 10).padStart(2,'0');
                    if (!bucketMap[k]) bucketMap[k] = {{total:0, failure:0}};
                    bucketMap[k].total++;
                    if (e.result === 'failure') bucketMap[k].failure++;
                }});
                const maxCount = Math.max(...Object.values(bucketMap).map(b => b.total), 1);

                const dayStr = d3.timeFormat('%Y-%m-%d')(dayStart);
                for (let row = 0; row < 24; row++) {{
                    for (let c = 0; c < cols; c++) {{
                        const min = c * 10;
                        const key = dayStr + ' ' + String(row).padStart(2,'0') + ':' + String(min).padStart(2,'0');
                        const bucket = bucketMap[key] || {{total:0, failure:0}};
                        const failRatio = bucket.total > 0 ? bucket.failure / bucket.total : 0;

                        svg.append('rect')
                           .attr('x', margin.left + c * (cellW + gap))
                           .attr('y', margin.top + row * (cellH + gap))
                           .attr('width', cellW).attr('height', cellH)
                           .attr('rx', 2)
                           .attr('fill', heatColor(bucket.total, maxCount, failRatio))
                           .attr('stroke', '#ccc').attr('stroke-width', 0.5)
                           .append('title').text(`${{key}} — ${{bucket.total}} events (${{bucket.failure}} failures)`);
                    }}
                }}
            }}

            /* ── Timeline bar chart (bottom-left) ───────────────── */
            function renderTimeline(events) {{
                const container = d3.select('#chart-timeline');
                const width = container.node().clientWidth;
                const height = container.node().clientHeight;
                const margin = {{top: 20, right: 20, bottom: 40, left: 50}};
                const w = width - margin.left - margin.right;
                const h = height - margin.top - margin.bottom;

                const svg = container.append('svg').attr('width', width).attr('height', height);
                const g = svg.append('g').attr('transform', `translate(${{margin.left}},${{margin.top}})`);

                if (events.length === 0) {{
                    g.append('text').attr('x', w/2).attr('y', h/2).attr('text-anchor','middle').text('No events yet');
                    return;
                }}

                const now = Math.floor(Date.now()/1000);
                const bucketSize = 60;
                const lookback = 3600;
                const minTs = now - lookback;
                const buckets = {{}};
                for (let t = minTs; t <= now; t += bucketSize) buckets[t] = {{success:0, failure:0}};
                events.forEach(e => {{
                    if (e.ts < minTs) return;
                    const key = Math.floor((e.ts - minTs) / bucketSize) * bucketSize + minTs;
                    if (!buckets[key]) buckets[key] = {{success:0, failure:0}};
                    if (e.result === 'failure') buckets[key].failure++;
                    else buckets[key].success++;
                }});
                const data = Object.entries(buckets).map(([k,v]) => ({{t:+k, ...v}})).sort((a,b) => a.t - b.t);

                const x = d3.scaleTime().domain([new Date(minTs*1000), new Date(now*1000)]).range([0, w]);
                const maxY = d3.max(data, d => d.success + d.failure) || 1;
                const y = d3.scaleLinear().domain([0, maxY]).nice().range([h, 0]);

                g.append('g').attr('transform', `translate(0,${{h}})`).call(d3.axisBottom(x).ticks(6).tickFormat(d3.timeFormat('%H:%M')));
                g.append('g').call(d3.axisLeft(y).ticks(5));
                g.append('path').datum(data).attr('fill','#4caf50').attr('fill-opacity',0.6)
                    .attr('d', d3.area().x(d => x(new Date(d.t*1000))).y0(h).y1(d => y(d.success)));
                g.append('path').datum(data).attr('fill','#f44336').attr('fill-opacity',0.6)
                    .attr('d', d3.area().x(d => x(new Date(d.t*1000))).y0(d => y(d.success)).y1(d => y(d.success + d.failure)));

                svg.append('text').attr('x', width/2).attr('y', height - 4).attr('text-anchor','middle').attr('font-size',11).text('Events / minute (last hour)');
            }}

            /* ── Event type donut (bottom-right) ────────────────── */
            function renderTypePie(events) {{
                const container = d3.select('#chart-types');
                const width = container.node().clientWidth;
                const height = container.node().clientHeight;
                const radius = Math.min(width, height) / 2 - 30;

                const svg = container.append('svg').attr('width', width).attr('height', height);
                const g = svg.append('g').attr('transform', `translate(${{width/2}},${{height/2}})`);

                if (events.length === 0) {{
                    g.append('text').attr('text-anchor','middle').text('No events yet');
                    return;
                }}

                const counts = {{}};
                events.forEach(e => {{ counts[e.event] = (counts[e.event]||0) + 1; }});
                const data = Object.entries(counts).map(([k,v]) => ({{key:k, value:v}}));

                const color = d3.scaleOrdinal(d3.schemeTableau10);
                const pie = d3.pie().value(d => d.value).sort(null);
                const arc = d3.arc().innerRadius(radius * 0.4).outerRadius(radius);

                g.selectAll('path').data(pie(data)).enter().append('path')
                    .attr('d', arc).attr('fill', (d,i) => color(i))
                    .attr('stroke', 'var(--background)').attr('stroke-width', 2);

                const labelArc = d3.arc().innerRadius(radius * 0.75).outerRadius(radius * 0.75);
                g.selectAll('text.label').data(pie(data)).enter().append('text')
                    .attr('class','label')
                    .attr('transform', d => `translate(${{labelArc.centroid(d)}})`)
                    .attr('text-anchor','middle').attr('font-size',10)
                    .text(d => d.data.value > 0 ? d.data.key.replace('ldap_','').replace('credentials_','cred_') : '');

                svg.append('text').attr('x', width/2).attr('y', height - 4).attr('text-anchor','middle').attr('font-size',11).text('Event type distribution');
            }}

            /* ── Recent events table ────────────────────────────── */
            function renderTable(events) {{
                const container = d3.select('#audit-table-container');
                const recent = events.slice(-100).reverse();
                if (recent.length === 0) {{
                    container.append('p').text('No audit events recorded yet.');
                    return;
                }}

                container.append('h2').text('Recent Events');
                const table = container.append('table');
                table.append('thead').append('tr').selectAll('th')
                    .data(['Time','Event','Result','Actor','Detail'])
                    .enter().append('th').text(d => d);

                const rows = table.append('tbody').selectAll('tr')
                    .data(recent).enter().append('tr');

                rows.append('td').text(d => new Date(d.ts * 1000).toLocaleString());
                rows.append('td').text(d => d.event);
                rows.append('td').text(d => d.result)
                    .style('color', d => d.result === 'failure' ? 'red' : 'inherit');
                rows.append('td').text(d => d.actor);
                rows.append('td').style('max-width','300px').style('overflow','hidden')
                    .style('text-overflow','ellipsis').style('white-space','nowrap')
                    .text(d => d.detail);
            }}
        }})();
        </script>"#,
        escape_fmt(&admin_user),
        stats_html,
        users_table,
        devices_table,
        ldap_summary
    );

    let set_cookie = format!("tsdit_csrf={}; Path=/; Secure; SameSite=Strict", csrf_token);
    (
        [
            ("Set-Cookie", set_cookie.as_str()),
            ("Content-Security-Policy", "default-src 'self'; img-src 'self' data: https:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline' https://d3js.org"),
            ("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload"),
        ],
        Html(super::views::base_layout("Admin Dashboard", &body)),
    )
        .into_response()
}

/// JSON API: return all audit events so D3 charts can fetch data.
pub async fn admin_audit_api(State(state): State<AppState>) -> impl IntoResponse {
    let events = state.audit_log.snapshot().await;
    Json(events).into_response()
}

#[derive(Deserialize)]
pub struct SetupForm {
    pub csrf: Option<String>,
    pub otp: Option<String>,
    pub label: Option<String>,
    pub key_role: Option<String>,
}

#[derive(Deserialize)]
pub struct ResetForm {
    pub csrf: Option<String>,
    pub public_id: Option<String>,
}

fn verify_csrf(cookie: &str, form_csrf: Option<&String>) -> Result<(), Html<String>> {
    let form_csrf =
        form_csrf.ok_or_else(|| Html(layout("Error", "<h1>Missing CSRF token</h1>")))?;
    let cookie_csrf = cookie
        .split(';')
        .filter_map(|part| part.trim().strip_prefix("tsdit_csrf="))
        .next();
    match cookie_csrf {
        Some(val) if val == form_csrf => Ok(()),
        _ => Err(Html(layout("Error", "<h1>Invalid CSRF token</h1>"))),
    }
}

async fn render_profile(state: &AppState, user: &User, csrf_token: Option<&str>) -> String {
    let username = user
        .login_name
        .split('@')
        .next()
        .unwrap_or(&user.login_name);

    let base_dn = &state.config.base_dn;
    let dn = format!("uid={},ou=people,{}", username, base_dn);

    let creds_opt: Option<objects::UserCredentials> =
        state.env.begin_ro_txn().ok().and_then(|txn| {
            txn.get(state.yubikey_db, &dn.as_bytes())
                .ok()
                .and_then(|bytes| serde_json::from_slice::<objects::UserCredentials>(bytes).ok())
        });

    let keys = creds_opt.map(|c| c.keys).unwrap_or_default();
    let csrf = csrf_token.unwrap_or("");

    let keys_table = if !keys.is_empty() {
        let mut rows = String::new();
        for key in &keys {
            let label = key.label.as_deref().unwrap_or("—");
            let reg_date = chrono::DateTime::from_timestamp(key.registered_at as i64, 0)
                .map(|dt| dt.format("%Y-%m-%d %H:%M:%S UTC").to_string())
                .unwrap_or_else(|| "Unknown".to_string());
            let role = key.key_role.as_deref().unwrap_or("Unspecified");

            rows.push_str(&format!(
                r#"<tr>
                    <td><code>{}</code></td>
                    <td>{}</td>
                    <td>{}</td>
                    <td>{}</td>
                    <td>
                        <form action="/credentials/reset" method="post" style="display:inline;" onsubmit="return confirm('Revoke this YubiKey?');">
                            <input type="hidden" name="csrf" value="{}">
                            <input type="hidden" name="public_id" value="{}">
                            <button type="submit" style="background:#d9534f;color:white;border:none;padding:0.25rem 0.5rem;cursor:pointer;">Revoke</button>
                        </form>
                    </td>
                </tr>"#,
                escape_fmt(&key.public_id),
                escape_fmt(label),
                escape_fmt(role),
                escape_fmt(&reg_date),
                csrf,
                escape_fmt(&key.public_id)
           ));
        }

        format!(
            r#"<h4>Registered YubiKeys</h4>
            <table style="width:100%;margin-bottom:1.5rem;">
                <thead>
                    <tr><th>Public ID</th><th>Label</th><th>Role</th><th>Registered At</th><th>Action</th></tr>
                </thead>
                <tbody>{}</tbody>
            </table>"#,
            rows
        )
    } else {
        r#"<p style="margin-bottom:1rem;color:var(--gray);">No YubiKeys registered yet. Register a key below to enable LDAP client authentication.</p>"#.to_string()
    };

    let tailnet_id = if !user.tailnet_id.is_empty() {
        &user.tailnet_id
    } else {
        "N/A"
    };

    let body = format!(
        r#"<div style="background:var(--light-gray);padding:1rem;border:1px solid var(--text);margin-bottom:1.5rem;">
            <strong>LDAP Login Instructions</strong>
            <p style="margin-top:0.5rem;">When logging into LDAP-bound machines or clients, use your <strong>Tailnet ID</strong> (or UID/email) as your username:</p>
            <p style="margin-top:0.25rem;"><strong>Tailnet ID:</strong> <code>{}</code> | <strong>UID:</strong> <code>{}</code></p>
            <p style="margin-top:0.5rem;">When prompted for a password, simply <strong>touch your registered YubiKey</strong>.</p>
        </div>

        {}

        <h4>Register a New YubiKey</h4>
        <form action="/credentials/setup" method="post" style="margin-top: 1rem; display:flex; flex-direction:column; gap:0.75rem;">
            <input type="hidden" name="csrf" value="{}">
            <div>
                <label for="label" style="display:block;margin-bottom:0.25rem;">Key Label (optional):</label>
                <input type="text" name="label" id="label" placeholder="e.g. Primary YubiKey 5C" style="width:100%;padding:0.5rem;">
            </div>
            <div>
                <label for="otp" style="display:block;margin-bottom:0.25rem;">YubiKey OTP (touch your key):</label>
                <input type="password" name="otp" id="otp" required autocomplete="off" autofocus placeholder="Insert YubiKey and press its button" style="width:100%;padding:0.5rem;font-family:monospace;">
            </div>
            <div>
                <label for="key_role" style="display:block;margin-bottom:0.25rem;">Key Role:</label>
                <select name="key_role" id="key_role" style="width:100%;padding:0.5rem;">
                    <option value="">Select role</option>
                    <option value="primary">Primary</option>
                    <option value="backup">Backup</option>
                </select>
            </div>
            <button type="submit" style="padding:0.6rem 1.2rem;cursor:pointer;font-weight:bold;">Register YubiKey</button>
        </form>"#,
        escape_fmt(tailnet_id),
        escape_fmt(username),
        keys_table,
        csrf
    );

    super::views::base_layout(
        &format!(
            "Profile: {}",
            escape_fmt(user.display_name.as_deref().unwrap_or(""))
        ),
        &format!(
            r#"
            <header>
                <strong>dit0</strong>
                <a href="/" class="active">Profile</a>
                <a href="/admin">Admin</a>
            </header>
            <div class="main-content">
            <div style="max-width: 650px; margin: 2rem auto; padding: 2rem;">
                <div style="display: flex; align-items: center; margin-bottom: 1rem;">
                    <img src="{}" width="64" height="64" style="border-radius: 50%; margin-right: 1rem;">
                    <div>
                        <h2 style="font-size: 1.5rem; font-weight: bold;">{}</h2>
                        <p>{}</p>
                    </div>
                </div>
                <h3>YubiKey Authentication</h3>
                {}
            </div>
            </div>
            "#,
            escape_fmt(user.profile_pic_url.as_deref().unwrap_or("")),
            escape_fmt(user.display_name.as_deref().unwrap_or("")),
            escape_fmt(&format!("uid={},ou=people,{}", username, base_dn)),
            body
        ),
    )
}

pub async fn user(
    State(state): State<AppState>,
    Extension(claims): Extension<UserClaims>,
) -> impl IntoResponse {
    let email = claims
        .email
        .clone()
        .or(claims.preferred_username.clone())
        .or(claims.username.clone())
        .unwrap_or_default();

    let ts_users = state
        .tailscale
        .cached_list_users()
        .await
        .unwrap_or_default();
    let email_uid = email.split('@').next().unwrap_or(&email);

    let user_obj = ts_users
        .into_iter()
        .find(|u| {
            let u_uid = u.login_name.split('@').next().unwrap_or(&u.login_name);
            u.login_name.eq_ignore_ascii_case(&email)
                || u_uid.eq_ignore_ascii_case(email_uid)
                || (!u.tailnet_id.is_empty() && u.tailnet_id.eq_ignore_ascii_case(&email))
        })
        .or_else(|| {
            if !email.is_empty() {
                Some(User {
                    id: claims.sub.clone().unwrap_or_default(),
                    display_name: claims.name.clone().or_else(|| Some(email.clone())),
                    login_name: email.clone(),
                    profile_pic_url: claims.picture.clone(),
                    tailnet_id: String::new(),
                    created: chrono::Utc::now(),
                    role: "member".to_string(),
                    status: "active".to_string(),
                })
            } else {
                None
            }
        });

    let csrf_token: String = {
        let mut rng = rand::rng();
        (&mut rng)
            .sample_iter(rand::distr::Alphanumeric)
            .take(32)
            .map(char::from)
            .collect()
    };

    if let Some(u) = user_obj {
        let body = render_profile(&state, &u, Some(&csrf_token)).await;
        let set_cookie = format!("tsdit_csrf={}; Path=/; Secure; SameSite=Strict", csrf_token);
        return (
            [
                ("Set-Cookie", set_cookie.as_str()),
                ("Content-Security-Policy", "default-src 'self'; img-src 'self' data: https:; style-src 'self' 'unsafe-inline'"),
                ("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload"),
            ],
            Html(body),
        )
            .into_response();
    }

    (
        [
            ("Content-Security-Policy", "default-src 'self';"),
            ("Strict-Transport-Security", "max-age=63072000"),
            ("Set-Cookie", ""),
        ],
        Html(layout(
            "Error",
            "<h1>User not found</h1><p>Please contact your administrator.</p>",
        )),
    )
        .into_response()
}

#[axum::debug_handler]
pub async fn credentials_setup(
    State(state): State<AppState>,
    Extension(claims): Extension<UserClaims>,
    Extension(cookie): Extension<String>,
    Form(form): Form<SetupForm>,
) -> impl IntoResponse {
    if let Err(e) = verify_csrf(&cookie, form.csrf.as_ref()) {
        return e.into_response();
    }

    let email = claims
        .email
        .clone()
        .or(claims.preferred_username.clone())
        .unwrap_or_default();
    let username = email.split('@').next().unwrap_or(&email).to_string();
    let base_dn = &state.config.base_dn;
    let dn = format!("uid={},ou=people,{}", username, base_dn);

    let otp = form.otp.as_deref().unwrap_or("").trim();
    if !yubikey::is_valid_otp(otp) {
        audit::credentials_rejected(&username, "invalid YubiKey OTP format");
        return Html(layout(
            "Error",
            "<h1>Invalid YubiKey OTP</h1><p>Please touch your YubiKey into the input field to generate a valid 44-character OTP.</p><p><a href=\"/\">Back to Profile</a></p>",
        ))
        .into_response();
    }

    let public_id = yubikey::extract_public_id(otp).unwrap();

    // Verify OTP with YubiCloud / Validation server
    if let Err(e) = state.yubikey_validator.verify_otp(otp).await {
        audit::credentials_rejected(&username, &format!("YubiKey OTP validation failed: {}", e));
        return Html(layout(
            "Error",
            &format!(
                "<h1>YubiKey Validation Failed</h1><p>The OTP could not be verified: {}</p><p><a href=\"/\">Back to Profile</a></p>",
                escape_fmt(&e.to_string())
            ),
        ))
        .into_response();
    }

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let mut creds: objects::UserCredentials = state
        .env
        .begin_ro_txn()
        .ok()
        .and_then(|txn| {
            txn.get(state.yubikey_db, &dn.as_bytes())
                .ok()
                .and_then(|bytes| serde_json::from_slice(bytes).ok())
        })
        .unwrap_or_default();

    if creds.keys.iter().any(|k| k.public_id == public_id) {
        audit::credentials_rejected(&username, "YubiKey already registered");
        return Html(layout(
            "Info",
            "<h1>YubiKey Already Registered</h1><p>This YubiKey is already registered to your account.</p><p><a href=\"/\">Back to Profile</a></p>",
        ))
        .into_response();
    }

    let key_role = match form.key_role.as_deref() {
        Some("primary") => Some("primary".to_string()),
        Some("backup") => Some("backup".to_string()),
        _ => None,
    };

    creds.keys.push(objects::YubikeyCredential {
        public_id: public_id.to_string(),
        label: form
            .label
            .as_ref()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        key_role,
        registered_at: now,
    });

    let val = match serde_json::to_vec(&creds) {
        Ok(v) => v,
        Err(_) => return Html(layout("Error", "<h1>Internal error</h1>")).into_response(),
    };

    let mut saved = false;
    if let Ok(mut txn) = state.env.begin_rw_txn() {
        if txn
            .put(
                state.yubikey_db,
                &dn.as_bytes(),
                &val,
                ::lmdb::WriteFlags::empty(),
            )
            .is_ok()
            && txn.commit().is_ok()
        {
            saved = true;
        }
    }

    if !saved {
        audit::credentials_rejected(&username, "database write failed");
        return Html(layout("Error", "<h1>Failed to save credentials</h1>")).into_response();
    }

    audit::yubikey_registered(&username, public_id);

    Html(layout(
        "YubiKey Registered",
        &format!(
            r#"
            <div style="max-width: 600px; margin: 2rem auto; padding: 2rem;">
                <h2>YubiKey Registered Successfully</h2>
                <p>Your YubiKey (Public ID: <code>{}</code>) is now registered for LDAP authentication.</p>
                <p>You can now use your Tailnet ID and touch this YubiKey to log into LDAP clients.</p>
                <p style="margin-top: 1.5rem;"><a href="/">Back to Profile</a></p>
            </div>
            "#,
            escape_fmt(public_id)
        ),
    ))
    .into_response()
}

#[axum::debug_handler]
pub async fn credentials_reset(
    State(state): State<AppState>,
    Extension(claims): Extension<UserClaims>,
    Extension(cookie): Extension<String>,
    Form(form): Form<ResetForm>,
) -> impl IntoResponse {
    if let Err(e) = verify_csrf(&cookie, form.csrf.as_ref()) {
        return e.into_response();
    }

    let email = claims
        .email
        .clone()
        .or(claims.preferred_username.clone())
        .unwrap_or_default();
    let username = email.split('@').next().unwrap_or(&email).to_string();
    let base_dn = &state.config.base_dn;
    let dn = format!("uid={},ou=people,{}", username, base_dn);

    let mut creds: objects::UserCredentials = state
        .env
        .begin_ro_txn()
        .ok()
        .and_then(|txn| {
            txn.get(state.yubikey_db, &dn.as_bytes())
                .ok()
                .and_then(|bytes| serde_json::from_slice(bytes).ok())
        })
        .unwrap_or_default();

    let target_id = form.public_id.as_deref().unwrap_or("").trim();
    let mut done = false;

    if target_id.is_empty() {
        // Revoke all
        if let Ok(mut txn) = state.env.begin_rw_txn() {
            let _ = txn.del(state.yubikey_db, &dn.as_bytes(), None);
            if txn.commit().is_ok() {
                done = true;
            }
        }
        if done {
            audit::yubikey_revoked(&username, "all");
        }
    } else {
        // Revoke specific key
        creds.keys.retain(|k| k.public_id != target_id);
        if let Ok(mut txn) = state.env.begin_rw_txn() {
            if creds.keys.is_empty() {
                let _ = txn.del(state.yubikey_db, &dn.as_bytes(), None);
            } else if let Ok(val) = serde_json::to_vec(&creds) {
                let _ = txn.put(
                    state.yubikey_db,
                    &dn.as_bytes(),
                    &val,
                    ::lmdb::WriteFlags::empty(),
                );
            }
            if txn.commit().is_ok() {
                done = true;
            }
        }
        if done {
            audit::yubikey_revoked(&username, target_id);
        }
    }

    if done {
        Html(layout(
            "YubiKey Revoked",
            r#"<div style="max-width: 600px; margin: 2rem auto; padding: 2rem;">
                <h2>YubiKey Revoked</h2>
                <p>The specified YubiKey credential has been removed.</p>
                <p style="margin-top: 1.5rem;"><a href="/">Back to Profile</a></p>
            </div>"#,
        ))
        .into_response()
    } else {
        audit::credentials_rejected(&username, "revocation failed – database error");
        Html(layout("Error", "<h1>Failed to revoke YubiKey</h1>")).into_response()
    }
}

#[derive(Deserialize)]
pub struct AdminKeyRegisterForm {
    pub csrf: Option<String>,
    pub target_user: Option<String>,
    pub otp: Option<String>,
    pub label: Option<String>,
}

#[derive(Deserialize)]
pub struct AdminKeyRevokeForm {
    pub csrf: Option<String>,
    pub target_user: Option<String>,
    pub public_id: Option<String>,
}

#[axum::debug_handler]
pub async fn admin_key_register(
    State(state): State<AppState>,
    Extension(claims): Extension<UserClaims>,
    Extension(cookie): Extension<String>,
    Form(form): Form<AdminKeyRegisterForm>,
) -> impl IntoResponse {
    if let Err(e) = verify_csrf(&cookie, form.csrf.as_ref()) {
        return e.into_response();
    }

    let admin_user = claims.email.clone().unwrap_or_else(|| "admin".to_string());
    let target_user = form.target_user.as_deref().unwrap_or("").trim();
    if target_user.is_empty() {
        audit::credentials_rejected(&admin_user, "missing target user for key registration");
        return Html(layout("Error", "<h1>Target user required</h1>")).into_response();
    }
    let username = target_user
        .split('@')
        .next()
        .unwrap_or(target_user)
        .to_string();
    let base_dn = &state.config.base_dn;
    let dn = format!("uid={},ou=people,{}", username, base_dn);

    let otp = form.otp.as_deref().unwrap_or("").trim();
    if !yubikey::is_valid_otp(otp) {
        audit::credentials_rejected(
            &admin_user,
            &format!("invalid YubiKey OTP for {}", username),
        );
        return Html(layout(
            "Error",
            "<h1>Invalid YubiKey OTP</h1><p>Please touch a valid YubiKey into the input field.</p><p><a href=\"/admin\">Back to Admin</a></p>",
        ))
        .into_response();
    }

    let public_id = yubikey::extract_public_id(otp).unwrap();

    // Verify OTP with YubiCloud / Validation server
    if let Err(e) = state.yubikey_validator.verify_otp(otp).await {
        audit::credentials_rejected(
            &admin_user,
            &format!("YubiKey validation failed for {}: {}", username, e),
        );
        return Html(layout(
            "Error",
            &format!(
                "<h1>YubiKey Validation Failed</h1><p>The OTP could not be verified: {}</p><p><a href=\"/admin\">Back to Admin</a></p>",
                escape_fmt(&e.to_string())
            ),
        ))
        .into_response();
    }

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let mut creds: objects::UserCredentials = state
        .env
        .begin_ro_txn()
        .ok()
        .and_then(|txn| {
            txn.get(state.yubikey_db, &dn.as_bytes())
                .ok()
                .and_then(|bytes| serde_json::from_slice(bytes).ok())
        })
        .unwrap_or_default();

    if creds.keys.iter().any(|k| k.public_id == public_id) {
        audit::credentials_rejected(
            &admin_user,
            &format!("YubiKey already registered to {}", username),
        );
        return Html(layout(
            "Info",
            &format!(
                "<h1>YubiKey Already Registered</h1><p>This YubiKey is already registered for user <code>{}</code>.</p><p><a href=\"/admin\">Back to Admin</a></p>",
                escape_fmt(&username)
            ),
        ))
        .into_response();
    }

    creds.keys.push(objects::YubikeyCredential {
        public_id: public_id.to_string(),
        label: form
            .label
            .as_ref()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        key_role: None,
        registered_at: now,
    });

    let val = match serde_json::to_vec(&creds) {
        Ok(v) => v,
        Err(_) => return Html(layout("Error", "<h1>Internal error</h1>")).into_response(),
    };

    let mut saved = false;
    if let Ok(mut txn) = state.env.begin_rw_txn() {
        if txn
            .put(
                state.yubikey_db,
                &dn.as_bytes(),
                &val,
                ::lmdb::WriteFlags::empty(),
            )
            .is_ok()
            && txn.commit().is_ok()
        {
            saved = true;
        }
    }

    if !saved {
        audit::credentials_rejected(&admin_user, "database write failed");
        return Html(layout("Error", "<h1>Failed to save credentials</h1>")).into_response();
    }

    audit::admin_yubikey_registered(&admin_user, &username, public_id);

    Html(layout(
        "YubiKey Registered",
        &format!(
            r#"
            <div style="max-width: 600px; margin: 2rem auto; padding: 2rem;">
                <h2>YubiKey Registered for User</h2>
                <p>YubiKey (Public ID: <code>{}</code>) was successfully registered for user <strong>{}</strong>.</p>
                <p style="margin-top: 1.5rem;"><a href="/admin">Back to Admin</a></p>
            </div>
            "#,
            escape_fmt(public_id),
            escape_fmt(&username)
        ),
    ))
    .into_response()
}

#[axum::debug_handler]
pub async fn admin_key_revoke(
    State(state): State<AppState>,
    Extension(claims): Extension<UserClaims>,
    Extension(cookie): Extension<String>,
    Form(form): Form<AdminKeyRevokeForm>,
) -> impl IntoResponse {
    if let Err(e) = verify_csrf(&cookie, form.csrf.as_ref()) {
        return e.into_response();
    }

    let admin_user = claims.email.clone().unwrap_or_else(|| "admin".to_string());
    let target_user = form.target_user.as_deref().unwrap_or("").trim();
    if target_user.is_empty() {
        audit::credentials_rejected(&admin_user, "missing target user for key revocation");
        return Html(layout("Error", "<h1>Target user required</h1>")).into_response();
    }
    let username = target_user
        .split('@')
        .next()
        .unwrap_or(target_user)
        .to_string();
    let base_dn = &state.config.base_dn;
    let dn = format!("uid={},ou=people,{}", username, base_dn);

    let mut creds: objects::UserCredentials = state
        .env
        .begin_ro_txn()
        .ok()
        .and_then(|txn| {
            txn.get(state.yubikey_db, &dn.as_bytes())
                .ok()
                .and_then(|bytes| serde_json::from_slice(bytes).ok())
        })
        .unwrap_or_default();

    let target_id = form.public_id.as_deref().unwrap_or("").trim();
    let mut done = false;

    if target_id.is_empty() {
        // Revoke all keys for user
        if let Ok(mut txn) = state.env.begin_rw_txn() {
            let _ = txn.del(state.yubikey_db, &dn.as_bytes(), None);
            if txn.commit().is_ok() {
                done = true;
            }
        }
        if done {
            audit::admin_yubikey_revoked(&admin_user, &username, "all");
        }
    } else {
        // Revoke specific key
        creds.keys.retain(|k| k.public_id != target_id);
        if let Ok(mut txn) = state.env.begin_rw_txn() {
            if creds.keys.is_empty() {
                let _ = txn.del(state.yubikey_db, &dn.as_bytes(), None);
            } else if let Ok(val) = serde_json::to_vec(&creds) {
                let _ = txn.put(
                    state.yubikey_db,
                    &dn.as_bytes(),
                    &val,
                    ::lmdb::WriteFlags::empty(),
                );
            }
            if txn.commit().is_ok() {
                done = true;
            }
        }
        if done {
            audit::admin_yubikey_revoked(&admin_user, &username, target_id);
        }
    }

    if done {
        Html(layout(
            "YubiKey Revoked",
            &format!(
                r#"<div style="max-width: 600px; margin: 2rem auto; padding: 2rem;">
                    <h2>YubiKey Revoked</h2>
                    <p>YubiKey credentials have been revoked for user <strong>{}</strong>.</p>
                    <p style="margin-top: 1.5rem;"><a href="/admin">Back to Admin</a></p>
                </div>"#,
                escape_fmt(&username)
            ),
        ))
        .into_response()
    } else {
        audit::credentials_rejected(
            &admin_user,
            &format!("failed to revoke key for {}", username),
        );
        Html(layout("Error", "<h1>Failed to revoke YubiKey</h1>")).into_response()
    }
}
