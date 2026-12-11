
import { DurableObject } from "cloudflare:workers";

const BOILER_POWER_KW = 4;
const ELECTRICITY_RATE = 5.32;
const LOCAL_UTC_OFFSET_MINUTES = 180;
const CHART_WINDOW_MS = 3 * 60 * 60 * 1000;
const MAX_SAMPLE_GAP_MS = 45000;
const POLL_INTERVAL_MS = 10000;

let tuyaToken = null;
let tuyaTokenExpires = 0;

// ============================================================
// HELPERS
// ============================================================

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });
}

function html(data, status = 200) {
  return new Response(data, {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });
}

function bytesToHex(buffer) {
  return Array.from(new Uint8Array(buffer))
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

async function sha256(value) {
  const data = new TextEncoder().encode(value);
  return bytesToHex(await crypto.subtle.digest("SHA-256", data));
}

async function hmacSha256(secret, message) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(message)
  );

  return bytesToHex(signature).toUpperCase();
}

function getCookie(request, name) {
  const cookie = request.headers.get("Cookie") || "";

  for (const part of cookie.split(";")) {
    const item = part.trim();
    const index = item.indexOf("=");

    if (index >= 0 && item.substring(0, index) === name) {
      return item.substring(index + 1);
    }
  }

  return null;
}

function numberOrNull(value) {
  if (value === null || value === undefined) return null;
  const number = Number(value);
  return Number.isFinite(number) ? number : null;
}

// Начало московских суток.
function moscowDayStart(timestamp) {
  const local = new Date(
    timestamp + LOCAL_UTC_OFFSET_MINUTES * 60000
  );

  const year = local.getUTCFullYear();
  const month = local.getUTCMonth();
  const day = local.getUTCDate();

  return Date.UTC(year, month, day) -
    LOCAL_UTC_OFFSET_MINUTES * 60000;
}

// Начало текущего московского месяца.
function moscowMonthStart(timestamp) {
  const local = new Date(
    timestamp + LOCAL_UTC_OFFSET_MINUTES * 60000
  );

  const year = local.getUTCFullYear();
  const month = local.getUTCMonth();

  return Date.UTC(year, month, 1) -
    LOCAL_UTC_OFFSET_MINUTES * 60000;
}

function formatPageDate(timestamp) {
  return new Date(timestamp).toLocaleDateString("ru-RU", {
    timeZone: "Europe/Moscow",
    day: "2-digit",
    month: "2-digit",
    year: "numeric"
  });
}

// ============================================================
// AUTH
// ============================================================

async function createSession(env) {
  const expires = Math.floor(Date.now() / 1000) + 7 * 24 * 60 * 60;

  const signature = await hmacSha256(
    env.DASHBOARD_PASSWORD,
    String(expires)
  );

  return String(expires) + "." + signature;
}

async function checkSession(request, env) {
  if (!env.DASHBOARD_PASSWORD) return false;

  const value = getCookie(request, "koterm_session");
  if (!value) return false;

  const parts = value.split(".");
  if (parts.length !== 2) return false;

  const expires = Number(parts[0]);
  if (!Number.isFinite(expires)) return false;
  if (expires < Math.floor(Date.now() / 1000)) return false;

  const expected = await hmacSha256(
    env.DASHBOARD_PASSWORD,
    String(expires)
  );

  return parts[1] === expected;
}

// ============================================================
// LOGIN
// ============================================================

function loginPage(errorMessage) {
  const error = errorMessage
    ? '<div class="error">' + errorMessage + "</div>"
    : "";

  return `<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Котерм — вход</title>
<style>
*{box-sizing:border-box}
body{margin:0;background:#101827;color:#fff;font-family:Arial,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;padding:20px}
.login{width:100%;max-width:360px;background:#1c293b;padding:30px;border-radius:16px}
h1{font-size:23px;margin:0 0 8px}
p{color:#9eafc5;margin:0 0 25px}
input{width:100%;padding:14px;border:1px solid #40516a;background:#101827;color:#fff;border-radius:8px;font-size:16px;margin-bottom:15px}
button{width:100%;padding:14px;border:0;border-radius:8px;background:#2878e8;color:#fff;font-size:16px;cursor:pointer}
.error{color:#ff7373;margin-bottom:15px}
</style>
</head>
<body>
<div class="login">
<h1>Мониторинг котла</h1>
<p>Котерм COUNTRY 6 кВт</p>
${error}
<form method="POST" action="/login">
<input type="password" name="password" placeholder="Пароль" required autofocus>
<button type="submit">Войти</button>
</form>
</div>
</body>
</html>`;
}

// ============================================================
// TUYA API
// ============================================================

async function tuyaSign(env, method, path, token, body) {
  const timestamp = String(Date.now());
  const contentHash = await sha256(body || "");

  const stringToSign =
    method.toUpperCase() + "\n" +
    contentHash + "\n\n" +
    path;

  const signText = token
    ? env.TUYA_ACCESS_ID + token + timestamp + stringToSign
    : env.TUYA_ACCESS_ID + timestamp + stringToSign;

  return {
    client_id: env.TUYA_ACCESS_ID,
    access_token: token || "",
    sign: await hmacSha256(env.TUYA_ACCESS_SECRET, signText),
    t: timestamp,
    sign_method: "HMAC-SHA256"
  };
}

async function tuyaRequest(env, method, path, token, body) {
  const headers = await tuyaSign(
    env,
    method,
    path,
    token,
    body || ""
  );

  const response = await fetch(env.TUYA_BASE_URL + path, {
    method,
    headers: {
      client_id: headers.client_id,
      access_token: headers.access_token,
      sign: headers.sign,
      t: headers.t,
      sign_method: headers.sign_method,
      "Content-Type": "application/json"
    },
    body: body || undefined
  });

  const result = await response.json();

  if (!response.ok || result.success === false) {
    throw new Error(
      "Tuya API error: " +
      (result.msg || response.statusText || response.status)
    );
  }

  return result;
}

async function getTuyaToken(env) {
  if (tuyaToken && Date.now() < tuyaTokenExpires) {
    return tuyaToken;
  }

  const result = await tuyaRequest(
    env,
    "GET",
    "/v1.0/token?grant_type=1",
    null,
    ""
  );

  if (!result.result || !result.result.access_token) {
    throw new Error("Tuya не вернула access_token");
  }

  tuyaToken = result.result.access_token;

  const expireSeconds = Number(result.result.expire_time || 3600);
  tuyaTokenExpires =
    Date.now() + Math.max(60, expireSeconds - 120) * 1000;

  return tuyaToken;
}

async function getBoilerStatus(env) {
  const token = await getTuyaToken(env);

  const path =
    "/v1.0/iot-03/devices/" +
    encodeURIComponent(env.TUYA_DEVICE_ID) +
    "/status";

  const result = await tuyaRequest(env, "GET", path, token, "");

  if (!Array.isArray(result.result)) {
    throw new Error("Некорректный ответ Tuya");
  }

  const values = {};

  for (const item of result.result) {
    values[item.code] = item.value;
  }

  return values;
}

// ============================================================
// POLLING
// ============================================================

async function pollBoiler(env) {
  const values = await getBoilerStatus(env);
  const timestamp = Date.now();

  const valveState =
    values.valve_state === "open" ? "open" :
    values.valve_state === "close" ? "close" :
    String(values.valve_state || "unknown");

  const tempCurrent = numberOrNull(values.temp_current);
  const tempSet = numberOrNull(values.temp_set);
  const fault = numberOrNull(values.fault);

  const switchState =
    values.switch === true ? 1 :
    values.switch === false ? 0 : null;

  await env.DB.prepare(
    `INSERT INTO boiler_readings
    (timestamp_ms, valve_state, temp_current, temp_set,
     fault, switch_state, raw_json)
    VALUES (?, ?, ?, ?, ?, ?, ?)`
  ).bind(
    timestamp,
    valveState,
    tempCurrent,
    tempSet,
    fault,
    switchState,
    JSON.stringify(values)
  ).run();

  return {
    timestamp: new Date(timestamp).toISOString(),
    valve_state: valveState,
    temp_current: tempCurrent,
    temp_set: tempSet,
    fault
  };
}

// ============================================================
// SEGMENTS — HISTORY BUILDER
// ============================================================

function buildSegments(rows, windowStart, windowEnd) {
  const segments = [];
  let current = null;

  for (let i = 1; i < rows.length; i++) {
    const previous = rows[i - 1];
    const next = rows[i];

    const interval = next.timestamp_ms - previous.timestamp_ms;

    if (interval <= 0 || interval > MAX_SAMPLE_GAP_MS) {
      if (current) {
        segments.push(current);
        current = null;
      }
      continue;
    }

    const state = previous.valve_state;

    if (state !== "open" && state !== "close") {
      if (current) {
        segments.push(current);
        current = null;
      }
      continue;
    }

    const start = Math.max(previous.timestamp_ms, windowStart);
    const end = Math.min(next.timestamp_ms, windowEnd);

    if (end <= start) continue;

    const duration = end - start;

    if (
      current &&
      current.state === state &&
      current.end === start
    ) {
      current.end = end;
      current.duration_ms += duration;
    } else {
      if (current) segments.push(current);

      current = {
        start,
        end,
        state,
        duration_ms: duration
      };
    }
  }

  if (current) segments.push(current);

  return segments.reverse();
}

// ============================================================
// SQL SEGMENTS — LARGE HISTORY
// ============================================================

async function getSegmentsFromDB(env, windowStart, windowEnd) {
  const result = await env.DB.prepare(
    `WITH ordered AS (
      SELECT
        timestamp_ms,
        valve_state,
        LAG(timestamp_ms) OVER (
          ORDER BY timestamp_ms
        ) AS prev_ts,
        LAG(valve_state) OVER (
          ORDER BY timestamp_ms
        ) AS prev_state,
        LEAD(timestamp_ms) OVER (
          ORDER BY timestamp_ms
        ) AS next_ts
      FROM boiler_readings
      WHERE timestamp_ms >= ?
        AND timestamp_ms <= ?
    ),
    intervals AS (
      SELECT
        timestamp_ms AS start_ts,
        next_ts AS end_ts,
        valve_state,
        CASE
          WHEN prev_ts IS NULL
            OR timestamp_ms - prev_ts > ?
            OR valve_state != prev_state
          THEN 1
          ELSE 0
        END AS new_group
      FROM ordered
      WHERE next_ts IS NOT NULL
        AND next_ts > timestamp_ms
        AND next_ts - timestamp_ms <= ?
        AND valve_state IN ('open', 'close')
    ),
    grouped AS (
      SELECT
        start_ts,
        end_ts,
        valve_state,
        SUM(new_group) OVER (
          ORDER BY start_ts
          ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW
        ) AS grp
      FROM intervals
    ),
    segments AS (
      SELECT
        MIN(start_ts) AS segment_start,
        MAX(end_ts) AS segment_end,
        valve_state
      FROM grouped
      GROUP BY grp, valve_state
    )
    SELECT
      MAX(segment_start, ?) AS start,
      MIN(segment_end, ?) AS end,
      valve_state AS state
    FROM segments
    WHERE segment_end > ?
      AND segment_start < ?
    ORDER BY start DESC`
  ).bind(
    windowStart - MAX_SAMPLE_GAP_MS,
    windowEnd,
    MAX_SAMPLE_GAP_MS,
    MAX_SAMPLE_GAP_MS,
    windowStart,
    windowEnd,
    windowStart,
    windowEnd
  ).all();

  return (result.results || []).map(segment => ({
    start: segment.start,
    end: segment.end,
    state: segment.state,
    duration_ms: segment.end - segment.start
  }));
}

// ============================================================
// HISTORY STATISTICS
// ============================================================

function calculateSegmentStats(segments) {
  let openMs = 0;
  let closeMs = 0;
  let starts = 0;
  let stops = 0;

  const ordered = [...segments].sort((a, b) => a.start - b.start);

  let previousState = null;

  for (const segment of ordered) {
    if (segment.state === "open") {
      openMs += segment.duration_ms;

      if (previousState === "close") {
        starts++;
      }
    } else if (segment.state === "close") {
      closeMs += segment.duration_ms;

      if (previousState === "open") {
        stops++;
      }
    }

    previousState = segment.state;
  }

  return {
    open_ms: openMs,
    close_ms: closeMs,
    total_ms: openMs + closeMs,
    starts,
    stops
  };
}

// ============================================================
// ELECTRICITY COST
// ============================================================

async function calculateElectricityCost(env) {
  const now = Date.now();

  const hourStart = now - 60 * 60 * 1000;
  const dayStart = moscowDayStart(now);
  const monthStart = moscowMonthStart(now);

  const result = await env.DB.prepare(
    `SELECT timestamp_ms, valve_state
     FROM boiler_readings
     WHERE timestamp_ms >= ?
     ORDER BY timestamp_ms ASC`
  ).bind(monthStart - MAX_SAMPLE_GAP_MS).all();

  const rows = result.results || [];

  const windows = [
    { name: "hour", start: hourStart },
    { name: "day", start: dayStart },
    { name: "month", start: monthStart }
  ];

  const durations = {
    hour: 0,
    day: 0,
    month: 0
  };

  for (let i = 1; i < rows.length; i++) {
    const previous = rows[i - 1];
    const current = rows[i];

    if (previous.valve_state !== "open") continue;

    const start = previous.timestamp_ms;
    const end = current.timestamp_ms;
    const interval = end - start;

    if (interval <= 0 || interval > MAX_SAMPLE_GAP_MS) continue;

    for (const window of windows) {
      const overlapStart = Math.max(start, window.start);
      const overlapEnd = Math.min(end, now);

      if (overlapEnd > overlapStart) {
        durations[window.name] += overlapEnd - overlapStart;
      }
    }
  }

  function makeCost(milliseconds) {
    const hours = milliseconds / 3600000;
    const energy = hours * BOILER_POWER_KW;

    return {
      hours,
      kwh: energy,
      rubles: energy * ELECTRICITY_RATE
    };
  }

  return {
    power_kw: BOILER_POWER_KW,
    rate: ELECTRICITY_RATE,
    hour: makeCost(durations.hour),
    day: makeCost(durations.day),
    month: makeCost(durations.month),
    day_start: dayStart,
    month_start: monthStart
  };
}

// ============================================================
// LAST HOUR TIME
// ============================================================

async function calculateLastHourTime(env) {
  const now = Date.now();
  const start = now - 60 * 60 * 1000;

  const segments = await getSegmentsFromDB(env, start, now);

  let openMs = 0;
  let closeMs = 0;

  for (const segment of segments) {
    if (segment.state === "open") openMs += segment.duration_ms;
    if (segment.state === "close") closeMs += segment.duration_ms;
  }

  return {
    open_ms: openMs,
    close_ms: closeMs,
    total_ms: openMs + closeMs
  };
}

// ============================================================
// HISTORY API
// ============================================================

async function getHistory(env, period) {
  const now = Date.now();

  let start;
  let title;

  if (period === "today") {
    start = moscowDayStart(now);
    title = "История за сегодня";
  } else if (period === "7") {
    start = now - 7 * 24 * 60 * 60 * 1000;
    title = "История за 7 дней";
  } else {
    start = now - 30 * 24 * 60 * 60 * 1000;
    title = "История за 30 дней";
  }

  const segments = await getSegmentsFromDB(env, start, now);
  const stats = calculateSegmentStats(segments);

  return {
    title,
    period,
    start,
    end: now,
    segments,
    stats
  };
}

// ============================================================
// DASHBOARD DATA
// ============================================================

async function dashboardData(env, days) {
  const now = Date.now();
  const since = now - days * 24 * 60 * 60 * 1000;

  // Статистика периода агрегируется на стороне базы.
  const segments = await getSegmentsFromDB(env, since, now);
  const stats = calculateSegmentStats(segments);

  // Последнее показание.
  const latestResult = await env.DB.prepare(
    `SELECT timestamp_ms, valve_state, temp_current,
            temp_set, fault, switch_state
     FROM boiler_readings
     ORDER BY timestamp_ms DESC
     LIMIT 1`
  ).first();

  // Количество записей за выбранный период.
  const countResult = await env.DB.prepare(
    `SELECT COUNT(*) AS count
     FROM boiler_readings
     WHERE timestamp_ms >= ?`
  ).bind(since).first();

  // Данные для температурного графика — последние 3 часа.
  const chartStart = now - CHART_WINDOW_MS;

  const chartResult = await env.DB.prepare(
    `SELECT timestamp_ms, valve_state, temp_current
     FROM boiler_readings
     WHERE timestamp_ms >= ?
     ORDER BY timestamp_ms ASC`
  ).bind(chartStart - MAX_SAMPLE_GAP_MS).all();

  const chartRows = chartResult.results || [];

  const chartSegments = buildSegments(
    chartRows,
    chartStart,
    now
  );

  const costs = await calculateElectricityCost(env);
  const hourly = await calculateLastHourTime(env);

  const hourStart = now - 60 * 60 * 1000;

  const hourResult = await env.DB.prepare(
    `SELECT timestamp_ms, valve_state
     FROM boiler_readings
     WHERE timestamp_ms >= ?
     ORDER BY timestamp_ms ASC`
  ).bind(hourStart - MAX_SAMPLE_GAP_MS).all();

  const hourHistory = buildSegments(
    hourResult.results || [],
    hourStart,
    now
  );

  return {
    reading_count: Number(countResult?.count || 0),
    latest: latestResult || null,
    segments,
    chart_rows: chartRows,
    chart_segments: chartSegments,
    chart_window_start: chartStart,
    chart_window_end: now,
    history: hourHistory,
    stats: {
      open_minutes: Math.round(stats.open_ms / 60000),
      close_minutes: Math.round(stats.close_ms / 60000),
      total_minutes: Math.round(stats.total_ms / 60000),
      starts: stats.starts,
      stops: stats.stops
    },
    costs,
    hourly,
    server_time: now
  };
}

// ============================================================
// COMMON CSS
// ============================================================

function commonStyles() {
  return `
*{box-sizing:border-box}
body{margin:0;background:#101827;color:#e8eef7;font-family:Arial,sans-serif}
header{background:#1b293c;padding:18px 22px;display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}
h1{font-size:21px;margin:0}
button,select,.navlink{background:#2b3d56;color:#fff;border:1px solid #405675;border-radius:7px;padding:9px 13px;cursor:pointer;text-decoration:none;font-size:13px}
main{max-width:1200px;margin:auto;padding:20px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:13px}
.card{background:#1b293c;border-radius:12px;padding:17px;margin-bottom:15px;min-width:0}
.card .name{color:#9eb0c8;font-size:13px;margin-bottom:9px}
.value{font-size:27px;font-weight:bold}
.sub{font-size:12px;color:#93a6bf;margin-top:7px}
.section-title{font-size:17px;margin:24px 0 12px}
canvas{width:100%;height:230px;display:block}
.chart-wrap{overflow:hidden}
.status-open{color:#55d69a}
.status-close{color:#e6b95d}
.status-unknown{color:#ff7777}
.table-wrap{overflow-x:auto}
table{width:100%;border-collapse:collapse;min-width:650px;font-size:13px}
th,td{text-align:left;padding:11px 9px;border-bottom:1px solid #34445a}
th{color:#9eb0c8;font-weight:normal}
.toolbar{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.muted{color:#91a4bd}
.cost-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.cost-item{background:#24354b;border-radius:9px;padding:14px}
.cost-value{font-size:24px;font-weight:bold;color:#65d5a2}
.cost-detail{font-size:12px;color:#9eb0c8;margin-top:7px}
.nav{display:flex;gap:8px;flex-wrap:wrap}
.navlink.active{background:#2878e8}
@media(max-width:600px){main{padding:12px}.value{font-size:23px}header{padding:15px}}
`;
}

// ============================================================
// DASHBOARD PAGE
// ============================================================

function dashboardPage() {
  return `<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Мониторинг котла</title>
<style>${commonStyles()}</style>
</head>
<body>
<header>
<h1>Котерм COUNTRY — мониторинг</h1>
<div class="toolbar">
<select id="period">
<option value="7">Статистика за 7 дней</option>
<option value="30">Статистика за 30 дней</option>
</select>
<button id="refresh">Обновить</button>
<button id="logout">Выйти</button>
</div>
</header>

<main>

<div class="nav">
<a class="navlink active" href="/">Главная</a>
<a class="navlink" href="/history/today">История за сегодня</a>
<a class="navlink" href="/history/7">Архив 7 дней</a>
<a class="navlink" href="/history/30">Архив 30 дней</a>
</div>

<div class="grid" style="margin-top:15px">
<div class="card">
<div class="name">Температура котла</div>
<div class="value" id="temperature">—</div>
<div class="sub">Текущая температура</div>
</div>
<div class="card">
<div class="name">Уставка</div>
<div class="value" id="setpoint">—</div>
<div class="sub">Заданная температура</div>
</div>
<div class="card">
<div class="name">Состояние клапана</div>
<div class="value" id="state">—</div>
<div class="sub" id="stateTime">Последнее показание</div>
</div>
<div class="card">
<div class="name">Ошибка котла</div>
<div class="value" id="fault">—</div>
<div class="sub">Код неисправности</div>
</div>
<div class="card">
<div class="name">Запуски нагрева</div>
<div class="value" id="starts">—</div>
<div class="sub">За выбранный период статистики</div>
</div>
<div class="card">
<div class="name">Остановки нагрева</div>
<div class="value" id="stops">—</div>
<div class="sub">За выбранный период статистики</div>
</div>
</div>

<h2 class="section-title">За последний час</h2>
<div class="grid">
<div class="card">
<div class="name">Нагрев — OPEN</div>
<div class="value status-open" id="hourOpen">—</div>
<div class="sub">Время работы котла</div>
</div>
<div class="card">
<div class="name">Простой — CLOSE</div>
<div class="value status-close" id="hourClose">—</div>
<div class="sub">Время без нагрева</div>
</div>
<div class="card">
<div class="name">Всего учтено</div>
<div class="value" id="hourTotal">—</div>
<div class="sub">Из последних 60 минут</div>
</div>
</div>

<h2 class="section-title">Стоимость электроэнергии</h2>
<div class="card">
<div class="sub" style="margin-top:0;margin-bottom:14px">
Расчётная мощность: <b id="power">4 кВт</b> |
Тариф: <b id="rate">5,32 ₽/кВт·ч</b>
</div>
<div class="cost-grid">
<div class="cost-item">
<div class="name">Последний час</div>
<div class="cost-value" id="costHour">—</div>
<div class="cost-detail" id="energyHour">—</div>
</div>
<div class="cost-item">
<div class="name">Сегодня</div>
<div class="cost-value" id="costDay">—</div>
<div class="cost-detail" id="energyDay">—</div>
</div>
<div class="cost-item">
<div class="name">Текущий месяц</div>
<div class="cost-value" id="costMonth">—</div>
<div class="cost-detail" id="energyMonth">—</div>
</div>
</div>
<div class="sub">Сегодня — с 00:00. Текущий месяц — с 1-го числа. Время московское.</div>
<div class="sub">Стоимость ориентировочная: считается по времени OPEN и заданной мощности.</div>
</div>

<h2 class="section-title">Температура — последние 3 часа</h2>
<div class="card chart-wrap">
<canvas id="temperatureChart"></canvas>
</div>

<h2 class="section-title">Циклы нагрева и простоя — последние 3 часа</h2>
<div class="card chart-wrap">
<canvas id="cycleChart"></canvas>
</div>

<h2 class="section-title">Суммарное время за выбранный период</h2>
<div class="grid">
<div class="card">
<div class="name">Нагрев — OPEN</div>
<div class="value" id="openTime">—</div>
</div>
<div class="card">
<div class="name">Простой — CLOSE</div>
<div class="value" id="closeTime">—</div>
</div>
<div class="card">
<div class="name">Всего учтено</div>
<div class="value" id="totalTime">—</div>
</div>
</div>

<h2 class="section-title">История включений и отключений — последний час</h2>
<div class="card table-wrap">
<table>
<thead>
<tr><th>Начало</th><th>Окончание</th><th>Состояние</th><th>Продолжительность</th></tr>
</thead>
<tbody id="history">
<tr><td colspan="4">Загрузка...</td></tr>
</tbody>
</table>
<div class="sub">Полная история доступна на отдельных страницах.</div>
</div>

<div class="muted" id="updated" style="padding:10px 0;font-size:12px"></div>
</main>

<script>
(function(){
  var chartRows=[];
  var chartSegments=[];
  var chartWindowStart=Date.now()-3*60*60*1000;
  var chartWindowEnd=Date.now();
  var loading=false;
  var timer=null;

  function byId(id){return document.getElementById(id);}

  function formatDate(value){
    if(!value)return "—";
    return new Date(value).toLocaleString("ru-RU");
  }

  function formatTime(value){
    return new Date(value).toLocaleTimeString("ru-RU",{
      hour:"2-digit",
      minute:"2-digit"
    });
  }

  function formatDuration(ms){
    var minutes=Math.floor(ms/60000);
    var hours=Math.floor(minutes/60);
    var days=Math.floor(hours/24);
    minutes=minutes%60;
    hours=hours%24;
    if(days>0)return days+" д "+hours+" ч "+minutes+" мин";
    if(hours>0)return hours+" ч "+minutes+" мин";
    return minutes+" мин";
  }

  function formatMoney(value){
    return Number(value||0).toLocaleString("ru-RU",{
      minimumFractionDigits:2,maximumFractionDigits:2
    })+" ₽";
  }

  function formatEnergy(value){
    return Number(value||0).toLocaleString("ru-RU",{
      minimumFractionDigits:2,maximumFractionDigits:2
    })+" кВт·ч";
  }

  function formatMinutes(value){return formatDuration(value*60000);}

  function drawChart(canvasId,values,key,color,divisor){
    var canvas=byId(canvasId);
    var ctx=canvas.getContext("2d");
    var width=canvas.clientWidth;
    var height=230;
    var ratio=window.devicePixelRatio||1;

    if(width<=0)return;

    canvas.width=width*ratio;
    canvas.height=height*ratio;
    ctx.setTransform(ratio,0,0,ratio,0,0);
    ctx.clearRect(0,0,width,height);

    var left=43;
    var right=width-12;
    var top=15;
    var bottom=height-38;

    var windowStart=chartWindowStart;
    var windowEnd=chartWindowEnd;
    var range=Math.max(1,windowEnd-windowStart);

    var points=values.filter(function(item){
      return item[key]!==null&&
        item[key]!==undefined&&
        item.timestamp_ms>=windowStart&&
        item.timestamp_ms<=windowEnd;
    });

    if(!points.length){
      ctx.fillStyle="#91a4bd";
      ctx.font="12px Arial";
      ctx.fillText("Нет данных за последние 3 часа",15,30);
      return;
    }

    var nums=points.map(function(item){
      return Number(item[key])/divisor;
    });

    var min=Math.min.apply(null,nums);
    var max=Math.max.apply(null,nums);

    if(min===max){
      min-=1;
      max+=1;
    }else{
      var padding=(max-min)*0.12;
      min-=padding;
      max+=padding;
    }

    ctx.strokeStyle="#34445a";
    ctx.lineWidth=1;
    ctx.fillStyle="#91a4bd";
    ctx.font="11px Arial";

    for(var i=0;i<4;i++){
      var y=top+(bottom-top)*i/3;
      ctx.beginPath();
      ctx.moveTo(left,y);
      ctx.lineTo(right,y);
      ctx.stroke();

      var labelValue=max-(max-min)*i/3;
      ctx.fillText(labelValue.toFixed(1)+"°",3,y+4);
    }

    for(var j=0;j<=3;j++){
      var time=windowStart+j*60*60*1000;
      var x=left+(right-left)*j/3;

      ctx.strokeStyle="#29394e";
      ctx.beginPath();
      ctx.moveTo(x,top);
      ctx.lineTo(x,bottom);
      ctx.stroke();

      ctx.fillStyle="#91a4bd";
      ctx.textAlign=j===0?"left":j===3?"right":"center";
      ctx.fillText(formatTime(time),x,bottom+20);
    }

    ctx.strokeStyle=color;
    ctx.lineWidth=2;
    ctx.beginPath();

    var drawing=false;
    var previousTimestamp=null;

    for(var k=0;k<points.length;k++){
      var point=points[k];
      var timestamp=point.timestamp_ms;
      var value=Number(point[key])/divisor;

      var x=left+(timestamp-windowStart)/range*(right-left);
      var y=bottom-(value-min)/(max-min)*(bottom-top);

      if(
        previousTimestamp===null ||
        timestamp-previousTimestamp>45000
      ){
        drawing=false;
      }

      if(!drawing){
        ctx.moveTo(x,y);
        drawing=true;
      }else{
        ctx.lineTo(x,y);
      }

      previousTimestamp=timestamp;
    }

    ctx.stroke();

    var lastPoint=points[points.length-1];
    var lastX=left+(lastPoint.timestamp_ms-windowStart)/range*(right-left);
    var lastValue=Number(lastPoint[key])/divisor;
    var lastY=bottom-(lastValue-min)/(max-min)*(bottom-top);

    ctx.fillStyle=color;
    ctx.beginPath();
    ctx.arc(lastX,lastY,3,0,Math.PI*2);
    ctx.fill();

    ctx.textAlign="left";
  }

  function drawCycles(){
    var canvas=byId("cycleChart");
    var ctx=canvas.getContext("2d");
    var width=canvas.clientWidth;
    var height=230;
    var ratio=window.devicePixelRatio||1;

    if(width<=0)return;

    canvas.width=width*ratio;
    canvas.height=height*ratio;
    ctx.setTransform(ratio,0,0,ratio,0,0);
    ctx.clearRect(0,0,width,height);

    var left=12;
    var right=width-12;
    var top=45;
    var bottom=115;

    var windowStart=chartWindowStart;
    var windowEnd=chartWindowEnd;
    var range=Math.max(1,windowEnd-windowStart);

    ctx.fillStyle="#24354b";
    ctx.fillRect(left,top,right-left,bottom-top);

    ctx.font="11px Arial";
    ctx.fillStyle="#91a4bd";
    ctx.strokeStyle="#40516a";
    ctx.lineWidth=1;

    for(var i=0;i<=3;i++){
      var timestamp=windowStart+i*60*60*1000;
      var x=left+(right-left)*i/3;

      ctx.beginPath();
      ctx.moveTo(x,top-8);
      ctx.lineTo(x,bottom+8);
      ctx.stroke();

      ctx.textAlign=i===0?"left":i===3?"right":"center";
      ctx.fillText(
        i===3?"Сейчас":formatTime(timestamp),
        x,
        bottom+25
      );
    }

    var ordered=chartSegments.slice().sort(function(a,b){
      return a.start-b.start;
    });

    ordered.forEach(function(segment){
      var x1=left+(segment.start-windowStart)/range*(right-left);
      var x2=left+(segment.end-windowStart)/range*(right-left);

      x1=Math.max(left,Math.min(right,x1));
      x2=Math.max(left,Math.min(right,x2));

      if(x2<=x1)return;

      ctx.fillStyle=segment.state==="open"?"#35b982":"#d5a94f";
      ctx.fillRect(x1,top,Math.max(1,x2-x1),bottom-top);
    });

    ctx.textAlign="left";
    ctx.fillStyle="#35b982";
    ctx.fillRect(left,175,12,12);
    ctx.fillStyle="#e8eef7";
    ctx.fillText("Нагрев OPEN",left+18,186);

    ctx.fillStyle="#d5a94f";
    ctx.fillRect(left+145,175,12,12);
    ctx.fillStyle="#e8eef7";
    ctx.fillText("Простой CLOSE",left+163,186);

    ctx.textAlign="left";
  }

  function renderHistory(list){
    var target=byId("history");
    target.innerHTML="";

    if(!list||!list.length){
      target.innerHTML='<tr><td colspan="4">Нет данных за последний час</td></tr>';
      return;
    }

    list.forEach(function(segment){
      var row=document.createElement("tr");
      var stateText=segment.state==="open"?"Нагрев":"Простой";
      var stateClass=segment.state==="open"?"status-open":"status-close";

      var values=[
        formatDate(segment.start),
        formatDate(segment.end),
        stateText,
        formatDuration(segment.duration_ms)
      ];

      values.forEach(function(value,index){
        var cell=document.createElement("td");
        cell.textContent=value;
        if(index===2)cell.className=stateClass;
        row.appendChild(cell);
      });

      target.appendChild(row);
    });
  }

  function renderCosts(costs){
    if(!costs)return;

    byId("power").textContent=costs.power_kw+" кВт";
    byId("rate").textContent=Number(costs.rate).toLocaleString("ru-RU",{
      minimumFractionDigits:2,maximumFractionDigits:2
    })+" ₽/кВт·ч";

    byId("costHour").textContent=formatMoney(costs.hour.rubles);
    byId("costDay").textContent=formatMoney(costs.day.rubles);
    byId("costMonth").textContent=formatMoney(costs.month.rubles);

    byId("energyHour").textContent=formatEnergy(costs.hour.kwh);
    byId("energyDay").textContent=formatEnergy(costs.day.kwh);
    byId("energyMonth").textContent=formatEnergy(costs.month.kwh);
  }

  function renderHourly(hourly){
    if(!hourly)return;
    byId("hourOpen").textContent=formatDuration(hourly.open_ms);
    byId("hourClose").textContent=formatDuration(hourly.close_ms);
    byId("hourTotal").textContent=formatDuration(hourly.total_ms);
  }

  async function loadData(){
    if(loading)return;
    loading=true;
    clearTimeout(timer);

    var days=byId("period").value;

    try{
      var response=await fetch("/api/data?days="+days,{cache:"no-store"});

      if(response.status===401){
        window.location.href="/";
        return;
      }

      if(!response.ok)throw new Error("Ошибка загрузки: "+response.status);

      var data=await response.json();

      chartRows=data.chart_rows||[];
      chartSegments=data.chart_segments||[];

      chartWindowStart=data.chart_window_start||
        (Date.now()-3*60*60*1000);
      chartWindowEnd=data.chart_window_end||Date.now();

      var latest=data.latest;
      var stats=data.stats||{};

      if(latest){
        byId("temperature").textContent=
          latest.temp_current===null?"—":
          (Number(latest.temp_current)/10).toFixed(1)+" °C";

        byId("setpoint").textContent=
          latest.temp_set===null?"—":
          (Number(latest.temp_set)/10).toFixed(1)+" °C";

        var state=latest.valve_state;

        byId("state").textContent=
          state==="open"?"НАГРЕВ":
          state==="close"?"ПРОСТОЙ":state;

        byId("state").className="value "+
          (state==="open"?"status-open":
           state==="close"?"status-close":"status-unknown");

        byId("stateTime").textContent=
          "Показание котла: "+formatDate(latest.timestamp_ms);

        byId("fault").textContent=
          latest.fault===null?"—":latest.fault;
      }else{
        byId("temperature").textContent="—";
        byId("setpoint").textContent="—";
        byId("state").textContent="Нет данных";
        byId("fault").textContent="—";
      }

      byId("starts").textContent=stats.starts||0;
      byId("stops").textContent=stats.stops||0;

      byId("openTime").textContent=formatMinutes(stats.open_minutes||0);
      byId("closeTime").textContent=formatMinutes(stats.close_minutes||0);
      byId("totalTime").textContent=formatMinutes(stats.total_minutes||0);

      renderHourly(data.hourly);
      renderCosts(data.costs);
      renderHistory(data.history);

      drawChart(
        "temperatureChart",
        chartRows,
        "temp_current",
        "#45a4ff",
        10
      );

      drawCycles();

      byId("updated").textContent=
        "Данные обновлены: "+new Date().toLocaleString("ru-RU")+
        ". Последний замер котла: "+
        (latest?formatDate(latest.timestamp_ms):"нет данных")+
        ". Записей в выбранном периоде: "+(data.reading_count||0)+
        ". Точек на графике: "+chartRows.length;

    }catch(error){
      byId("updated").textContent="Ошибка обновления: "+error.message;
    }finally{
      loading=false;
      timer=setTimeout(loadData,60000);
    }
  }

  byId("refresh").addEventListener("click",function(){
    clearTimeout(timer);
    loadData();
  });

  byId("period").addEventListener("change",function(){
    clearTimeout(timer);
    loadData();
  });

  byId("logout").addEventListener("click",async function(){
    await fetch("/logout",{method:"POST"});
    window.location.href="/";
  });

  window.addEventListener("resize",function(){
    drawChart(
      "temperatureChart",
      chartRows,
      "temp_current",
      "#45a4ff",
      10
    );
    drawCycles();
  });

  document.addEventListener("visibilitychange",function(){
    if(!document.hidden){
      clearTimeout(timer);
      loadData();
    }
  });

  loadData();
})();
</script>
</body>
</html>`;
}

// ============================================================
// HISTORY PAGE
// ============================================================

function historyPage(period) {
  const title =
    period === "today" ? "История за сегодня" :
    period === "7" ? "История за 7 дней" :
    "История за 30 дней";

  return `<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title}</title>
<style>
${commonStyles()}
.summary{display:flex;gap:12px;flex-wrap:wrap}
.summary .card{flex:1;min-width:150px}
</style>
</head>
<body>
<header>
<h1>${title}</h1>
<div class="toolbar">
<button onclick="location.href='/'">На главную</button>
<button id="refresh">Обновить</button>
<button id="logout">Выйти</button>
</div>
</header>

<main>
<div class="nav">
<a class="navlink" href="/">Главная</a>
<a class="navlink ${period==="today"?"active":""}" href="/history/today">Сегодня</a>
<a class="navlink ${period==="7"?"active":""}" href="/history/7">7 дней</a>
<a class="navlink ${period==="30"?"active":""}" href="/history/30">30 дней</a>
</div>

<div class="summary" style="margin-top:15px">
<div class="card">
<div class="name">Нагрев — OPEN</div>
<div class="value status-open" id="openTime">—</div>
</div>
<div class="card">
<div class="name">Простой — CLOSE</div>
<div class="value status-close" id="closeTime">—</div>
</div>
<div class="card">
<div class="name">Всего учтено</div>
<div class="value" id="totalTime">—</div>
</div>
<div class="card">
<div class="name">Переходы состояний</div>
<div class="value" id="changes">—</div>
</div>
</div>

<h2 class="section-title">История включений и отключений</h2>
<div class="card table-wrap">
<table>
<thead>
<tr><th>Начало</th><th>Окончание</th><th>Состояние</th><th>Продолжительность</th></tr>
</thead>
<tbody id="history">
<tr><td colspan="4">Загрузка...</td></tr>
</tbody>
</table>
</div>

<div class="muted" id="updated" style="padding:10px 0;font-size:12px"></div>
</main>

<script>
(function(){
  var loading=false;
  var timer=null;

  function byId(id){return document.getElementById(id);}

  function formatDate(value){
    return new Date(value).toLocaleString("ru-RU");
  }

  function formatDuration(ms){
    var minutes=Math.floor(ms/60000);
    var hours=Math.floor(minutes/60);
    var days=Math.floor(hours/24);
    minutes=minutes%60;
    hours=hours%24;
    if(days>0)return days+" д "+hours+" ч "+minutes+" мин";
    if(hours>0)return hours+" ч "+minutes+" мин";
    return minutes+" мин";
  }

  function renderHistory(segments){
    var target=byId("history");
    target.innerHTML="";

    if(!segments||!segments.length){
      target.innerHTML='<tr><td colspan="4">Нет данных за этот период</td></tr>';
      return;
    }

    segments.forEach(function(segment){
      var row=document.createElement("tr");
      var stateText=segment.state==="open"?"Нагрев":"Простой";
      var stateClass=segment.state==="open"?"status-open":"status-close";

      var values=[
        formatDate(segment.start),
        formatDate(segment.end),
        stateText,
        formatDuration(segment.duration_ms)
      ];

      values.forEach(function(value,index){
        var cell=document.createElement("td");
        cell.textContent=value;
        if(index===2)cell.className=stateClass;
        row.appendChild(cell);
      });

      target.appendChild(row);
    });
  }

  async function loadData(){
    if(loading)return;
    loading=true;
    clearTimeout(timer);

    try{
      var response=await fetch("/api/history?period=${period}",{
        cache:"no-store"
      });

      if(response.status===401){
        location.href="/";
        return;
      }

      if(!response.ok)throw new Error("Ошибка загрузки: "+response.status);

      var data=await response.json();
      var stats=data.stats||{};

      byId("openTime").textContent=formatDuration(stats.open_ms||0);
      byId("closeTime").textContent=formatDuration(stats.close_ms||0);
      byId("totalTime").textContent=formatDuration(stats.total_ms||0);
      byId("changes").textContent=(stats.starts||0)+" / "+(stats.stops||0);

      renderHistory(data.segments);

      byId("updated").textContent=
        "Обновлено: "+new Date().toLocaleString("ru-RU")+
        ". Период: "+formatDate(data.start)+" — "+formatDate(data.end)+
        ". Интервалы между опросами более 45 секунд не учитываются.";

    }catch(error){
      byId("updated").textContent="Ошибка обновления: "+error.message;
    }finally{
      loading=false;
      timer=setTimeout(loadData,60000);
    }
  }

  byId("refresh").addEventListener("click",function(){
    clearTimeout(timer);
    loadData();
  });

  byId("logout").addEventListener("click",async function(){
    await fetch("/logout",{method:"POST"});
    location.href="/";
  });

  document.addEventListener("visibilitychange",function(){
    if(!document.hidden){
      clearTimeout(timer);
      loadData();
    }
  });

  loadData();
})();
</script>
</body>
</html>`;
}

// ============================================================
// REQUEST HANDLER
// ============================================================

async function handleRequest(request, env) {
  const url = new URL(request.url);
  const path = url.pathname;

  if (path === "/login" && request.method === "POST") {
    const form = await request.formData();
    const password = form.get("password");

    if (
      typeof password !== "string" ||
      password !== env.DASHBOARD_PASSWORD
    ) {
      return html(loginPage("Неверный пароль"), 401);
    }

    const session = await createSession(env);

    return new Response(null, {
      status: 302,
      headers: {
        Location: "/",
        "Set-Cookie":
          "koterm_session=" + session +
          "; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=604800"
      }
    });
  }

  if (path === "/logout") {
    return new Response(null, {
      status: 302,
      headers: {
        Location: "/",
        "Set-Cookie":
          "koterm_session=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0"
      }
    });
  }

  const authorized = await checkSession(request, env);

  if (!authorized) {
    if (path.startsWith("/api/")) {
      return json({ error: "Unauthorized" }, 401);
    }

    return html(loginPage());
  }

  if (path === "/api/data") {
    const requestedDays = Number(url.searchParams.get("days") || 7);
    const days = requestedDays === 30 ? 30 : 7;

    try {
      return json(await dashboardData(env, days));
    } catch (error) {
      console.error("Dashboard data error:", error);
      return json({ error: error.message }, 500);
    }
  }

  if (path === "/api/history") {
    const requestedPeriod = url.searchParams.get("period");
    const period =
      requestedPeriod === "today" ? "today" :
      requestedPeriod === "30" ? "30" :
      "7";

    try {
      return json(await getHistory(env, period));
    } catch (error) {
      console.error("History error:", error);
      return json({ error: error.message }, 500);
    }
  }

  if (path === "/") {
    return html(dashboardPage());
  }

  if (path === "/history/today") {
    return html(historyPage("today"));
  }

  if (path === "/history/7") {
    return html(historyPage("7"));
  }

  if (path === "/history/30") {
    return html(historyPage("30"));
  }

  return new Response("Not found", { status: 404 });
}

// ============================================================
// DURABLE OBJECT — 10 SECOND POLLING
// ============================================================

export class BoilerPoller extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.ctx = ctx;
    this.env = env;
  }

  // Cron вызывает этот endpoint как watchdog.
  // Если alarm отсутствует, создаём его.
  async fetch() {
    const alarm = await this.ctx.storage.getAlarm();

    if (alarm === null) {
      await this.ctx.storage.setAlarm(
        Date.now() + POLL_INTERVAL_MS
      );
    }

    return new Response("Poller is active");
  }

  // Вызывается Cloudflare по установленному alarm.
  async alarm() {
    const startedAt = Date.now();

    try {
      const result = await pollBoiler(this.env);

      console.log(
        "Boiler reading saved:",
        result.timestamp,
        result.valve_state,
        "temp:",
        result.temp_current,
        "set:",
        result.temp_set,
        "fault:",
        result.fault
      );
    } catch (error) {
      console.error("Boiler polling error:", error);
    } finally {
      // Стараемся выдерживать шаг 10 секунд от начала
      // предыдущего опроса. Если запрос занял слишком долго,
      // следующий запуск будет через 1 секунду после завершения.
      const nextAlarm = Math.max(
        Date.now() + 1000,
        startedAt + POLL_INTERVAL_MS
      );

      await this.ctx.storage.setAlarm(nextAlarm);
    }
  }
}

// ============================================================
// CLOUDFLARE WORKER
// ============================================================

export default {
  async fetch(request, env) {
    try {
      if (!env.DB) {
        return new Response("D1 binding DB не найден", { status: 500 });
      }

      if (!env.POLLER) {
        return new Response("Durable Object binding POLLER не найден", {
          status: 500
        });
      }

      // При первом открытии сайта также проверяем,
      // что планировщик опроса запущен.
      const id = env.POLLER.idFromName("boiler-poller");
      const stub = env.POLLER.get(id);

      request.cf && null;

      return await handleRequestWithPoller(
        request,
        env,
        stub
      );
    } catch (error) {
      console.error("Worker error:", error);

      return new Response(
        "Ошибка Worker: " + error.message,
        { status: 500 }
      );
    }
  },

  // Cron раз в минуту служит watchdog.
  // Сам опрос выполняет Durable Object каждые 10 секунд.
  async scheduled(event, env, ctx) {
    const id = env.POLLER.idFromName("boiler-poller");
    const stub = env.POLLER.get(id);

    await stub.fetch("https://poller/ensure");
  }
};

// ============================================================
// ENSURE POLLER BEFORE SERVING REQUEST
// ============================================================

async function handleRequestWithPoller(request, env, stub) {
  try {
    await stub.fetch("https://poller/ensure");
  } catch (error) {
    console.error("Poller ensure error:", error);
  }

  return await handleRequest(request, env);
}
