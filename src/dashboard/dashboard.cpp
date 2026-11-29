#include "newa/dashboard/dashboard.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>
#include <sys/stat.h>

#include "newa/alert/alert_io.hpp"
#include "newa/core/time.hpp"
#include "newa/core/types.hpp"

namespace newa {
namespace dashboard {
namespace {

using json = nlohmann::json;

constexpr std::uint64_t kMinuteMs = 60000ULL;
constexpr std::size_t kMaxTimelineBuckets = 96U;

void set_error(std::string* error, std::string message) {
  if (error != nullptr) {
    *error = std::move(message);
  }
}

std::string html_escape(std::string_view value) {
  std::string out;
  out.reserve(value.size());
  for (const char character : value) {
    switch (character) {
      case '&': out += "&amp;"; break;
      case '<': out += "&lt;"; break;
      case '>': out += "&gt;"; break;
      case '"': out += "&quot;"; break;
      case '\'': out += "&#39;"; break;
      default: out.push_back(character); break;
    }
  }
  return out;
}

void replace_all(std::string& value, std::string_view needle, std::string_view replacement) {
  if (needle.empty()) {
    return;
  }
  std::size_t position = 0U;
  while ((position = value.find(needle, position)) != std::string::npos) {
    value.replace(position, needle.size(), replacement);
    position += replacement.size();
  }
}

// Embeds JSON in a <script type="application/json"> element without allowing
// attacker-controlled text to terminate the element or alter the DOM.
std::string embed_json(const json& value) {
  std::string out = value.dump();
  replace_all(out, "&", "\\u0026");
  replace_all(out, "<", "\\u003c");
  replace_all(out, ">", "\\u003e");
  replace_all(out, "\xE2\x80\xA8", "\\u2028");
  replace_all(out, "\xE2\x80\xA9", "\\u2029");
  return out;
}

std::size_t severity_index(Severity severity) noexcept {
  return static_cast<std::size_t>(severity);
}

struct ApAggregate {
  std::string bssid;
  std::string ssid;
  std::size_t alerts = 0U;
  std::uint64_t last_seen_ms = 0U;
  int max_trust_score = -1;
  std::array<std::size_t, 5> severities{};
};

struct TimelineBucket {
  std::uint64_t start_ms = 0U;
  std::array<std::size_t, 5> severities{};
};

std::string ap_key(const Alert& alert) {
  if (!alert.bssid.empty()) {
    return "bssid:" + alert.bssid;
  }
  if (!alert.ssid.empty()) {
    return "ssid:" + alert.ssid;
  }
  return {};
}

json build_severity_counts(const std::array<std::size_t, 5>& counts) {
  json out = json::object();
  for (std::size_t i = 0U; i < counts.size(); ++i) {
    out[std::string(to_string(static_cast<Severity>(static_cast<std::uint8_t>(i))))] = counts[i];
  }
  return out;
}

json build_dashboard_data(const Options& options, const std::vector<Alert>& alerts,
                          Result& result) {
  json data = json::object();
  data["schema_version"] = "1";
  data["title"] = options.title;
  data["generated_at"] = iso8601(now_ms());
  data["refresh_seconds"] = options.refresh_seconds;
  data["source_count"] = options.databases.size() + options.jsonl_paths.size();

  json alert_array = json::array();
  json ap_array = json::array();
  json timeline_array = json::array();
  std::array<std::size_t, 5> severity_counts{};
  std::map<std::string, ApAggregate> aps;

  std::uint64_t oldest = 0U;
  std::uint64_t newest = 0U;
  std::size_t timeline_bucket_count = 0U;
  if (!alerts.empty()) {
    oldest = alerts.front().timestamp_ms;
    newest = alerts.front().timestamp_ms;
  }
  for (const Alert& alert : alerts) {
    json item = alert.to_json();
    item["timestamp_iso"] = iso8601(alert.timestamp_ms);
    alert_array.push_back(std::move(item));

    ++severity_counts[severity_index(alert.severity)];
    oldest = std::min(oldest, alert.timestamp_ms);
    newest = std::max(newest, alert.timestamp_ms);

    const std::string key = ap_key(alert);
    if (!key.empty()) {
      ApAggregate& aggregate = aps[key];
      if (aggregate.alerts == 0U || alert.timestamp_ms > aggregate.last_seen_ms) {
        aggregate.bssid = alert.bssid;
        aggregate.ssid = alert.ssid;
      }
      if (aggregate.alerts == 0U) {
        aggregate.max_trust_score = alert.trust_score;
      }
      aggregate.max_trust_score = std::max(aggregate.max_trust_score, alert.trust_score);
      aggregate.last_seen_ms = std::max(aggregate.last_seen_ms, alert.timestamp_ms);
      ++aggregate.alerts;
      ++aggregate.severities[severity_index(alert.severity)];
    }
  }

  for (const auto& entry : aps) {
    const ApAggregate& aggregate = entry.second;
    json item = json::object();
    item["bssid"] = aggregate.bssid;
    item["ssid"] = aggregate.ssid;
    item["alerts"] = aggregate.alerts;
    item["last_seen"] = iso8601(aggregate.last_seen_ms);
    item["max_trust_score"] = aggregate.max_trust_score;
    item["severity_counts"] = build_severity_counts(aggregate.severities);
    ap_array.push_back(std::move(item));
  }

  if (!alerts.empty()) {
    const std::uint64_t span = newest >= oldest ? newest - oldest + 1ULL : 1ULL;
    const std::uint64_t target = std::max<std::uint64_t>(
        1ULL, static_cast<std::uint64_t>(span / static_cast<std::uint64_t>(kMaxTimelineBuckets) +
                                         (span % static_cast<std::uint64_t>(kMaxTimelineBuckets) != 0U
                                              ? 1ULL
                                              : 0ULL)));
    const std::uint64_t bucket_ms = std::max(kMinuteMs, target);
    std::map<std::uint64_t, TimelineBucket> grouped;
    for (const Alert& alert : alerts) {
      const std::uint64_t start = (alert.timestamp_ms / bucket_ms) * bucket_ms;
      TimelineBucket& bucket = grouped[start];
      bucket.start_ms = start;
      ++bucket.severities[severity_index(alert.severity)];
    }
    timeline_bucket_count = grouped.size();
    for (const auto& entry : grouped) {
      json item = json::object();
      item["start"] = entry.second.start_ms;
      item["start_iso"] = iso8601(entry.second.start_ms);
      item["severity_counts"] = build_severity_counts(entry.second.severities);
      timeline_array.push_back(std::move(item));
    }
  }

  data["alerts"] = std::move(alert_array);
  data["access_points"] = std::move(ap_array);
  data["timeline"] = std::move(timeline_array);
  data["severity_counts"] = build_severity_counts(severity_counts);

  result.alerts = alerts.size();
  result.access_points = aps.size();
  result.timeline_buckets = timeline_bucket_count;
  return data;
}

const char* kHtmlTemplate = R"HTML(<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>__TITLE__</title>
__REFRESH__
<style>
:root { color-scheme: dark; --bg:#11151c; --panel:#1a202b; --line:#2b3444; --text:#e6edf6; --muted:#93a2b8; --accent:#5cc8ff; }
* { box-sizing: border-box; }
body { margin:0; background:var(--bg); color:var(--text); font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif; }
header { padding:24px 32px 16px; border-bottom:1px solid var(--line); }
h1 { margin:0 0 4px; font-size:24px; }
h2 { margin:0 0 14px; font-size:17px; color:var(--accent); }
.subtle { color:var(--muted); }
main { padding:20px 32px 40px; display:grid; gap:20px; }
.panel { background:var(--panel); border:1px solid var(--line); border-radius:10px; padding:18px; overflow:auto; }
.cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr)); gap:14px; }
.card { background:var(--panel); border:1px solid var(--line); border-radius:10px; padding:16px; }
.card .value { font-size:26px; font-weight:700; margin-top:6px; }
.bar { height:10px; background:#263044; border-radius:5px; overflow:hidden; min-width:80px; }
.bar > span { display:block; height:100%; background:var(--accent); }
table { width:100%; border-collapse:collapse; }
th, td { text-align:left; padding:8px 10px; border-bottom:1px solid var(--line); vertical-align:top; }
th { color:var(--muted); font-weight:600; }
.sev { font-weight:700; }
.sev-INFO { color:#8bd5ff; } .sev-LOW { color:#7ee2a8; } .sev-MEDIUM { color:#ffd166; }
.sev-HIGH { color:#ff9f66; } .sev-CRITICAL { color:#ff6b6b; }
.controls { display:flex; gap:12px; flex-wrap:wrap; margin-bottom:12px; }
input, select { background:#111722; color:var(--text); border:1px solid var(--line); border-radius:6px; padding:7px 9px; }
footer { padding:0 32px 28px; color:var(--muted); }
.empty { color:var(--muted); padding:12px 0; }
</style>
</head>
<body>
<header>
  <h1>__TITLE__</h1>
  <div class="subtle">Generated <span id="generated-at"></span> from __SOURCES__ local source(s). Static file; no network requests.</div>
</header>
<main>
  <section class="cards" id="summary"></section>
  <section class="panel">
    <h2>Severity distribution</h2>
    <div id="severity"></div>
  </section>
  <section class="panel">
    <h2>Access point activity</h2>
    <table id="ap-table"><thead><tr><th>BSSID</th><th>SSID</th><th>Alerts</th><th>Share</th><th>Max score</th><th>Last seen</th></tr></thead><tbody></tbody></table>
  </section>
  <section class="panel">
    <h2>Alert timeline</h2>
    <div id="timeline"></div>
  </section>
  <section class="panel">
    <h2>Alert history</h2>
    <div class="controls">
      <input id="search" type="search" placeholder="Filter rule, AP, SSID or explanation">
      <select id="severity-filter"><option value="">All severities</option></select>
    </div>
    <table id="alert-table"><thead><tr><th>Time</th><th>Severity</th><th>Rule</th><th>BSSID / SSID</th><th>Score</th><th>Explanation</th></tr></thead><tbody></tbody></table>
  </section>
</main>
<footer>Local, passive, receive-only dashboard. Regenerate this file from SQLite and/or JSONL to refresh its embedded snapshot.</footer>
<script id="newa-data" type="application/json">__DATA__</script>
<script>
(function () {
  "use strict";
  const data = JSON.parse(document.getElementById("newa-data").textContent);
  const names = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"];
  const colors = {INFO:"#8bd5ff", LOW:"#7ee2a8", MEDIUM:"#ffd166", HIGH:"#ff9f66", CRITICAL:"#ff6b6b"};

  function make(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }
  function bar(fraction, color) {
    const track = make("div", "bar");
    const fill = make("span");
    fill.style.width = Math.max(0, Math.min(100, fraction * 100)).toFixed(1) + "%";
    if (color) fill.style.background = color;
    track.appendChild(fill);
    return track;
  }
  function total(counts) { return names.reduce((sum, name) => sum + (counts[name] || 0), 0); }
  function countFor(counts, name) { return counts[name] || 0; }
  function empty(node, message) { node.appendChild(make("div", "empty", message)); }

  document.title = data.title;
  document.getElementById("generated-at").textContent = data.generated_at;

  const summary = document.getElementById("summary");
  const high = countFor(data.severity_counts, "HIGH") + countFor(data.severity_counts, "CRITICAL");
  const latest = data.alerts.length > 0 ? data.alerts[0].timestamp_iso : "none";
  [["Alerts", data.alerts.length], ["Access points", data.access_points],
   ["High + critical", high], ["Latest alert", latest]].forEach(function (item) {
    const card = make("div", "card");
    card.appendChild(make("div", "subtle", item[0]));
    card.appendChild(make("div", "value", item[1]));
    summary.appendChild(card);
  });

  const severity = document.getElementById("severity");
  const maxSeverity = Math.max(1, total(data.severity_counts));
  names.forEach(function (name) {
    const value = countFor(data.severity_counts, name);
    const row = make("div");
    row.appendChild(make("span", "sev sev-" + name, name + "  " + value));
    row.appendChild(bar(value / maxSeverity, colors[name]));
    severity.appendChild(row);
  });

  const apBody = document.querySelector("#ap-table tbody");
  if (data.access_points.length === 0) {
    const row = make("tr"); const cell = make("td", "empty", "No access-point activity in this snapshot.");
    cell.colSpan = 6; row.appendChild(cell); apBody.appendChild(row);
  } else {
    const maxAp = data.access_points.reduce(function (best, item) { return Math.max(best, item.alerts); }, 1);
    data.access_points.forEach(function (ap) {
      const row = make("tr");
      row.appendChild(make("td", "", ap.bssid || "-"));
      row.appendChild(make("td", "", ap.ssid || "-"));
      row.appendChild(make("td", "", ap.alerts));
      const share = make("td"); share.appendChild(bar(ap.alerts / maxAp)); row.appendChild(share);
      row.appendChild(make("td", "", ap.max_trust_score));
      row.appendChild(make("td", "subtle", ap.last_seen));
      apBody.appendChild(row);
    });
  }

  const timeline = document.getElementById("timeline");
  if (data.timeline.length === 0) {
    empty(timeline, "No alerts in this snapshot.");
  } else {
    const maxBucket = data.timeline.reduce(function (best, item) {
      return Math.max(best, total(item.severity_counts));
    }, 1);
    data.timeline.forEach(function (bucket) {
      const row = make("div");
      const label = make("span", "subtle", bucket.start_iso.slice(11, 19) + "  " + total(bucket.severity_counts));
      row.appendChild(label);
      row.appendChild(bar(total(bucket.severity_counts) / maxBucket));
      timeline.appendChild(row);
    });
  }

  const severityFilter = document.getElementById("severity-filter");
  names.forEach(function (name) {
    const option = make("option", "", name); option.value = name; severityFilter.appendChild(option);
  });
  const alertBody = document.querySelector("#alert-table tbody");
  const search = document.getElementById("search");
  function renderAlerts() {
    alertBody.textContent = "";
    const needle = search.value.trim().toLowerCase();
    const chosen = severityFilter.value;
    const shown = data.alerts.filter(function (alert) {
      if (chosen && alert.severity !== chosen) return false;
      if (!needle) return true;
      return [alert.rule, alert.bssid, alert.ssid, alert.explanation]
        .join(" ").toLowerCase().includes(needle);
    });
    if (shown.length === 0) {
      const row = make("tr"); const cell = make("td", "empty", "No matching alerts.");
      cell.colSpan = 6; row.appendChild(cell); alertBody.appendChild(row);
      return;
    }
    shown.forEach(function (alert) {
      const row = make("tr");
      row.appendChild(make("td", "subtle", alert.timestamp_iso));
      row.appendChild(make("td", "sev sev-" + alert.severity, alert.severity));
      row.appendChild(make("td", "", alert.rule));
      row.appendChild(make("td", "", (alert.bssid || "-") + (alert.ssid ? " / " + alert.ssid : "")));
      row.appendChild(make("td", "", alert.trust_score));
      row.appendChild(make("td", "", alert.explanation));
      alertBody.appendChild(row);
    });
  }
  search.addEventListener("input", renderAlerts);
  severityFilter.addEventListener("change", renderAlerts);
  renderAlerts();
}());
</script>
</body>
</html>
)HTML";

std::string render_html(const Options& options, const json& data) {
  std::string html = kHtmlTemplate;
  const std::string title = html_escape(options.title);
  replace_all(html, "__TITLE__", title);
  const std::string refresh =
      options.refresh_seconds == 0U
          ? std::string("<!-- automatic refresh disabled -->")
          : "<meta http-equiv=\"refresh\" content=\"" +
                std::to_string(options.refresh_seconds) + "\">";
  replace_all(html, "__REFRESH__", refresh);
  replace_all(html, "__SOURCES__", std::to_string(data.at("source_count").get<std::size_t>()));
  replace_all(html, "__DATA__", embed_json(data));
  return html;
}

bool write_atomic(const std::string& path, const std::string& content, std::string* error) {
  std::error_code ec;
  const std::filesystem::path parent = std::filesystem::path(path).parent_path();
  if (!parent.empty() && !std::filesystem::create_directories(parent, ec) && ec) {
    set_error(error, "cannot create dashboard output directory: " + parent.string());
    return false;
  }

  const std::string temporary = path + ".tmp";
  {
    std::ofstream output(temporary, std::ios::binary | std::ios::trunc);
    if (!output) {
      set_error(error, "cannot open dashboard output: " + path);
      return false;
    }
    output << content;
    output.flush();
    if (!output) {
      set_error(error, "cannot write dashboard output: " + path);
      return false;
    }
  }
  if (::chmod(temporary.c_str(), static_cast<mode_t>(0600)) != 0) {
    std::filesystem::remove(temporary, ec);
    set_error(error, "cannot restrict dashboard output permissions: " + path);
    return false;
  }
  std::filesystem::rename(temporary, path, ec);
  if (ec) {
    std::filesystem::remove(temporary, ec);
    set_error(error, "cannot install dashboard output: " + path);
    return false;
  }
  return true;
}

}  // namespace

bool generate(const Options& options, Result& result, std::string* error) {
  if (error != nullptr) {
    error->clear();
  }
  result = Result{};
  if (options.output_path.empty() || options.output_path == "-") {
    set_error(error, "dashboard requires a file output path");
    return false;
  }
  if (options.title.empty()) {
    set_error(error, "dashboard title cannot be empty");
    return false;
  }
  if (options.max_alerts == 0U) {
    set_error(error, "dashboard --limit must be greater than zero");
    return false;
  }
  if (options.refresh_seconds > 86400U) {
    set_error(error, "dashboard refresh interval is too large");
    return false;
  }
  if (options.databases.empty() && options.jsonl_paths.empty()) {
    set_error(error, "dashboard requires at least one --db or --jsonl input");
    return false;
  }

  AlertSourceOptions source;
  source.databases = options.databases;
  source.jsonl_paths = options.jsonl_paths;
  source.max_alerts = options.max_alerts;
  std::vector<Alert> alerts;
  if (!load_alerts(source, alerts, error)) {
    return false;
  }

  const json data = build_dashboard_data(options, alerts, result);
  const std::string html = render_html(options, data);
  if (!write_atomic(options.output_path, html, error)) {
    return false;
  }
  result.output_path = options.output_path;
  return true;
}

}  // namespace dashboard
}  // namespace newa
