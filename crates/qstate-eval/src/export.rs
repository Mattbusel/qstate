//! Writers: JSON (everything in `results.json`, plus `json/<table>.json` per table), CSV (one file
//! per table, plus `checks.csv` and `sections.csv`), the effective configuration (`config.toml`),
//! Markdown and a self-contained HTML report (inline CSS, no scripts, no external assets).
//!
//! Every writer renders a [`Results`] value and nothing else, so every number in every format comes
//! from the recorded samples. Every file carries reproducibility metadata ([`FileMeta`]): CSV files
//! start with `#` comment lines (read them with e.g. `pandas.read_csv(path, comment="#")`), JSON
//! table files have a `metadata` object, `config.toml` starts with a comment block. Markdown and
//! HTML show at most [`DISPLAY_ROWS`] rows of each table and say so; CSV and JSON hold every row.

use std::fmt::Write as _;
use std::io;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use crate::config::ReportFormat;
use crate::results::{CheckResult, FileMeta, PhaseUsage, RawTable, Results, Section, Status};

/// Rows of each table shown in Markdown and HTML.
pub const DISPLAY_ROWS: usize = 60;

/// Write `results` in `formats` into `<out_dir>/<run id>/`; returns the directory and the files.
/// `config.toml` (the effective configuration) is always written.
pub fn write_all(results: &Results, out_dir: &Path, formats: &[ReportFormat]) -> io::Result<(PathBuf, Vec<PathBuf>)> {
    let dir = out_dir.join(&results.metadata.run_id);
    std::fs::create_dir_all(&dir)?;
    let meta = FileMeta::of(&results.metadata);
    // Tables recorded by simulated-attack checks and sections carry the honesty label themselves.
    let simulated: std::collections::BTreeSet<&str> = results
        .checks
        .iter()
        .filter(|c| c.simulated_attack)
        .flat_map(|c| c.tables.iter())
        .chain(
            results
                .sections
                .iter()
                .filter(|s| s.simulated_attack)
                .flat_map(|s| s.raw_tables.iter().chain(&s.summary_tables)),
        )
        .map(String::as_str)
        .collect();
    let meta_for = |t: &RawTable| if simulated.contains(t.name.as_str()) { meta.labelled() } else { meta.clone() };
    let mut files = Vec::new();
    let p = dir.join("config.toml");
    std::fs::write(&p, config_toml(results, &meta))?;
    files.push(p);
    let mut fmts = formats.to_vec();
    fmts.sort();
    fmts.dedup();
    for f in fmts {
        match f {
            ReportFormat::Json => {
                let p = dir.join("results.json");
                std::fs::write(&p, to_json(results))?;
                files.push(p);
                let jdir = dir.join("json");
                std::fs::create_dir_all(&jdir)?;
                for t in &results.tables {
                    let p = jdir.join(format!("{}.json", t.name));
                    std::fs::write(&p, table_json(t, &meta_for(t)))?;
                    files.push(p);
                }
            }
            ReportFormat::Csv => {
                let csv_dir = dir.join("csv");
                std::fs::create_dir_all(&csv_dir)?;
                if !results.checks.is_empty() {
                    let p = csv_dir.join("checks.csv");
                    let head = meta_header(&meta, "checks", "one row per security check", &[]);
                    std::fs::write(&p, head + &checks_csv(results))?;
                    files.push(p);
                }
                if !results.sections.is_empty() {
                    let p = csv_dir.join("sections.csv");
                    let head = meta_header(
                        &meta,
                        "sections",
                        "one row per measured section, with its process resource use",
                        &[],
                    );
                    std::fs::write(&p, head + &sections_csv(results))?;
                    files.push(p);
                }
                for t in &results.tables {
                    let p = csv_dir.join(format!("{}.csv", t.name));
                    std::fs::write(&p, table_csv_with_meta(t, &meta_for(t)))?;
                    files.push(p);
                }
            }
            ReportFormat::Md => {
                let p = dir.join("report.md");
                std::fs::write(&p, render_markdown(results))?;
                files.push(p);
            }
            ReportFormat::Html => {
                let p = dir.join("report.html");
                std::fs::write(&p, render_html(results))?;
                files.push(p);
            }
        }
    }
    Ok((dir, files))
}

fn one_line(s: &str) -> String {
    s.replace(['\n', '\r'], " ")
}

/// `#` comment lines with the run's reproducibility metadata, for the top of a CSV file.
pub fn meta_header(m: &FileMeta, table: &str, description: &str, derived_from: &[String]) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "# qstate-eval table {}: {}", one_line(table), one_line(description));
    if let Some(label) = &m.label {
        let _ = writeln!(s, "# label: {}", one_line(label));
    }
    if derived_from.is_empty() {
        let _ = writeln!(s, "# rows: as recorded (raw)");
    } else {
        let _ = writeln!(s, "# rows: derived from {}", one_line(&derived_from.join(", ")));
    }
    let _ = writeln!(
        s,
        "# run {} ({}), {}, started {} finished {} (UTC)",
        m.run_id, m.kind, m.tool, m.started_utc, m.finished_utc
    );
    let _ = writeln!(s, "# command: {}", one_line(&m.command));
    let _ = writeln!(
        s,
        "# scenario: {}; overrides: {}",
        one_line(m.scenario_file.as_deref().unwrap_or("(defaults)")),
        if m.overrides.is_empty() { "none".to_string() } else { one_line(&m.overrides.join(", ")) }
    );
    let _ = writeln!(s, "# git {}; build {}", one_line(&m.git), one_line(&m.build));
    let _ = writeln!(s, "# machine: {}", one_line(&m.machine));
    let _ = writeln!(s, "# see {}", one_line(&m.see));
    let _ = writeln!(s, "# {}", one_line(&m.disclaimer));
    s
}

/// One table as CSV with the metadata comment header.
pub fn table_csv_with_meta(t: &RawTable, m: &FileMeta) -> String {
    meta_header(m, &t.name, &t.description, &t.derived_from) + &table_csv(t)
}

/// One table as JSON: `{"metadata": FileMeta, "table": RawTable}`.
pub fn table_json(t: &RawTable, m: &FileMeta) -> String {
    serde_json::to_string_pretty(&json!({ "metadata": m, "table": t }))
        .unwrap_or_else(|e| format!("{{\"error\": \"{e}\"}}"))
}

/// The effective configuration as TOML with a metadata comment header.
pub fn config_toml(r: &Results, m: &FileMeta) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "# Effective configuration of qstate-eval run {} ({}), {}.", m.run_id, m.kind, m.started_utc);
    let _ = writeln!(s, "# command: {}", one_line(&m.command));
    let _ = writeln!(s, "# git {}", one_line(&m.git));
    let _ =
        writeln!(s, "# Re-run with: cargo run --release -p qstate-eval -- {} --config <this file>", r.metadata.kind);
    let _ = writeln!(s, "# {}", one_line(&m.disclaimer));
    s.push('\n');
    s.push_str(&r.metadata.config.to_toml());
    s
}

/// The section list as CSV (with each section's resource use).
pub fn sections_csv(results: &Results) -> String {
    let mut s = String::from(
        "id,title,category,simulated_attack,label,summary,error,duration_ms,wall_ms,cpu_ms,cores_busy,rss_peak_sampled_bytes,\
         heap_allocated_bytes,heap_live_peak_sampled_bytes\n",
    );
    for x in &results.sections {
        let u = &x.usage;
        let opt = |v: Option<u64>| v.map_or(String::new(), |v| v.to_string());
        let row = [
            x.id.clone(),
            x.title.clone(),
            x.category.clone(),
            x.simulated_attack.to_string(),
            x.label.clone().unwrap_or_default(),
            x.summary.clone(),
            x.error.clone().unwrap_or_default(),
            format!("{:.1}", x.duration_ms),
            format!("{:.1}", u.wall_ms),
            format!("{:.1}", u.cpu_ms),
            u.cores_busy.map_or(String::new(), |b| format!("{b:.3}")),
            u.rss_peak_sampled_bytes.to_string(),
            opt(u.heap_allocated_bytes),
            opt(u.heap_live_peak_sampled_bytes),
        ];
        let _ = writeln!(s, "{}", row.iter().map(|x| csv_field(x)).collect::<Vec<_>>().join(","));
    }
    s
}

/// Pretty JSON of the whole results value.
pub fn to_json(results: &Results) -> String {
    serde_json::to_string_pretty(results).unwrap_or_else(|e| format!("{{\"error\": \"{e}\"}}"))
}

fn csv_field(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) || s.starts_with(' ') || s.ends_with(' ') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn raw_value(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// One raw table as CSV (header row, then every row, exact values).
pub fn table_csv(t: &RawTable) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "{}", t.columns.iter().map(|c| csv_field(c)).collect::<Vec<_>>().join(","));
    for r in &t.rows {
        let _ = writeln!(s, "{}", r.iter().map(|v| csv_field(&raw_value(v))).collect::<Vec<_>>().join(","));
    }
    s
}

/// The check list as CSV.
pub fn checks_csv(results: &Results) -> String {
    let mut s = String::from("id,title,category,status,simulated_attack,label,summary,duration_ms\n");
    for c in &results.checks {
        let row = [
            c.id.clone(),
            c.title.clone(),
            c.category.clone(),
            c.status.as_str().to_string(),
            c.simulated_attack.to_string(),
            c.label.clone().unwrap_or_default(),
            c.summary.clone(),
            format!("{:.1}", c.duration_ms),
        ];
        let _ = writeln!(s, "{}", row.iter().map(|x| csv_field(x)).collect::<Vec<_>>().join(","));
    }
    s
}

/// Display form of a value (floats shortened for reading; exact values are in JSON/CSV).
pub fn display_value(v: &Value) -> String {
    match v {
        Value::Null => "-".into(),
        Value::String(s) => s.clone(),
        Value::Number(n) => match (n.as_u64(), n.as_i64(), n.as_f64()) {
            (Some(u), _, _) => u.to_string(),
            (None, Some(i), _) => i.to_string(),
            (_, _, Some(f)) if f.abs() >= 1000.0 => format!("{f:.1}"),
            (_, _, Some(f)) => {
                let s = format!("{f:.4}");
                let s = s.trim_end_matches('0').trim_end_matches('.');
                if s.is_empty() || s == "-" { "0".into() } else { s.to_string() }
            }
            _ => n.to_string(),
        },
        other => other.to_string(),
    }
}

fn md_cell(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

fn status_md(s: Status) -> &'static str {
    match s {
        Status::Pass => "**PASS**",
        Status::Fail => "**FAIL**",
        Status::Boundary => "**BOUNDARY**",
    }
}

fn md_table(out: &mut String, header: &[String], rows: &[Vec<String>]) {
    let _ = writeln!(out, "| {} |", header.iter().map(|h| md_cell(h)).collect::<Vec<_>>().join(" | "));
    let _ = writeln!(out, "|{}|", header.iter().map(|_| "---").collect::<Vec<_>>().join("|"));
    for r in rows {
        let _ = writeln!(out, "| {} |", r.iter().map(|c| md_cell(c)).collect::<Vec<_>>().join(" | "));
    }
}

fn kind_title(kind: &str) -> String {
    match kind {
        "security" => "qstate security evaluation".into(),
        "bench" => "qstate performance evaluation".into(),
        "network" => "qstate lab network evaluation".into(),
        "tradeoff" => "qstate security-performance tradeoff".into(),
        "all" => "qstate evaluation: security, performance, lab network and tradeoff".into(),
        other => format!("qstate evaluation ({other})"),
    }
}

/// The paragraph every report with measured sections carries.
pub const MEASUREMENT_NOTES: &str = "Timings were measured once, on the machine described under Run metadata, which may have been \
in use by other programs; treat them as indicative and compare medians, not single samples. CPU time and resident set \
size are process-wide (every worker thread, the in-process lab network, the HTTP stack and the sampler thread count); \
the RSS peak is the largest value seen by a sampler thread, so shorter spikes can be missed. Heap figures, when present, \
come from a counting allocator whose atomic counters add a small cost to every allocation. Percentiles are nearest-rank \
order statistics of the recorded samples.";

fn usage_line(u: &PhaseUsage) -> String {
    let cpu = match (u.cores_busy, u.cpu_utilization) {
        (Some(b), Some(p)) => {
            format!("process CPU {:.1} s ({b:.2} cores busy, {:.1}% of the machine)", u.cpu_ms / 1e3, p * 100.0)
        }
        _ => format!(
            "process CPU {:.2} s (no CPU ratio: phase shorter than {:.0} ms, below the OS accounting granularity)",
            u.cpu_ms / 1e3,
            crate::resources::MIN_CPU_WINDOW_MS
        ),
    };
    let mut s = format!(
        "wall {:.1} s, {cpu}, RSS peak {} (sampled every {} ms)",
        u.wall_ms / 1e3,
        bytes_h(u.rss_peak_sampled_bytes as f64),
        u.sample_interval_ms
    );
    if let (Some(a), Some(p)) = (u.heap_allocated_bytes, u.heap_live_peak_sampled_bytes) {
        let _ = write!(s, ", heap allocated {} (live peak {} sampled", bytes_h(a as f64), bytes_h(p as f64));
        if let Some(pp) = u.heap_peak_process_bytes {
            let _ = write!(s, "; process peak so far {}", bytes_h(pp as f64));
        }
        s.push(')');
    }
    s
}

fn bytes_h(b: f64) -> String {
    if b >= 1024.0 * 1024.0 * 1024.0 {
        format!("{:.2} GiB", b / (1024.0 * 1024.0 * 1024.0))
    } else if b >= 1024.0 * 1024.0 {
        format!("{:.1} MiB", b / (1024.0 * 1024.0))
    } else if b >= 1024.0 {
        format!("{:.1} KiB", b / 1024.0)
    } else {
        format!("{b:.0} B")
    }
}

/// Lines of the "Reproduce" block.
fn reproduce_lines(r: &Results) -> Vec<String> {
    let m = &r.metadata;
    let args: Vec<&str> = m.command_line.iter().skip(1).map(String::as_str).collect();
    let mut v = vec![
        format!(
            "From a checkout of the commit above: `cargo run --release -p qstate-eval -- {}`{}.",
            args.join(" "),
            if m.command_line.first().is_some_and(|p| p != "qstate-eval") {
                format!(" (this run was started as `{}`)", m.command_line.join(" "))
            } else {
                String::new()
            }
        ),
        format!(
            "With the exact effective configuration of this run: `cargo run --release -p qstate-eval -- {} --config {}/{}/config.toml` \
             (security checks: add the same `--only` list if the command above has one).",
            m.kind,
            m.config.report.out_dir.trim_end_matches(['/', '\\']),
            m.run_id
        ),
    ];
    v.push(
        "Simulator and security results are seeded (adversary.seed) and repeat exactly; timings depend on the machine and its load."
            .into(),
    );
    v
}

/// Markdown report.
pub fn render_markdown(r: &Results) -> String {
    let m = &r.metadata;
    let mut s = String::new();
    let _ = writeln!(s, "# {}\n", kind_title(&m.kind));
    let _ = writeln!(s, "> **{}**", m.disclaimer);
    let _ = writeln!(s, ">");
    let _ = writeln!(s, "> Adversary results in this report are a **{}**.", m.honesty_label);
    let _ = writeln!(s, ">");
    let _ = writeln!(s, "> {}\n", m.quantum_scope);
    if !r.checks.is_empty() {
        let _ = writeln!(
            s,
            "Run `{}`: {} PASS, {} FAIL, {} BOUNDARY. PASS = the property the design claims for these parameters held in every \
             recorded sample; FAIL = a claimed property was violated or could not be established; BOUNDARY = the parameters \
             reach a documented security boundary or stated limitation, and the check shows where it is (expected, not a bug).\n",
            m.run_id, r.summary.pass, r.summary.fail, r.summary.boundary
        );
        let _ = writeln!(s, "## Checks\n");
        let rows: Vec<Vec<String>> = r
            .checks
            .iter()
            .map(|c| vec![format!("`{}`", c.id), status_md(c.status).into(), c.summary.clone()])
            .collect();
        md_table(&mut s, &["check".into(), "status".into(), "summary".into()], &rows);
        let _ = writeln!(s);
    }
    if !r.sections.is_empty() {
        let _ = writeln!(s, "## Measured sections\n");
        let _ = writeln!(s, "Run `{}`. {}\n", m.run_id, MEASUREMENT_NOTES);
        let rows: Vec<Vec<String>> = r
            .sections
            .iter()
            .map(|x| {
                vec![
                    format!("`{}`", x.id),
                    if x.error.is_some() { "**could not complete**".into() } else { "measured".into() },
                    format!("{:.1} s", x.duration_ms / 1e3),
                    x.summary.clone(),
                ]
            })
            .collect();
        md_table(&mut s, &["section".into(), "status".into(), "time".into(), "summary".into()], &rows);
        let _ = writeln!(s, "\n## Section details\n");
        for x in &r.sections {
            section_markdown(&mut s, x, r);
        }
    }

    let _ = writeln!(s, "\n## Run metadata\n");
    let meta_rows = metadata_rows(r);
    md_table(&mut s, &["field".into(), "value".into()], &meta_rows);
    let _ = writeln!(s, "\nCrate versions (from Cargo.lock at build time):\n");
    let cv: Vec<Vec<String>> = m.crate_versions.iter().map(|(k, v)| vec![k.clone(), v.clone()]).collect();
    md_table(&mut s, &["crate".into(), "version".into()], &cv);
    let _ = writeln!(
        s,
        "\nEffective configuration (also `config.toml` in this directory):\n\n```toml\n{}```\n",
        m.config.to_toml()
    );
    let _ = writeln!(s, "## Reproduce\n");
    for l in reproduce_lines(r) {
        let _ = writeln!(s, "- {l}");
    }
    let _ = writeln!(s);

    if !r.checks.is_empty() {
        let _ = writeln!(s, "## Check details\n");
        for c in &r.checks {
            check_markdown(&mut s, c);
        }
    }

    let _ = writeln!(s, "## Tables\n");
    let _ = writeln!(
        s,
        "Every number above is computed from these tables: raw samples as recorded, and summary tables derived from them \
         (marked). Up to {DISPLAY_ROWS} rows per table are shown here; `csv/<table>.csv`, `json/<table>.json` and \
         `results.json` hold every row.\n"
    );
    for t in &r.tables {
        let kind = if t.is_raw() {
            "raw samples".to_string()
        } else {
            format!("summary, derived from {}", t.derived_from.join(", "))
        };
        let _ = writeln!(s, "### `{}`\n\n{} ({} rows; {kind})\n", t.name, t.description, t.rows.len());
        let rows: Vec<Vec<String>> =
            t.rows.iter().take(DISPLAY_ROWS).map(|row| row.iter().map(display_value).collect()).collect();
        md_table(&mut s, &t.columns, &rows);
        if t.rows.len() > DISPLAY_ROWS {
            let _ = writeln!(s, "\n({} more rows in `csv/{}.csv`)", t.rows.len() - DISPLAY_ROWS, t.name);
        }
        let _ = writeln!(s);
    }
    let _ = writeln!(s, "---\n\n{}", m.disclaimer);
    s
}

fn section_markdown(s: &mut String, x: &Section, r: &Results) {
    let _ = writeln!(s, "### {} (`{}`)\n", x.title, x.id);
    if let Some(l) = &x.label {
        let _ = writeln!(s, "_{l}_\n");
    }
    let _ = writeln!(s, "{}\n", x.summary);
    if let Some(e) = &x.error {
        let _ = writeln!(s, "**This section could not complete; it holds no measurements.** Error: {e}\n");
        return;
    }
    if !x.findings.is_empty() {
        let _ = writeln!(s, "Findings (computed from the tables):\n");
        for f in &x.findings {
            let _ = writeln!(s, "- {f}");
        }
        let _ = writeln!(s);
    }
    for name in &x.summary_tables {
        if let Some(t) = r.table(name) {
            let _ = writeln!(s, "`{}` (derived from {}):\n", t.name, t.derived_from.join(", "));
            let rows: Vec<Vec<String>> =
                t.rows.iter().take(DISPLAY_ROWS).map(|row| row.iter().map(display_value).collect()).collect();
            md_table(s, &t.columns, &rows);
            let _ = writeln!(s);
        }
    }
    if !x.method.is_empty() {
        let _ = writeln!(s, "Method:\n");
        for l in &x.method {
            let _ = writeln!(s, "- {l}");
        }
        let _ = writeln!(s);
    }
    let _ = writeln!(s, "Resources while this section ran: {}.\n", usage_line(&x.usage));
    if !x.limitations.is_empty() {
        let _ = writeln!(s, "Not covered:\n");
        for l in &x.limitations {
            let _ = writeln!(s, "- {l}");
        }
        let _ = writeln!(s);
    }
    if !x.raw_tables.is_empty() {
        let names: Vec<String> = x.raw_tables.iter().map(|t| format!("`{t}`")).collect();
        let _ = writeln!(s, "Raw tables: {}. Took {:.1} s.\n", names.join(", "), x.duration_ms / 1e3);
    }
}

fn check_markdown(s: &mut String, c: &CheckResult) {
    let _ = writeln!(s, "### {} (`{}`): {}\n", c.title, c.id, status_md(c.status));
    if let Some(l) = &c.label {
        let _ = writeln!(s, "_{l}_\n");
    }
    let _ = writeln!(s, "{}\n", c.summary);
    if !c.evidence.is_empty() {
        let _ = writeln!(s, "Evidence:\n");
        for e in &c.evidence {
            let _ = writeln!(s, "- {e}");
        }
        let _ = writeln!(s);
    }
    if !c.metrics.is_empty() {
        let rows: Vec<Vec<String>> = c.metrics.iter().map(|(k, v)| vec![format!("`{k}`"), display_value(v)]).collect();
        md_table(s, &["metric".into(), "value".into()], &rows);
        let _ = writeln!(s);
    }
    if !c.limitations.is_empty() {
        let _ = writeln!(s, "Not covered:\n");
        for l in &c.limitations {
            let _ = writeln!(s, "- {l}");
        }
        let _ = writeln!(s);
    }
    if !c.tables.is_empty() {
        let names: Vec<String> = c.tables.iter().map(|t| format!("`{t}`")).collect();
        let _ = writeln!(s, "Raw tables: {}. Took {:.0} ms.\n", names.join(", "), c.duration_ms);
    }
}

fn metadata_rows(r: &Results) -> Vec<Vec<String>> {
    let m = &r.metadata;
    let mc = &m.machine;
    let git = match (&m.git.commit, m.git.dirty) {
        (Some(c), Some(true)) => format!("{c} (with uncommitted changes to tracked files)"),
        (Some(c), _) => c.clone(),
        (None, _) => "not a git checkout".into(),
    };
    let prov = &m.provenance;
    vec![
        vec!["run id".into(), m.run_id.clone()],
        vec!["tool".into(), m.tool.clone()],
        vec!["started (UTC)".into(), m.started_utc.clone()],
        vec!["finished (UTC)".into(), m.finished_utc.clone()],
        vec!["duration".into(), format!("{:.1} s", m.duration_ms / 1e3)],
        vec!["command".into(), m.command_line.join(" ")],
        vec!["scenario file".into(), prov.file.clone().unwrap_or_else(|| "(defaults)".into())],
        vec!["environment overrides".into(), if prov.env.is_empty() { "none".into() } else { prov.env.join(", ") }],
        vec!["command-line overrides".into(), if prov.cli.is_empty() { "none".into() } else { prov.cli.join(", ") }],
        vec!["git commit".into(), git],
        vec!["build".into(), format!("{}, target {}", m.build, m.target)],
        vec!["rustc".into(), m.rustc.clone()],
        vec!["OS".into(), format!("{} (kernel {})", mc.os, mc.kernel)],
        vec!["CPU".into(), format!("{} ({})", mc.cpu_brand, mc.arch)],
        vec![
            "cores".into(),
            format!(
                "{} logical, {} physical",
                mc.logical_cpus,
                mc.physical_cores.map_or("unknown".to_string(), |p| p.to_string())
            ),
        ],
        vec!["memory".into(), format!("{} MiB", mc.total_memory_mb)],
        vec!["worker threads used".into(), m.worker_threads_used.to_string()],
        vec!["memory limit".into(), m.memory_limit_note.clone()],
        vec![
            "heap accounting".into(),
            m.heap_probe.clone().unwrap_or_else(|| "none (no counting allocator installed)".into()),
        ],
    ]
}

fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            c => o.push(c),
        }
    }
    o
}

const CSS: &str = r#"
:root { --fg:#1d2430; --muted:#5b6676; --line:#d9dee6; --bg:#ffffff; --soft:#f5f7fa;
        --pass:#1f7a3a; --fail:#b3261e; --boundary:#9a5b00; }
@media (prefers-color-scheme: dark) {
  :root { --fg:#e6e9ee; --muted:#9aa5b4; --line:#343b47; --bg:#14181f; --soft:#1b2029;
          --pass:#5fcf80; --fail:#ff8a80; --boundary:#ffb74d; } }
* { box-sizing: border-box; }
body { margin:0; background:var(--bg); color:var(--fg);
       font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif; }
main { max-width: 1100px; margin: 0 auto; padding: 28px 20px 60px; }
h1 { font-size: 26px; margin: 0 0 12px; }
h2 { font-size: 20px; margin: 34px 0 10px; padding-bottom: 6px; border-bottom: 1px solid var(--line); }
h3 { font-size: 16px; margin: 0 0 6px; }
code, pre { font-family: ui-monospace,SFMono-Regular,Consolas,"Liberation Mono",monospace; font-size: 13px; }
pre { background: var(--soft); border:1px solid var(--line); padding: 12px; overflow:auto; border-radius:6px; }
.banner { border:2px solid var(--boundary); border-radius:8px; padding:12px 16px; margin: 12px 0 18px; background:var(--soft); }
.banner p { margin: 4px 0; }
.label { font-style: italic; color: var(--muted); }
table { border-collapse: collapse; width: 100%; margin: 8px 0 14px; font-size: 13.5px; }
th, td { border:1px solid var(--line); padding: 5px 8px; text-align:left; vertical-align: top; }
th { background: var(--soft); font-weight: 600; }
td.num { text-align: right; font-variant-numeric: tabular-nums; }
.wrap { overflow-x: auto; }
.badge { display:inline-block; padding: 1px 8px; border-radius: 10px; font-weight: 700; font-size: 12px;
         border: 1.5px solid currentColor; letter-spacing: .3px; }
.PASS { color: var(--pass); } .FAIL { color: var(--fail); } .BOUNDARY { color: var(--boundary); }
.counts span { margin-right: 18px; font-weight:600; }
.check { border:1px solid var(--line); border-radius:8px; padding:14px 16px; margin: 14px 0; }
.check ul { margin: 6px 0 10px 20px; padding: 0; }
.muted { color: var(--muted); }
details { margin: 10px 0; } summary { cursor: pointer; font-weight: 600; }
footer { margin-top: 40px; color: var(--muted); font-size: 13px; }
"#;

fn html_table(out: &mut String, header: &[String], rows: &[Vec<Value>]) {
    out.push_str("<div class=\"wrap\"><table><thead><tr>");
    for h in header {
        let _ = write!(out, "<th>{}</th>", esc(h));
    }
    out.push_str("</tr></thead><tbody>");
    for r in rows {
        out.push_str("<tr>");
        for v in r {
            let cls = if v.is_number() { " class=\"num\"" } else { "" };
            let _ = write!(out, "<td{cls}>{}</td>", esc(&display_value(v)));
        }
        out.push_str("</tr>");
    }
    out.push_str("</tbody></table></div>\n");
}

fn s2v(rows: Vec<Vec<String>>) -> Vec<Vec<Value>> {
    rows.into_iter().map(|r| r.into_iter().map(Value::String).collect()).collect()
}

fn html_list(s: &mut String, title: &str, items: &[String]) {
    if items.is_empty() {
        return;
    }
    if !title.is_empty() {
        let _ = write!(s, "<strong>{}</strong>", esc(title));
    }
    s.push_str("<ul>");
    for e in items {
        let _ = write!(s, "<li>{}</li>", esc(e));
    }
    s.push_str("</ul>");
}

/// Self-contained HTML report (inline CSS; no scripts, fonts, images or links to fetch).
pub fn render_html(r: &Results) -> String {
    let m = &r.metadata;
    let mut s = String::new();
    let title = kind_title(&m.kind);
    let _ = write!(
        s,
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <title>{} {}</title><style>{CSS}</style></head><body><main>\n",
        esc(&title),
        esc(&m.run_id)
    );
    let _ = write!(s, "<h1>{}</h1>", esc(&title));
    let _ = write!(
        s,
        "<div class=\"banner\"><p><strong>{}</strong></p><p>Adversary results in this report are a <strong>{}</strong>.</p><p>{}</p></div>",
        esc(&m.disclaimer),
        esc(&m.honesty_label),
        esc(&m.quantum_scope)
    );
    if !r.checks.is_empty() {
        let _ = write!(
            s,
            "<p class=\"counts\"><span class=\"PASS\">{} PASS</span><span class=\"FAIL\">{} FAIL</span><span class=\"BOUNDARY\">{} BOUNDARY</span>\
             <span class=\"muted\">run {}</span></p>",
            r.summary.pass,
            r.summary.fail,
            r.summary.boundary,
            esc(&m.run_id)
        );
        s.push_str(
            "<p class=\"muted\">PASS = the property the design claims for these parameters held in every recorded sample. \
             FAIL = a claimed property was violated or could not be established. BOUNDARY = the parameters reach a documented \
             security boundary or stated limitation, and the check shows where it is (expected, not a bug).</p>",
        );
        s.push_str("<h2>Checks</h2><div class=\"wrap\"><table><thead><tr><th>check</th><th>status</th><th>summary</th></tr></thead><tbody>");
        for c in &r.checks {
            let _ = write!(
                s,
                "<tr><td><a href=\"#{id}\"><code>{id}</code></a></td><td><span class=\"badge {st}\">{st}</span></td><td>{}</td></tr>",
                esc(&c.summary),
                id = esc(&c.id),
                st = c.status.as_str()
            );
        }
        s.push_str("</tbody></table></div>");
    }
    if !r.sections.is_empty() {
        let _ = write!(
            s,
            "<h2>Measured sections</h2><p class=\"muted\">Run {}. {}</p>",
            esc(&m.run_id),
            esc(MEASUREMENT_NOTES)
        );
        s.push_str("<div class=\"wrap\"><table><thead><tr><th>section</th><th>status</th><th>time</th><th>summary</th></tr></thead><tbody>");
        for x in &r.sections {
            let (cls, st) = if x.error.is_some() { ("FAIL", "could not complete") } else { ("PASS", "measured") };
            let _ = write!(
                s,
                "<tr><td><a href=\"#s-{id}\"><code>{id}</code></a></td><td><span class=\"badge {cls}\">{st}</span></td>\
                 <td class=\"num\">{:.1} s</td><td>{}</td></tr>",
                x.duration_ms / 1e3,
                esc(&x.summary),
                id = esc(&x.id)
            );
        }
        s.push_str("</tbody></table></div><h2>Section details</h2>");
        for x in &r.sections {
            let _ = write!(
                s,
                "<section class=\"check\" id=\"s-{}\"><h3>{} <code>{}</code></h3>",
                esc(&x.id),
                esc(&x.title),
                esc(&x.id)
            );
            if let Some(l) = &x.label {
                let _ = write!(s, "<p class=\"label\">{}</p>", esc(l));
            }
            let _ = write!(s, "<p>{}</p>", esc(&x.summary));
            if let Some(e) = &x.error {
                let _ = write!(
                    s,
                    "<p><strong>This section could not complete; it holds no measurements.</strong> Error: {}</p></section>",
                    esc(e)
                );
                continue;
            }
            html_list(&mut s, "Findings (computed from the tables)", &x.findings);
            for name in &x.summary_tables {
                if let Some(t) = r.table(name) {
                    let _ = write!(
                        s,
                        "<p class=\"muted\"><code>{}</code> (derived from {})</p>",
                        esc(&t.name),
                        esc(&t.derived_from.join(", "))
                    );
                    let rows: Vec<Vec<Value>> = t.rows.iter().take(DISPLAY_ROWS).cloned().collect();
                    html_table(&mut s, &t.columns, &rows);
                }
            }
            html_list(&mut s, "Method", &x.method);
            let _ =
                write!(s, "<p class=\"muted\">Resources while this section ran: {}.</p>", esc(&usage_line(&x.usage)));
            html_list(&mut s, "Not covered", &x.limitations);
            if !x.raw_tables.is_empty() {
                let _ = write!(
                    s,
                    "<p class=\"muted\">Raw tables: {}. Took {:.1} s.</p>",
                    x.raw_tables.iter().map(|t| format!("<code>{}</code>", esc(t))).collect::<Vec<_>>().join(", "),
                    x.duration_ms / 1e3
                );
            }
            s.push_str("</section>");
        }
    }

    s.push_str("<h2>Run metadata</h2>");
    html_table(&mut s, &["field".into(), "value".into()], &s2v(metadata_rows(r)));
    s.push_str("<details><summary>Crate versions (Cargo.lock at build time)</summary>");
    let cv: Vec<Vec<String>> = m.crate_versions.iter().map(|(k, v)| vec![k.clone(), v.clone()]).collect();
    html_table(&mut s, &["crate".into(), "version".into()], &s2v(cv));
    s.push_str(
        "</details><details><summary>Effective configuration (TOML, also config.toml in this directory)</summary>",
    );
    let _ = write!(s, "<pre>{}</pre></details>", esc(&m.config.to_toml()));
    s.push_str("<h2>Reproduce</h2>");
    let lines: Vec<String> = reproduce_lines(r).into_iter().map(|l| l.replace('`', "")).collect();
    html_list(&mut s, "", &lines);

    if !r.checks.is_empty() {
        s.push_str("<h2>Check details</h2>");
    }
    for c in &r.checks {
        let _ = write!(
            s,
            "<section class=\"check\" id=\"{}\"><h3>{} <code>{}</code> <span class=\"badge {st}\">{st}</span></h3>",
            esc(&c.id),
            esc(&c.title),
            esc(&c.id),
            st = c.status.as_str()
        );
        if let Some(l) = &c.label {
            let _ = write!(s, "<p class=\"label\">{}</p>", esc(l));
        }
        let _ = write!(s, "<p>{}</p>", esc(&c.summary));
        html_list(&mut s, "Evidence", &c.evidence);
        if !c.metrics.is_empty() {
            let rows: Vec<Vec<Value>> =
                c.metrics.iter().map(|(k, v)| vec![Value::String(k.clone()), v.clone()]).collect();
            html_table(&mut s, &["metric".into(), "value".into()], &rows);
        }
        html_list(&mut s, "Not covered", &c.limitations);
        if !c.tables.is_empty() {
            let _ = write!(
                s,
                "<p class=\"muted\">Raw tables: {}. Took {:.0} ms.</p>",
                c.tables.iter().map(|t| format!("<code>{}</code>", esc(t))).collect::<Vec<_>>().join(", "),
                c.duration_ms
            );
        }
        s.push_str("</section>");
    }

    s.push_str("<h2>Tables</h2>");
    let _ = write!(
        s,
        "<p class=\"muted\">Every number above is computed from these tables (raw samples, and summaries derived from them). \
         Up to {DISPLAY_ROWS} rows per table are shown; <code>csv/&lt;table&gt;.csv</code>, <code>json/&lt;table&gt;.json</code> \
         and <code>results.json</code> hold every row.</p>"
    );
    for t in &r.tables {
        let kind = if t.is_raw() {
            "raw samples".to_string()
        } else {
            format!("summary, derived from {}", t.derived_from.join(", "))
        };
        let _ = write!(
            s,
            "<details><summary><code>{}</code> ({} rows; {})</summary><p class=\"muted\">{}</p>",
            esc(&t.name),
            t.rows.len(),
            esc(&kind),
            esc(&t.description)
        );
        let rows: Vec<Vec<Value>> = t.rows.iter().take(DISPLAY_ROWS).cloned().collect();
        html_table(&mut s, &t.columns, &rows);
        if t.rows.len() > DISPLAY_ROWS {
            let _ = write!(
                s,
                "<p class=\"muted\">{} more rows in csv/{}.csv</p>",
                t.rows.len() - DISPLAY_ROWS,
                esc(&t.name)
            );
        }
        s.push_str("</details>");
    }
    let _ = writeln!(s, "<footer>{}</footer></main></body></html>", esc(&m.disclaimer));
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_escaping() {
        assert_eq!(csv_field("plain"), "plain");
        assert_eq!(csv_field("a,b"), "\"a,b\"");
        assert_eq!(csv_field("say \"hi\""), "\"say \"\"hi\"\"\"");
        let mut t = RawTable::new("t", "d", &["a", "b"]);
        t.push(vec![Value::from(1), Value::from("x,y")]);
        t.push(vec![Value::Null, Value::from(true)]);
        assert_eq!(table_csv(&t), "a,b\n1,\"x,y\"\n,true\n");
    }

    #[test]
    fn value_display() {
        assert_eq!(display_value(&Value::from(3u64)), "3");
        assert_eq!(display_value(&Value::from(0.5f64)), "0.5");
        assert_eq!(display_value(&Value::from(2.0f64 / 3.0)), "0.6667");
        assert_eq!(display_value(&Value::from(12345.678f64)), "12345.7");
        assert_eq!(display_value(&Value::from(0.0f64)), "0");
        assert_eq!(display_value(&Value::Null), "-");
        assert_eq!(esc("<a href='x'>&</a>"), "&lt;a href=&#39;x&#39;&gt;&amp;&lt;/a&gt;");
    }
}
