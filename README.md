# Live VC QoE Capture Pipeline (Zoom + Teams + Meet): Setup Guide

This guide explains how to set up and run the current DPDK capture pipeline, **`vc_capture`** (the `vc_combined`
folder), together with the InfluxDB database and the Grafana dashboards.

`vc_capture` is **one** Retina/DPDK program that watches **Zoom, Teams and Meet at the same time**. It replaces
the two older programs: `capture_data` (`runteameet.sh`, Teams/Meet) and `zoom_capture` (Zoom).

**Why one program?** Two DPDK programs cannot share one NIC port, so with the old setup only one platform could be
watched at a time. Now one capture feeds a small router that sends each UDP packet to the right engine:

```text
NIC 0000:05:00.0 -> Retina "udp" filter (4 RX cores)
   router: is the src/dst address in ip_lists/teams.txt or meet.txt?
     yes -> Teams/Meet engine (vc_pipeline): RTP demux -> de-dup -> metrics
     no  -> Zoom engine (zoom_pipeline): ports 8801-8810/3478/3479 + ip_lists/zoom.txt -> de-dup -> metrics
   both engines -> ONE InfluxDB bucket, ONE run folder, ONE size limit for capture files, ONE run_info.txt
```

For example, a Teams call from `10.184.5.20` to a Microsoft media relay is matched by `teams.txt` and goes to the
Teams/Meet engine. A Zoom call from the same laptop on UDP 8801 is not on those lists, so it goes to the Zoom engine.
Both show up in the same Grafana dashboard with `platform=teams` and `platform=zoom`.

Detailed references (inside `vc_combined/`):
* `docs/USAGE.md`: every flag, the tests, the tools, de-dup, the IP lists.
* `docs/METRICS.md`: every measurement and field and how it is calculated.
* `docs/CHANGES.md`: what changed from the old programs and why.

---

## 1. Connecting to the Capture Server
All databases and capture runs must be on the high-speed remote server, not your laptop.

1. Open your terminal.
2. SSH into the server:
   ```bash
   ssh netmon@tarun
   ```
   *(Or use the IP address if required: `ssh netmon@10.238.80.90`)*

> **The box is shared.** Before you start a capture, the run script checks whether another capture
> (`vc_capture`, `capture_data`, `zoom_capture`, `rawcap*`) is already running and refuses to start if so.
> Never kill another person's process. Ask them first.

---

## 2. Setting Up the Databases (Docker)
This part is **unchanged** from the old guide. We use Docker so InfluxDB and Grafana run the same way every time.
If the containers already exist on the box (check with `docker ps -a`), skip to Section 3.

### Step 2.1: Start InfluxDB
Creates the InfluxDB 2 container on port **8087**. The volume `-v my-influxdb2:/var/lib/influxdb2` keeps the data on
disk even if the container crashes or is deleted.
```bash
docker run -d -p 8087:8086 --name my-influxdb -v my-influxdb2:/var/lib/influxdb2 influxdb:2
```

### Step 2.2: Start Grafana
Creates the Grafana container on port **3001**, with a volume so your dashboards are saved.
```bash
docker run -d -p 3001:3000 --name my-grafana -v my-grafana-storage:/var/lib/grafana grafana/grafana:latest
```

---

## 3. Configuring InfluxDB: Bucket and Tokens

### Step 3.1: First-time setup (only if InfluxDB is new)
1. Open `http://10.238.80.90:8087` in your browser.
2. Create the initial account:
   * **Username:** admin
   * **Password:** (a strong password)
   * **Organization Name:** `teams`
   * **Initial Bucket Name:** anything (for example `rtp_metrics`; the new pipeline does not use it)
3. Click "Continue" and finish.

### Step 3.2: Create the bucket `vc_qoe`
All three platforms write into **one** bucket. In the left menu: **Load Data (up-arrow icon) -> Buckets ->
Create Bucket**, name it **`vc_qoe`**, org `teams`.

*Why one bucket:* the measurement and field names are now the same for all platforms (for example
`session_metrics` / `fps_downlink`, with a tag `platform=zoom|teams|meet`), so one Grafana query can compare the
three. Separating them later is possible (see `docs/USAGE.md` section 6.3).

### Step 3.3: Create two tokens
**Load Data -> API Tokens -> Generate API Token -> Custom API Token**.

| Token | Permission | Used by |
|---|---|---|
| "vc_capture write" | **Write** on bucket `vc_qoe` only | the capture program (Section 5) |
| "grafana read" | **Read** on bucket `vc_qoe` only | Grafana (Section 4) |

Click the new token and copy the long string. Save it somewhere safe (not in a chat, ticket or git commit).

*Why not an "All Access" token:* the capture box is shared. If a write-only token leaks, someone can add junk points
but cannot read or delete your data. The same idea applies to Grafana, which only needs to read.

---

## 4. Connecting Grafana to InfluxDB

### Step 4.1: Data source
1. Open `http://10.238.80.90:3001` and log in (default `admin` / `admin`, it will ask you to change it).
2. Left menu: **Connections -> Data sources -> Add data source -> InfluxDB**.
3. Configure:
   * **Query Language:** `Flux` (important: not InfluxQL; all dashboard queries are Flux)
   * **URL:** `http://10.238.80.90:8087`
   * **Organization:** `teams`
   * **Token:** the **grafana read** token from Step 3.3
   * **Default Bucket:** `vc_qoe`
4. Click **Save & test**. It should turn green ("datasource is working").
5. Look at the browser address bar: it ends in `/connections/datasources/edit/<UID>`. Copy that **UID**; you need
   it in the next step.

### Step 4.2: Import the two dashboards
The dashboards are in `vc_combined/dashboards/`:

| File | Dashboard | What it shows |
|---|---|---|
| `dash1.json` | **VC QoE: Overview (Zoom + Teams + Meet)** | sessions per platform, mean fps / jitter / degraded share, throughput, a session table, capture health |
| `dash2.json` | **VC QoE: Session detail** | one session: throughput, pps, loss, video streams, fps, jitter, bitrates, screen share |

The JSON files contain three values from the machine they were made on. Replace them before importing:

| Text in the JSON | Replace with | Why |
|---|---|---|
| `ag3g34o9s0pa8e` | your data source UID (Step 4.1) | every panel points at a data source by UID |
| `combined_trial` | `vc_qoe` | the dashboards were generated for a trial bucket |
| `vc-qoe-session` (dash1 only) | the uid of the imported Session-detail dashboard | the "Open session detail" link in the Overview table uses it |

Steps:
```bash
cd /home/netmon/retina/vc_combined/dashboards
DS=<your data source UID>
sed -e "s/ag3g34o9s0pa8e/$DS/g" -e "s/combined_trial/vc_qoe/g" dash2.json > session_import.json
```
1. In Grafana: **Dashboards -> New -> Import**, paste `session_import.json`, Import.
2. Open it and copy its uid from the address bar (`/d/<uid>/...`).
3. Then the Overview:
   ```bash
   SESS=<uid of the session dashboard>
   sed -e "s/ag3g34o9s0pa8e/$DS/g" -e "s/combined_trial/vc_qoe/g" -e "s/vc-qoe-session/$SESS/g" dash1.json > overview_import.json
   ```
   Import `overview_import.json` the same way.

How to use them: on the Overview, click any cell of a row in *Session explorer* and choose *Open session detail*.
The Session dashboard opens in a new tab with the time range set to that session.

**A gap in a line is not a zero.** A field with no value in a 5-second bin is not written. For example,
`fps_downlink` has a gap while nobody's camera is on.

---

## 5. Building and Running the Capture

### Step 5.1: One-time build setup
The code lives inside the Retina tree on the box:
```text
/home/netmon/retina/                 Retina root (has core/, filtergen/, datatypes/)
  vc_combined/
    vc_capture/     the program: src/main.rs, run.sh, config.toml, config.observe.toml, vc_qoe.env.example
    vc_pipeline/    Teams/Meet engine
    zoom_pipeline/  Zoom engine
    ip_lists/       zoom.txt, teams.txt, meet.txt
    dashboards/     dash1.json, dash2.json
    tools/          Python 3 analysis tools
    docs/           USAGE.md, METRICS.md, CHANGES.md
```
1. Make sure the Retina root `Cargo.toml` lists the program in its workspace:
   ```toml
   [workspace]
   members = [ ..., "vc_combined/vc_capture" ]
   ```
   Only `vc_capture` is needed: the two engines are path dependencies and Cargo picks them up.
2. Check Rust is 1.85 or newer (the code uses edition 2024): `rustc --version`.
3. Build:
   ```bash
   cd /home/netmon/retina
   cargo build --release -p vc_capture        # -> target/release/vc_capture
   ```
   Rebuild after every code change. A change to only `ip_lists/*.txt` does **not** need a rebuild (the run script
   reads the lists at every start).

### Step 5.2: Put the write token in the env file
```bash
cd /home/netmon/retina/vc_combined/vc_capture
cp vc_qoe.env.example vc_qoe.env && chmod 600 vc_qoe.env
nano vc_qoe.env
```
It must contain (keep the **double quotes**):
```bash
VC_QOE_INFLUX_URL="http://10.238.80.90:8087/api/v2/write?org=teams&bucket=vc_qoe&precision=ns"
VC_QOE_INFLUX_TOKEN="<the vc_capture write token>"
```
*Why the quotes matter:* the run script loads this file with the shell. Without quotes the shell treats `&` as
"run in background" and silently cuts the URL at `&bucket=`, so nothing would reach the bucket. The script now
checks for this and stops with an error.

*Old variable names do nothing.* `INFLUXDB_TOKEN`, `TEAMS_QOE_INFLUX_*` and `ZOOM_QOE_INFLUX_*` belong to the old
programs. With only those set, `vc_capture` finds no URL and writes the data to files instead of InfluxDB.

### Step 5.3: Run
Always use `run.sh`. It finds the binary, loads the env file, refuses to start if the box is busy, prints the
hugepage/DPDK state, creates the run folder as **you** (not root, so you can delete it later), and passes the token
through the environment (`sudo -E`) instead of the command line, where other users could see it with `ps`.

```bash
cd /home/netmon/retina/vc_combined/vc_capture

./run.sh --dry                         # test run: nothing sent to InfluxDB; data written to .lp files in the run folder
./run.sh                               # live run: metrics go to bucket vc_qoe
./run.sh --csv --pcap                  # live run + per-packet CSV and pcap files for all three platforms
./run.sh -c config.toml                # 8-hour production run
./run.sh -o captures/teams_test_1      # choose the run folder name
```

How long a run lasts is set by `duration` in the config file:

| Config | Duration | Use |
|---|---|---|
| `config.observe.toml` (default) | 3600 s = **60 min** | tests and observed calls |
| `config.toml` | 28800 s = **8 h** | production / campus runs |

> Note: some comments (`run.sh --help`, `USAGE.md`, `--help` of the binary) still say 40 or 10 minutes for
> `config.observe.toml`. The file itself says 3600 s, and the file is what counts.

Both configs use the same NIC (`0000:05:00.0`), cores `2, 4, 6, 8` and a 262 144-buffer mempool.

**Stopping:** press `Ctrl+C`. Both engines flush their buffers, every file is closed, and `run_info.txt` gets its
end block. For 8-hour runs, start inside `tmux` (or `screen`) so the run survives if your SSH connection drops:
```bash
tmux new -s vc          # start; run ./run.sh ... inside
# detach: Ctrl+B then D    re-attach later: tmux attach -t vc
```

### Step 5.4: Useful options
Everything that is not a `run.sh` option is passed to `vc_capture` unchanged. The common ones:

| Option | Default | What it does |
|---|---|---|
| `--csv` | off | write `teams_/meet_/zoom_record_NNNN.csv` (one row per packet) |
| `--pcap` | off | write `teams_/meet_/zoom_record_NNNN.pcap` |
| `--pcap-snaplen BYTES` | 128 | bytes kept per packet. 128 = headers only, enough to recompute every metric. 1536 = full packets, which include users' (encrypted) media, so agree on this first |
| `--capture-max-mb MB` | 10240 | **one** size limit for all CSV + pcap files together. When reached, file writing stops; metrics and InfluxDB continue. `0` = no limit |
| `--rotate-mb MB` | 256 | start a new part (`_0002`, `_0003` ...) every N MB |
| `--dedup fp\|off` | `fp` | removes the duplicate copy of each packet that the campus mirror currently sends (see below) |

Full list: `docs/USAGE.md` section 5.3, or `target/release/vc_capture --help`.

**Example of the shared size limit:** with `--capture-max-mb 1000`, if after 20 minutes Zoom files take 900 MB and
Teams 99 MB, the next write that would pass 1000 MB stops **all** file writing, including Meet's. If you need a
complete Meet capture during busy Zoom traffic, write `--pcap` without `--csv` (the Zoom CSV is the largest file)
or raise the limit.

**About `--dedup`:** the campus port mirror currently sends every packet **twice**. Without de-dup, every twin
looks like a retransmission and fps/loss values are wrong. `fp` drops a packet if an identical one (same 5-tuple,
UDP length and first 48 payload bytes) was seen in the last 10 ms. Once the network team fixes the mirror, the
`[zoom] ... dups=` share on the console drops from about 50 % to about 0 %; then use `--dedup off`.

---

## 6. What a Run Produces and How to Check It

### 6.1 The run folder
Default: `vc_combined/vc_capture/captures/run_<yyyymmdd_HHMMSS>/`. **The time is UTC**, so a run started at
01:28 IST on 5 Nov is named `run_20261104_195835` (4 Nov, 19:58 UTC).

```text
captures/run_20261106_101500/
  run_info.txt                        always: flags, IP-list hashes, end counters, final console lines
  teams_record_0001.csv  .pcap        with --csv / --pcap (after de-dup)
  meet_record_0001.csv   .pcap
  zoom_record_0001.csv   .pcap
  influx_zoom.lp  influx_teams_meet.lp   only for --dry (or when no InfluxDB URL is set)
```
A run refuses to start in a folder that already holds output files (one folder = one run), so an old run is never
overwritten.

A dry run's `.lp` files can be loaded into InfluxDB later:
`influx write -b vc_qoe -f influx_zoom.lp` (needs a token with write access).

### 6.2 What to look for on the console
* At start: `[INFO] influx : zoom -> http://...bucket=vc_qoe... (common target, token not shown)` and the same for
  teams/meet. If it says `file influx_zoom.lp (no InfluxDB URL set)` on a live run, the env file was not read.
* Every 5 s: `[zoom] [ 15s] in=... zoom=... dups=... (50.0% of zoom) ...`
* Every 15 s: `[teams/meet] rtp teams=... meet=... | kept=... dups=... | ... | queue_drops=0 | influx ok=... fail=0`
  `fail=` must stay at 0.

### 6.3 Before trusting a run
Open `run_info.txt` and check:
* `final_teams_meet_record_queue_drops=0` and `final_teams_meet_batch_drops=0`
* `final_zoom_bins_dropped=0` and `final_zoom_export_lines_dropped=0`
* `final_teams_meet_influx_lines_dropped=0`
* `final_capture_limit_reached=false` (if you need complete CSV/pcap files)

The Overview dashboard's *Capture health* row shows the same counters ("Problems counted in range": all must be 0).

### 6.4 What is in InfluxDB
Points are written every 5 s per client session. Main measurements:

| Measurement | Contents |
|---|---|
| `session_metrics` | per client session: throughput, pps, fps, jitter, loss, bitrates, active streams, degraded flag. Tags `platform`, `client_ip`, `session_id` (`Z_`/`T_`/`M_` + 16 hex) |
| `rtp_stream` | per RTP stream (SSRC); Teams/Meet by default (`--ssrc-lines`) |
| `capture_health` | per engine: packets in/kept, dups dropped, queue drops, disk bytes |
| `client_no_media`, `session_summary`, `capture_health_core` | Zoom only |

Example Flux query: downlink fps of every client on all three platforms:
```flux
from(bucket: "vc_qoe")
  |> range(start: v.timeRangeStart, stop: v.timeRangeStop)
  |> filter(fn: (r) => r._measurement == "session_metrics" and r._field == "fps_downlink")
  |> group(columns: ["platform", "client_ip"])
  |> aggregateWindow(every: 10s, fn: mean, createEmpty: false)
```
Meaning of every field: `docs/METRICS.md`.

---

## 7. Troubleshooting

### 7.1 What if the server restarts or crashes?
Because Docker volumes were used, **no InfluxDB or Grafana data is lost**. You only need to start the containers.

**Scenario A: the containers are just "stopped".** Run `docker ps -a`. If `my-influxdb` and `my-grafana` show
"Exited":
```bash
docker start my-influxdb
docker start my-grafana
```

**Scenario B: the containers were deleted.** If `docker ps -a` does not list them, run the creation commands from
Section 2 again:
```bash
docker run -d -p 8087:8086 --name my-influxdb -v my-influxdb2:/var/lib/influxdb2 influxdb:2
docker run -d -p 3001:3000 --name my-grafana -v my-grafana-storage:/var/lib/grafana grafana/grafana:latest
```
The volumes still exist on disk, so the bucket, tokens, data source and dashboards come back as they were.

**A capture that was running when the server went down is lost from that point.** Its folder keeps what had already
reached the disk (the last few seconds may be missing), but `run_info.txt` will have no end block. Start a new
run; do not reuse the folder.

### 7.2 Common problems

| Symptom | Likely cause | What to do |
|---|---|---|
| `[run] ERROR: ... vc_qoe.env not found` | env file not created | Step 5.2, or use `--dry` |
| `VC_QOE_INFLUX_URL is missing or empty` / `URL without org= and bucket=` | URL not in double quotes | add the quotes (Step 5.2) |
| `A capture program already appears to be running` | someone else is capturing | ask them; do not kill it |
| `no release build found` | not built yet | `cd /home/netmon/retina && cargo build --release -p vc_capture` |
| `... already holds run_info.txt; refusing to overwrite` | reused run folder | new `-o` name, or leave `-o` out |
| `influx ... fail=` rising, `[WARN] ... InfluxDB write failed` | wrong token, bucket `vc_qoe` missing, or InfluxDB down | check the container is up and `curl --noproxy '*' http://10.238.80.90:8087/health` returns `"status":"pass"`; check the token has write on `vc_qoe` |
| Dashboard panels say "data source not found" | data source UID not replaced | Step 4.2 |
| Dashboard empty but data is in InfluxDB | dashboard still points at `combined_trial` | Step 4.2 (replace the bucket) |
| "Open session detail" gives "Dashboard not found" | session dashboard uid differs | in the Overview: Settings -> Variables -> `session_dash` = the session dashboard's uid |
| No `fps_downlink` for a client that has video | no camera stream counted for >= 1 s in the bin, or video never reached the mirror | look at `video_streams_active_downlink` in the Session dashboard; then `tools/csv_timeline_report.py` on a `--csv` run |
| `!! capture size limit reached` | the shared file limit is used up | expected at the limit; raise `--capture-max-mb` or write fewer files |
| `zoom_like_unlisted` > 0 in capture health | Zoom uses an address missing from `ip_lists/zoom.txt` | add the range (`docs/USAGE.md` section 9) |
| Build error `failed to load manifest ... core` | `vc_combined` is not directly under the Retina root | fix the three `retina-*` paths in `vc_capture/Cargo.toml` |

### 7.3 Old command to new command

| Old (Teams/Meet or Zoom program) | Now |
|---|---|
| `./runteameet.sh --dry` | `./run.sh --dry` |
| `./runteameet.sh` | `./run.sh` |
| `teams_qoe.env`, `zoom_qoe.env` | `vc_qoe.env` |
| `TEAMS_QOE_INFLUX_URL/TOKEN`, `ZOOM_QOE_INFLUX_URL/TOKEN`, `INFLUXDB_TOKEN` | `VC_QOE_INFLUX_URL` / `VC_QOE_INFLUX_TOKEN` |
| buckets `qoe`, `rtp_metrics` | bucket `vc_qoe` |
| `--csv-max-mb 500 --pcap-max-mb 2000` | `--capture-max-mb 2500` (one limit for all files) |
| `zoom_capture ... --no-dedup` | `--dedup off` |
| `zoom_capture ... --pcap-dir DIR` / `--packet-csv FILE` | `--pcap` / `--csv` (into the run folder) |
| measurements like `teams_session_qoe` / `up_fps` | `session_metrics` / `fps_uplink` (rename table: `docs/METRICS.md` section 8) |
