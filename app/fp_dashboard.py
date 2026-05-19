"""
BeeWAF Security Policy Dashboard — F5 BIG-IP ASM Style
=======================================================
Web UI + REST API mirroring F5 ASM management interface:
- Security Policy editor (enforcement mode, readiness)
- Attack Signatures manager (staging/enabled/disabled)
- Exception Builder (URL/param/header/cookie/IP scope)
- Violation Browser (with feedback: FP/Attack/Undecided)
- Blocking Settings (per-violation alarm/block/learn)
- Trusted & Disallowed IPs
- Policy Builder (learning suggestions)
- Policy Import/Export
"""

import json
import os
import subprocess
import sys
import time
from dataclasses import asdict
from typing import Optional

from fastapi import APIRouter, Request, Query, UploadFile, File
from fastapi.responses import HTMLResponse, JSONResponse

from waf import fp_manager
from waf import auto_allowlist
from waf import ml_engine
# v8.0: Route Registry for centralized FP management
from waf import route_registry

# Path where the collected dataset is persisted (mirrors BEEWAF_ML_DATASET_PATH in main.py)
_ML_DATASET_PATH = os.environ.get("BEEWAF_ML_DATASET_PATH", "data/ml_collected.jsonl")
_ML_ENGINE_PATH = os.environ.get("BEEWAF_ML_ENGINE_PATH", "models/ml_engine.pkl")

router = APIRouter(prefix="/fp-dashboard", tags=["fp-dashboard"])

DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>BeeWAF Security Policy Manager</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet">
<style>
/* ============================================================
   BeeWAF ASM Pro — Design System v2
   Glassmorphism + Bento + Linear/Cloudflare-inspired
   ============================================================ */
:root{
  /* Surface palette — deep navy with ambient blue */
  --bg:#080a12;
  --bg-soft:#0f121c;
  --bg-elev:rgba(22,26,38,.65);     /* glass surface */
  --bg-elev-strong:rgba(28,32,46,.85);
  --card:#161a26;
  --card-hover:#1c2032;
  --border:rgba(255,255,255,.06);
  --border-strong:rgba(255,255,255,.12);
  --border-glow:rgba(124,147,255,.18);

  /* Typography */
  --text:#eef0f7;
  --text-dim:#b3b8c9;
  --muted:#7b8195;

  /* Brand & semantic */
  --primary:#7c93ff;
  --primary-soft:rgba(124,147,255,.12);
  --primary-strong:#5670ff;
  --primary-glow:rgba(124,147,255,.45);
  --accent:#22d3ee;                 /* cyan */
  --accent-soft:rgba(34,211,238,.12);
  --danger:#ff5d6c;
  --danger-soft:rgba(255,93,108,.12);
  --success:#3ecf8e;
  --success-soft:rgba(62,207,142,.12);
  --warning:#f5a623;
  --warning-soft:rgba(245,166,35,.12);
  --info:#22d3ee;
  --info-soft:rgba(34,211,238,.12);
  --orange:#ff8a3d;
  --orange-soft:rgba(255,138,61,.12);

  /* Shadows — soft + glow */
  --shadow-xs:0 1px 2px rgba(0,0,0,.25);
  --shadow-sm:0 2px 4px rgba(0,0,0,.3);
  --shadow-md:0 6px 18px rgba(0,0,0,.32);
  --shadow-lg:0 16px 40px rgba(0,0,0,.45);
  --shadow-glow:0 0 0 1px var(--border-glow),0 8px 24px var(--primary-glow);

  /* Radii — 8pt grid */
  --r-xs:6px;--r-sm:8px;--r-md:12px;--r-lg:16px;--r-xl:20px;--r-2xl:28px;

  /* Spacing */
  --s-1:4px;--s-2:8px;--s-3:12px;--s-4:16px;--s-5:20px;--s-6:24px;--s-8:32px;--s-10:40px;

  /* Motion */
  --ease:cubic-bezier(.22,1,.36,1);
  --ease-spring:cubic-bezier(.34,1.56,.64,1);
}
*{margin:0;padding:0;box-sizing:border-box}
::selection{background:rgba(124,147,255,.3);color:#fff}

/* Custom scrollbar */
*::-webkit-scrollbar{width:10px;height:10px}
*::-webkit-scrollbar-track{background:transparent}
*::-webkit-scrollbar-thumb{background:rgba(255,255,255,.08);border-radius:10px;border:2px solid var(--bg);transition:background .2s}
*::-webkit-scrollbar-thumb:hover{background:rgba(124,147,255,.4)}

/* HTML / Body */
html{scroll-behavior:smooth}
body{
  font-family:'Inter','Segoe UI',-apple-system,BlinkMacSystemFont,sans-serif;
  background:var(--bg);
  color:var(--text);
  min-height:100vh;
  font-feature-settings:'cv02','cv03','cv04','cv11','ss01';
  -webkit-font-smoothing:antialiased;
  -moz-osx-font-smoothing:grayscale;
  text-rendering:optimizeLegibility;
  letter-spacing:-.005em;
  overflow-x:hidden;
}

/* Ambient background — soft mesh gradient layers */
body::before{
  content:'';position:fixed;inset:0;pointer-events:none;z-index:-2;
  background:
    radial-gradient(60% 50% at 15% 0%,rgba(124,147,255,.10) 0%,transparent 60%),
    radial-gradient(50% 40% at 85% 10%,rgba(34,211,238,.08) 0%,transparent 55%),
    radial-gradient(40% 30% at 50% 100%,rgba(62,207,142,.04) 0%,transparent 50%);
}
body::after{
  content:'';position:fixed;inset:0;pointer-events:none;z-index:-1;
  background-image:
    linear-gradient(rgba(255,255,255,.012) 1px,transparent 1px),
    linear-gradient(90deg,rgba(255,255,255,.012) 1px,transparent 1px);
  background-size:40px 40px;
  mask-image:radial-gradient(ellipse 80% 60% at 50% 0%,black 30%,transparent 75%);
  -webkit-mask-image:radial-gradient(ellipse 80% 60% at 50% 0%,black 30%,transparent 75%);
}

code,pre,.mono{font-family:'JetBrains Mono','Fira Code',Consolas,monospace;font-size:.92em}

/* ============================================================
   TOP NAVIGATION — glassmorphism + ambient glow
   ============================================================ */
.nav{
  background:rgba(11,13,22,.72);
  backdrop-filter:saturate(180%) blur(20px);
  -webkit-backdrop-filter:saturate(180%) blur(20px);
  border-bottom:1px solid var(--border);
  padding:14px 32px;
  display:flex;
  align-items:center;
  gap:6px;
  position:sticky;
  top:0;
  z-index:100;
  flex-wrap:wrap;
}
.nav::after{
  content:'';position:absolute;left:0;right:0;bottom:-1px;height:1px;
  background:linear-gradient(90deg,transparent,var(--border-glow),transparent);
}
.nav-brand{display:flex;align-items:center;gap:12px;margin-right:28px}
.nav-logo{
  width:32px;height:32px;
  display:flex;align-items:center;justify-content:center;
  background:linear-gradient(135deg,#7c93ff 0%,#22d3ee 100%);
  border-radius:9px;
  color:#fff;
  font-weight:800;
  font-size:14px;
  letter-spacing:-.02em;
  box-shadow:0 4px 16px rgba(124,147,255,.4),inset 0 1px 0 rgba(255,255,255,.2);
  position:relative;
  transition:transform .3s var(--ease-spring);
}
.nav-logo:hover{transform:rotate(-6deg) scale(1.08)}
.nav h1{font-size:14px;color:var(--text);font-weight:700;white-space:nowrap;letter-spacing:-.02em;line-height:1}
.nav h1 span{
  display:inline-block;margin-left:6px;padding:2px 7px;
  background:linear-gradient(135deg,rgba(124,147,255,.18),rgba(34,211,238,.14));
  border:1px solid rgba(124,147,255,.25);
  color:#9eb0ff;font-weight:600;font-size:9.5px;
  border-radius:6px;letter-spacing:.06em;text-transform:uppercase;
  vertical-align:middle;
}
.nav a{
  color:var(--text-dim);text-decoration:none;
  font-size:12.5px;font-weight:500;
  padding:8px 14px;border-radius:9px;
  white-space:nowrap;position:relative;
  transition:all .2s var(--ease);
}
.nav a:hover{color:var(--text);background:rgba(255,255,255,.04)}
.nav a.active{
  color:#fff;
  background:linear-gradient(180deg,rgba(124,147,255,.18),rgba(124,147,255,.08));
  box-shadow:inset 0 0 0 1px rgba(124,147,255,.25),0 4px 12px -2px rgba(124,147,255,.3);
}
.nav-spacer{flex:1}
.nav-info{
  font-size:11.5px;color:var(--text-dim);
  display:flex;align-items:center;gap:8px;
  padding:6px 12px;
  background:rgba(62,207,142,.08);
  border:1px solid rgba(62,207,142,.18);
  border-radius:999px;
  font-weight:500;
}
.status-dot{
  width:8px;height:8px;border-radius:50%;
  background:var(--success);
  box-shadow:0 0 0 3px rgba(62,207,142,.18),0 0 12px rgba(62,207,142,.6);
  animation:pulse 2s ease-in-out infinite;
}
@keyframes pulse{
  0%,100%{box-shadow:0 0 0 3px rgba(62,207,142,.18),0 0 12px rgba(62,207,142,.6)}
  50%{box-shadow:0 0 0 7px rgba(62,207,142,.04),0 0 18px rgba(62,207,142,.4)}
}

/* ============================================================
   LAYOUT
   ============================================================ */
.container{
  max-width:1480px;
  margin:0 auto;
  padding:32px 32px 64px;
  animation:fadeIn .35s var(--ease);
}
@keyframes fadeIn{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}
@keyframes slideUp{from{opacity:0;transform:translateY(16px)}to{opacity:1;transform:none}}
.tab-content.active{animation:slideUp .35s var(--ease)}

/* ============================================================
   BENTO STAT CARDS — glassmorphism + ambient hover
   ============================================================ */
.stats{
  display:grid;
  grid-template-columns:repeat(auto-fit,minmax(190px,1fr));
  gap:14px;
  margin-bottom:28px;
}
.stat-card{
  position:relative;
  padding:18px 20px;
  background:linear-gradient(180deg,var(--bg-elev),rgba(22,26,38,.4));
  backdrop-filter:blur(20px);
  -webkit-backdrop-filter:blur(20px);
  border:1px solid var(--border);
  border-radius:var(--r-lg);
  overflow:hidden;
  transition:all .35s var(--ease);
  cursor:default;
}
.stat-card::before{
  content:'';position:absolute;inset:0;
  background:radial-gradient(100% 80% at 50% 0%,rgba(124,147,255,.10),transparent 70%);
  opacity:0;transition:opacity .35s var(--ease);pointer-events:none;
}
.stat-card::after{
  content:'';position:absolute;top:0;left:0;right:0;height:1px;
  background:linear-gradient(90deg,transparent,var(--primary),transparent);
  opacity:0;transition:opacity .35s var(--ease);
}
.stat-card:hover{
  border-color:var(--border-strong);
  transform:translateY(-2px);
  box-shadow:var(--shadow-md);
}
.stat-card:hover::before,.stat-card:hover::after{opacity:1}
.stat-card .label{
  font-size:10px;color:var(--muted);
  text-transform:uppercase;letter-spacing:.1em;
  font-weight:700;margin-bottom:8px;
}
.stat-card .value{
  font-size:28px;font-weight:700;letter-spacing:-.025em;line-height:1;
  background:linear-gradient(180deg,var(--text) 60%,var(--text-dim));
  -webkit-background-clip:text;background-clip:text;color:transparent;
}
.stat-card .sub{
  font-size:11.5px;color:var(--text-dim);
  margin-top:6px;font-weight:500;
}

/* ============================================================
   CARDS / PANELS — glassmorphism
   ============================================================ */
.card{
  background:linear-gradient(180deg,var(--bg-elev),rgba(22,26,38,.45));
  backdrop-filter:blur(20px);
  -webkit-backdrop-filter:blur(20px);
  border:1px solid var(--border);
  border-radius:var(--r-lg);
  padding:22px;
  margin-bottom:20px;
  box-shadow:var(--shadow-sm),inset 0 1px 0 rgba(255,255,255,.025);
  transition:border-color .25s var(--ease);
}
.card:hover{border-color:var(--border-strong)}
.card h2{
  font-size:14px;font-weight:600;
  margin-bottom:16px;
  display:flex;align-items:center;gap:10px;
  letter-spacing:-.015em;color:var(--text);
}
.card h2::before{
  content:'';width:3px;height:14px;border-radius:2px;
  background:linear-gradient(180deg,var(--primary),var(--accent));
}
.card h2 .icon{
  display:inline-flex;width:20px;height:20px;
  align-items:center;justify-content:center;color:var(--primary);
}
.card .subtitle{font-size:12.5px;color:var(--text-dim);margin-bottom:16px;line-height:1.6}

/* ============================================================
   BADGES — pill with dot indicator + soft glow
   ============================================================ */
.badge{
  display:inline-flex;align-items:center;gap:5px;
  padding:3px 10px;border-radius:999px;
  font-size:10.5px;font-weight:600;
  letter-spacing:.02em;line-height:1.4;
  border:1px solid transparent;
}
.badge::before{
  content:'';width:5px;height:5px;border-radius:50%;
  background:currentColor;box-shadow:0 0 6px currentColor;
}
.badge-blocking{background:var(--danger-soft);color:var(--danger);border-color:rgba(255,93,108,.22)}
.badge-transparent{background:var(--warning-soft);color:var(--warning);border-color:rgba(245,166,35,.22)}
.badge-learning{background:var(--info-soft);color:var(--info);border-color:rgba(34,211,238,.22)}
.badge-enabled,.badge-approved,.badge-attack{background:var(--success-soft);color:var(--success);border-color:rgba(62,207,142,.22)}
.badge-staging{background:var(--info-soft);color:var(--info);border-color:rgba(34,211,238,.22)}
.badge-disabled,.badge-undecided{background:rgba(123,129,149,.12);color:var(--muted);border-color:rgba(123,129,149,.2)}
.badge-pending{background:var(--warning-soft);color:var(--warning);border-color:rgba(245,166,35,.22)}
.badge-rejected,.badge-fp{background:var(--danger-soft);color:var(--danger);border-color:rgba(255,93,108,.22)}
.badge-critical{background:var(--danger-soft);color:var(--danger);border-color:rgba(255,93,108,.22)}
.badge-high{background:var(--orange-soft);color:var(--orange);border-color:rgba(255,138,61,.22)}
.badge-medium{background:var(--warning-soft);color:var(--warning);border-color:rgba(245,166,35,.22)}
.badge-low{background:rgba(123,129,149,.12);color:var(--muted);border-color:rgba(123,129,149,.2)}

/* ============================================================
   TABLES — clean rows with subtle hover
   ============================================================ */
table{width:100%;border-collapse:separate;border-spacing:0;font-size:12.5px}
th{
  text-align:left;padding:13px 16px;
  color:var(--muted);font-weight:600;font-size:10.5px;
  text-transform:uppercase;letter-spacing:.08em;
  border-bottom:1px solid var(--border);
  background:rgba(11,13,22,.4);
  position:sticky;top:0;
}
th:first-child{border-top-left-radius:8px}
th:last-child{border-top-right-radius:8px}
td{
  padding:13px 16px;
  border-bottom:1px solid rgba(255,255,255,.04);
  color:var(--text);vertical-align:middle;
}
tbody tr{transition:background .15s var(--ease)}
tbody tr:hover td{background:rgba(124,147,255,.04)}
tbody tr:last-child td{border-bottom:none}

/* ============================================================
   BUTTONS — refined with subtle press feedback
   ============================================================ */
.btn{
  display:inline-flex;align-items:center;justify-content:center;gap:6px;
  padding:9px 15px;
  border-radius:9px;
  border:1px solid var(--border);
  background:var(--bg-elev);
  color:var(--text);
  cursor:pointer;
  font-size:12.5px;font-weight:500;font-family:inherit;
  letter-spacing:.01em;line-height:1;
  transition:all .2s var(--ease);
  min-height:36px;
  position:relative;overflow:hidden;
}
.btn:hover{
  border-color:var(--border-strong);
  background:var(--card-hover);
  transform:translateY(-1px);
  box-shadow:var(--shadow-sm);
}
.btn:active{transform:translateY(0);transition-duration:.08s}
.btn:focus-visible{
  outline:none;
  box-shadow:0 0 0 3px var(--primary-soft),0 0 0 1px var(--primary);
}
.btn-primary{
  background:linear-gradient(180deg,#8aa0ff,var(--primary));
  border-color:var(--primary-strong);
  color:#fff;
  box-shadow:0 1px 0 rgba(255,255,255,.15) inset,0 2px 8px rgba(124,147,255,.35);
  font-weight:600;
}
.btn-primary:hover{
  background:linear-gradient(180deg,var(--primary),var(--primary-strong));
  box-shadow:0 1px 0 rgba(255,255,255,.15) inset,0 8px 24px rgba(124,147,255,.5);
}
.btn-danger{
  border-color:rgba(255,93,108,.4);
  color:var(--danger);background:rgba(255,93,108,.06);
}
.btn-danger:hover{background:var(--danger-soft);border-color:var(--danger);color:#fff}
.btn-success{
  border-color:rgba(62,207,142,.4);
  color:var(--success);background:rgba(62,207,142,.06);
}
.btn-success:hover{background:var(--success-soft);border-color:var(--success);color:#fff}
.btn-sm{padding:5px 11px;font-size:11px;min-height:28px;border-radius:7px}
.actions{display:flex;gap:6px;flex-wrap:wrap}

/* ============================================================
   MODALS — backdrop blur + spring entrance
   ============================================================ */
.modal-overlay{
  display:none;position:fixed;inset:0;
  background:rgba(0,0,0,.6);
  backdrop-filter:blur(8px);
  -webkit-backdrop-filter:blur(8px);
  z-index:200;
  align-items:center;justify-content:center;
  animation:fadeIn .2s var(--ease);
}
.modal-overlay.show{display:flex}
.modal{
  background:linear-gradient(180deg,var(--bg-elev-strong),rgba(22,26,38,.95));
  backdrop-filter:blur(40px);
  border:1px solid var(--border-strong);
  border-radius:var(--r-xl);
  padding:28px;
  width:90%;max-width:580px;max-height:85vh;overflow-y:auto;
  box-shadow:var(--shadow-lg),0 0 0 1px var(--border-glow);
  animation:modalIn .3s var(--ease-spring);
}
@keyframes modalIn{
  from{opacity:0;transform:scale(.94) translateY(20px)}
  to{opacity:1;transform:none}
}
.modal h3{margin-bottom:20px;font-size:18px;font-weight:700;letter-spacing:-.02em}

/* ============================================================
   FORMS — refined inputs with focus ring
   ============================================================ */
.form-group{margin-bottom:18px}
.form-group label{
  display:block;font-size:12px;font-weight:600;
  color:var(--text-dim);margin-bottom:8px;
  letter-spacing:.02em;
}
.form-group input,.form-group select,.form-group textarea{
  width:100%;padding:11px 14px;
  background:var(--bg-soft);
  border:1px solid var(--border);
  border-radius:var(--r-sm);
  color:var(--text);
  font-size:13px;font-family:inherit;
  transition:all .2s var(--ease);
  min-height:40px;
}
.form-group input:hover,.form-group select:hover,.form-group textarea:hover{border-color:var(--border-strong)}
.form-group input:focus,.form-group select:focus,.form-group textarea:focus{
  outline:none;
  border-color:var(--primary);
  box-shadow:0 0 0 3px var(--primary-soft);
  background:var(--bg);
}
.form-group textarea{min-height:80px;resize:vertical;font-family:'JetBrains Mono',monospace;font-size:12px;line-height:1.6}
.form-group .hint{font-size:11.5px;color:var(--muted);margin-top:6px;line-height:1.5}

/* ============================================================
   TABS
   ============================================================ */
.tab-content{display:none}.tab-content.active{display:block}

/* ============================================================
   READINESS BAR — gradient fill with shimmer
   ============================================================ */
.readiness-bar{
  position:relative;
  height:12px;border-radius:6px;
  background:var(--bg-soft);
  overflow:hidden;margin-top:10px;
  box-shadow:inset 0 1px 2px rgba(0,0,0,.4);
}
.readiness-fill{
  height:100%;border-radius:6px;
  transition:width .8s var(--ease);
  background:linear-gradient(90deg,var(--primary),var(--accent),var(--success));
  background-size:200% 100%;
  animation:shimmer 3s linear infinite;
  box-shadow:0 0 18px rgba(124,147,255,.5);
}
@keyframes shimmer{0%{background-position:200% 0}100%{background-position:-200% 0}}

/* ============================================================
   TAGS (mono inline)
   ============================================================ */
.tag{
  display:inline-block;padding:3px 8px;
  border-radius:6px;font-size:10.5px;margin:1px;
  background:rgba(124,147,255,.08);
  color:var(--primary);
  font-weight:500;font-family:'JetBrains Mono',monospace;
  border:1px solid rgba(124,147,255,.15);
}

/* ============================================================
   EMPTY STATE
   ============================================================ */
.empty{text-align:center;padding:60px 24px;color:var(--muted);font-size:13.5px}
.empty::before{
  content:'∅';display:block;font-size:48px;font-weight:300;
  color:rgba(255,255,255,.06);margin-bottom:12px;
}

/* ============================================================
   CHARTS — gradient bars with glow hover
   ============================================================ */
.chart-container{
  height:140px;
  display:flex;align-items:flex-end;gap:4px;
  padding:8px 0;
}
.chart-bar{
  background:linear-gradient(180deg,var(--accent),var(--primary));
  border-radius:4px 4px 0 0;min-width:10px;
  transition:all .3s var(--ease);
  opacity:.7;cursor:pointer;
  position:relative;
}
.chart-bar:hover{
  opacity:1;
  filter:brightness(1.15);
  transform:scaleY(1.05);
  box-shadow:0 0 16px rgba(124,147,255,.4);
}
.chart-label{font-size:9.5px;color:var(--muted);text-align:center;margin-top:5px;font-family:'JetBrains Mono',monospace;font-weight:500}

/* ============================================================
   TOGGLE GROUP — segmented control
   ============================================================ */
.toggle{
  display:inline-flex;
  border:1px solid var(--border);
  border-radius:10px;
  overflow:hidden;
  background:var(--bg-soft);
  padding:3px;
  gap:2px;
}
.toggle button{
  padding:7px 16px;background:transparent;border:none;
  color:var(--text-dim);cursor:pointer;
  font-size:12px;font-weight:500;font-family:inherit;
  border-radius:7px;transition:all .2s var(--ease);
  min-height:32px;
}
.toggle button:hover{color:var(--text)}
.toggle button.active{
  background:linear-gradient(180deg,#8aa0ff,var(--primary));
  color:#fff;font-weight:600;
  box-shadow:0 1px 0 rgba(255,255,255,.15) inset,0 4px 12px rgba(124,147,255,.4);
}

/* ============================================================
   SEARCH — clean input with icon
   ============================================================ */
.search{
  padding:9px 14px 9px 38px;
  background:var(--bg-soft);
  border:1px solid var(--border);
  border-radius:9px;
  color:var(--text);
  font-size:12.5px;font-family:inherit;
  width:240px;transition:all .25s var(--ease);
  background-image:url("data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' width='14' height='14' fill='none' stroke='%237b8195' stroke-width='2.2' viewBox='0 0 24 24'><circle cx='11' cy='11' r='8'/><line x1='21' y1='21' x2='16.65' y2='16.65'/></svg>");
  background-repeat:no-repeat;background-position:13px center;
  min-height:36px;
}
.search:hover{border-color:var(--border-strong)}
.search:focus{
  outline:none;
  border-color:var(--primary);
  box-shadow:0 0 0 3px var(--primary-soft);
  width:300px;background:var(--bg);
}

/* ============================================================
   LOADING SPINNER
   ============================================================ */
@keyframes spin{to{transform:rotate(360deg)}}
.spinner{
  display:inline-block;width:14px;height:14px;
  border:2px solid var(--border);border-top-color:var(--primary);
  border-radius:50%;animation:spin .8s linear infinite;
}

/* ============================================================
   RESPONSIVE
   ============================================================ */
@media (max-width:1024px){
  .container{padding:24px 20px}
  .stats{grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px}
}
@media (max-width:768px){
  .nav{padding:12px 16px}
  .nav a{padding:7px 11px;font-size:12px}
  .container{padding:20px 16px}
  .stats{grid-template-columns:repeat(2,1fr)}
  .stat-card .value{font-size:22px}
  .card{padding:18px}
  th,td{padding:10px 12px;font-size:12px}
}
@media (prefers-reduced-motion:reduce){
  *,*::before,*::after{animation-duration:.01ms !important;transition-duration:.01ms !important}
}
</style>
</head>
<body>
<div class="nav">
<div class="nav-brand">
  <div class="nav-logo">B</div>
  <h1>BeeWAF<span>ASM</span></h1>
</div>
<a href="#policy" onclick="showTab('policy');return false" class="active" id="nav-policy">Policy</a>
<a href="#signatures" onclick="showTab('signatures');return false" id="nav-signatures">Signatures</a>
<a href="#exceptions" onclick="showTab('exceptions');return false" id="nav-exceptions">Exceptions</a>
<a href="#violations" onclick="showTab('violations');return false" id="nav-violations">Violations</a>
<a href="#blocking" onclick="showTab('blocking');return false" id="nav-blocking">Blocking</a>
<a href="#ips" onclick="showTab('ips');return false" id="nav-ips">IPs</a>
<a href="#learning" onclick="showTab('learning');return false" id="nav-learning">Learning</a>
<a href="#autotune" onclick="showTab('autotune');return false" id="nav-autotune">Auto-Tune</a>
<a href="#discover" onclick="showTab('discover');return false" id="nav-discover">Auto-Discover</a>
<a href="#export" onclick="showTab('export');return false" id="nav-export">Import/Export</a>
<a href="#mlengine" onclick="showTab('mlengine');return false" id="nav-mlengine">ML Engine</a>
<div class="nav-spacer"></div>
<div class="nav-info"><span class="status-dot"></span><span>Live</span></div>
</div>
<div class="container">
<div id="tab-policy" class="tab-content active">
<div class="stats" id="policy-stats"></div>
<div class="card"><h2>Enforcement Mode</h2><div id="enforcement-mode"></div></div>
<div class="card"><h2>Readiness Score</h2><div id="readiness"></div></div>
<div class="card"><h2>Hourly Violations</h2><div class="chart-container" id="hourly-chart"></div></div>
<div class="card"><h2>Top Violation Sources</h2><div id="top-reasons"></div></div>
</div>
<div id="tab-signatures" class="tab-content">
<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px">
<h2 style="margin:0;font-size:14px">Attack Signatures</h2>
<div style="display:flex;gap:8px;align-items:center">
<input class="search" id="sig-search" placeholder="Search signatures..." oninput="loadSignatures()">
<button class="btn" onclick="recomputeSigCounters()" title="Recalcule fp_count et tp_count depuis la liste des violations (source of truth). Utile si les compteurs ont dérivé.">↻ Recompute counters</button>
<button class="btn btn-primary" onclick="showModal('signature')">+ Staging Rule</button>
</div>
</div>
<div class="toggle" id="sig-filter"><button class="active" onclick="filterSigs('all',this)">All</button><button onclick="filterSigs('enabled',this)">Enabled</button><button onclick="filterSigs('staging',this)">Staging</button><button onclick="filterSigs('disabled',this)">Disabled</button></div>
<div class="card" style="margin-top:10px;padding:0"><table id="sig-table"><thead><tr><th>Signature</th><th>Category</th><th>Mode</th><th>Severity</th><th>Hits</th><th>FP Rate</th><th>Confidence</th><th>Actions</th></tr></thead><tbody></tbody></table></div>
</div>
<div id="tab-exceptions" class="tab-content">
<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px">
<h2 style="margin:0;font-size:14px">Policy Exceptions</h2>
<button class="btn btn-primary" onclick="showModal('exception')">+ New Exception</button>
</div>
<div class="card" style="padding:0"><table id="exc-table"><thead><tr><th>Name</th><th>Scope</th><th>Signatures</th><th>Status</th><th>Hits</th><th>Expires</th><th>Source</th><th>Actions</th></tr></thead><tbody></tbody></table></div>
</div>
<div id="tab-violations" class="tab-content">
<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px">
<h2 style="margin:0;font-size:14px">Violation Browser</h2>
<div class="toggle" id="vio-filter"><button class="active" onclick="filterVios('all',this)">All</button><button onclick="filterVios('fp',this)">FP</button><button onclick="filterVios('attack',this)">Attack</button><button onclick="filterVios('undecided',this)">Undecided</button></div>
</div>
<div class="card" style="padding:0"><table id="vio-table"><thead><tr><th>Time</th><th>IP</th><th>Method</th><th>URL</th><th>Reason</th><th>Type</th><th>Severity</th><th>Feedback</th><th>Actions</th></tr></thead><tbody></tbody></table></div>
</div>
<div id="tab-blocking" class="tab-content">
<div class="card"><h2>Blocking Settings (Per-Violation Type)</h2><p style="font-size:11px;color:var(--muted);margin-bottom:12px">Configure alarm/block/learn for each violation type — mirrors F5 ASM blocking settings</p><table id="blocking-table"><thead><tr><th>Violation Type</th><th>Alarm</th><th>Block</th><th>Learn</th></tr></thead><tbody></tbody></table></div>
</div>
<div id="tab-ips" class="tab-content">
<div style="display:flex;gap:20px">
<div style="flex:1"><div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px"><h2 style="margin:0;font-size:14px">Trusted IPs</h2><button class="btn btn-sm btn-primary" onclick="showModal('trusted_ip')">+ Add</button></div><div class="card" style="padding:0"><table id="trusted-table"><thead><tr><th>IP</th><th>Description</th><th>Added By</th><th>Status</th><th>Actions</th></tr></thead><tbody></tbody></table></div></div>
<div style="flex:1"><div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px"><h2 style="margin:0;font-size:14px">Disallowed IPs</h2><button class="btn btn-sm btn-danger" onclick="showModal('disallowed_ip')">+ Add</button></div><div class="card" style="padding:0"><table id="disallowed-table"><thead><tr><th>IP</th><th>Description</th><th>Added By</th><th>Status</th><th>Actions</th></tr></thead><tbody></tbody></table></div></div>
</div>
</div>
<div id="tab-learning" class="tab-content">
<div class="card"><h2>Policy Builder — Learning Suggestions</h2><p style="font-size:11px;color:var(--muted);margin-bottom:12px">Auto-discovered patterns from live traffic. Accept to create exceptions — mirrors F5 ASM Policy Builder</p><table id="learning-table"><thead><tr><th>Entity</th><th>Type</th><th>Hits</th><th>Stable</th><th>Confidence</th><th>Suggestion</th><th>Actions</th></tr></thead><tbody></tbody></table></div>
</div>
<div id="tab-autotune" class="tab-content">
<div class="card"><h2>Auto-Tuning Configuration</h2><div id="autotune-config"></div></div>
<div class="card"><h2>Threshold Overrides</h2><table id="threshold-table"><thead><tr><th>Signature</th><th>Threshold</th><th>Actions</th></tr></thead><tbody></tbody></table></div>
<div class="card"><h2>Adjustment History</h2><table id="tuning-history-table"><thead><tr><th>Time</th><th>Signature</th><th>Old</th><th>New</th><th>Trigger</th></tr></thead><tbody></tbody></table></div>
</div>
<div id="tab-discover" class="tab-content">
<div class="card"><h2>Route Auto-Discovery — Zero-Code FP Elimination</h2>
<p style="font-size:11px;color:var(--muted);margin-bottom:12px">
Auto-detects all configured projects (Java Spring Boot + Angular), scrapes their routes, and creates FP exceptions automatically. No code changes needed.</p>
<div style="display:flex;gap:8px;margin-bottom:12px;flex-wrap:wrap">
<button class="btn btn-primary" onclick="scrapeRoutes()">1. Scrape Routes</button>
<button class="btn btn-success" onclick="populateFP()">2. Populate FP Exceptions</button>
<button class="btn" style="background:var(--success);border-color:var(--success);color:#fff" onclick="scrapeAndApply()">One-Click (Scrape + Apply)</button>
</div>
<div id="disc-status" style="font-size:11px;color:var(--muted);margin-bottom:8px;white-space:pre-line"></div></div>
<div class="card"><h2>Scraped Routes by Project</h2><div id="project-routes" style="font-size:11px"></div></div>
<div class="card"><h2>FP Exceptions (Auto-Generated)</h2><table id="disc-table"><thead><tr><th>Project</th><th>Type</th><th>Routes</th><th>Prefixes</th><th>Categories Ignored</th></tr></thead><tbody></tbody></table></div>
</div>
<div id="tab-export" class="tab-content">
<div class="card"><h2>Policy Import / Export</h2><div style="display:flex;gap:10px;margin-bottom:12px"><button class="btn btn-primary" onclick="exportPolicy()">Export Current Policy</button><label class="btn" style="cursor:pointer">Import Policy <input type="file" accept=".json" style="display:none" onchange="importPolicy(event)"></label></div><textarea id="policy-json" style="width:100%;min-height:300px;background:var(--bg);border:1px solid var(--border);border-radius:4px;color:var(--text);font-size:11px;font-family:monospace" readonly></textarea></div>
<div class="card"><h2>Version History</h2><table id="versions-table"><thead><tr><th>Version</th><th>Time</th><th>Description</th></tr></thead><tbody></tbody></table></div>
</div>

<!-- ═══════════════════ ML ENGINE TAB ═══════════════════ -->
<div id="tab-mlengine" class="tab-content">
<div class="stats" id="ml-stats-cards"></div>

<div style="display:grid;grid-template-columns:1fr 1fr;gap:12px">

<!-- Left column: Lifecycle + Training -->
<div>
<div class="card">
<h2>Lifecycle Mode</h2>
<div id="ml-lifecycle-display" style="margin-bottom:12px"></div>
<div style="display:flex;gap:8px">
  <button class="btn" id="btn-obs" onclick="mlSetMode('observation')">Observation</button>
  <button class="btn" id="btn-active" onclick="mlSetMode('active')">Active (Blocking)</button>
</div>
<div style="margin-top:10px;font-size:11px;color:var(--muted)">
  <b>Observation</b>: ML runs but never blocks. Collects labeled traffic for training.<br>
  <b>Active</b>: ML blocks requests with attack score above threshold.
</div>
</div>

<div class="card">
<h2>Training</h2>
<div id="ml-train-status" style="font-size:12px;color:var(--muted);margin-bottom:10px">—</div>
<div style="display:flex;gap:8px;flex-wrap:wrap">
  <button class="btn btn-primary" onclick="mlTrain()">Train on Collected Data</button>
  <button class="btn" onclick="mlTrainCsic()">Train on CSIC Benchmark</button>
</div>
<div style="margin-top:8px;font-size:10px;color:var(--muted)">
  CSIC = academic benchmark dataset. Collected = your real production traffic.
</div>
</div>

<div class="card">
<h2>Configuration</h2>
<div class="form-group">
  <label>Attack Threshold (0.0 – 1.0)</label>
  <input type="number" id="ml-threshold" min="0.1" max="0.99" step="0.01" value="0.70" style="width:120px">
  <div class="hint">Higher = fewer FPs but may miss attacks. Default: 0.70</div>
</div>
<div class="form-group">
  <label>Model Weights (RF / GB)</label>
  <div style="display:flex;gap:6px">
    <input type="number" id="ml-w-rf" placeholder="RF 0.45" min="0" max="1" step="0.05" value="0.45" style="width:90px">
    <input type="number" id="ml-w-gb" placeholder="GB 0.55" min="0" max="1" step="0.05" value="0.55" style="width:90px">
  </div>
  <div class="hint">Weights must sum to 1.0</div>
</div>
<button class="btn btn-primary" onclick="mlSaveConfig()">Save Config</button>
</div>
</div>

<!-- Right column: Dataset + Model metrics -->
<div>
<div class="card">
<h2>Collected Dataset</h2>
<div id="ml-dataset-display" style="margin-bottom:10px"></div>
<div style="display:flex;gap:8px;flex-wrap:wrap">
  <button class="btn" onclick="mlSaveDataset()">Save to Disk</button>
  <button class="btn" onclick="mlReloadDataset()">Reload from Disk</button>
  <button class="btn btn-danger" onclick="mlClearDataset()">Clear Dataset</button>
</div>
<div style="margin-top:8px;font-size:10px;color:var(--muted)">
  Normal samples are auto-collected from clean traffic (5% sampling).<br>
  Labeled samples are added when you give feedback on violations.
</div>
</div>

<div class="card">
<h2>Model Performance</h2>
<div id="ml-model-metrics" style="font-size:12px"></div>
</div>

<div class="card">
<h2>Live Prediction Test</h2>
<div class="form-group">
  <label>URL to test</label>
  <input type="text" id="ml-test-url" placeholder="/api/users?id=1 OR 1=1--" style="width:100%">
</div>
<div class="form-group">
  <label>Body (optional)</label>
  <textarea id="ml-test-body" style="height:40px"></textarea>
</div>
<button class="btn" onclick="mlTest()">Run Prediction</button>
<div id="ml-test-result" style="margin-top:10px;font-size:12px;font-family:monospace"></div>
</div>
</div>

</div><!-- /grid -->
</div><!-- /tab-mlengine -->

</div><!-- /container -->
<div class="modal-overlay" id="modal-overlay" onclick="if(event.target===this)closeModal()">
<div class="modal" id="modal-content"></div>
</div>
<script>
const API='/fp-dashboard/api';
let _sigFilter='all',_vioFilter='all';
function esc(s){return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;')}
const VALID_TABS=['policy','signatures','exceptions','violations','blocking','ips','learning','autotune','discover','export','mlengine'];
function showTab(t,push=true){if(!VALID_TABS.includes(t))t='policy';document.querySelectorAll('.tab-content').forEach(e=>e.classList.remove('active'));document.querySelectorAll('.nav a').forEach(e=>e.classList.remove('active'));const tc=document.getElementById('tab-'+t);const nv=document.getElementById('nav-'+t);if(tc)tc.classList.add('active');if(nv)nv.classList.add('active');if(push&&location.hash!=='#'+t){history.replaceState(null,'','#'+t)}loadTab(t)}
window.addEventListener('hashchange',()=>{const h=location.hash.replace('#','');showTab(h||'policy',false)});
async function api(p,method,body){const headers={'X-FP-API-Key':window.BEEWAF_FP_API_KEY||''};if(method)headers['Content-Type']='application/json';const o={method:method||'GET',headers,body:body?JSON.stringify(body):undefined};const r=await fetch(API+p,o);if(r.status===401||r.status===403){if(confirm('Auth failed ('+r.status+'). Reset API key and reload?')){window.beewafResetKey()}return{}}return r.json()}
function fmtTime(ts){if(!ts)return'-';const d=new Date(ts*1000);return d.toLocaleTimeString('en-GB',{hour:'2-digit',minute:'2-digit'})+' '+d.toLocaleDateString('en-GB',{day:'2-digit',month:'short'})}
function fmtDur(s){if(!s||s<=0)return'-';if(s<60)return Math.round(s)+'s';if(s<3600)return Math.round(s/60)+'m';if(s<86400)return Math.round(s/3600)+'h';return Math.round(s/86400)+'d'}
function sevBadge(s){const m={critical:'badge-critical',high:'badge-high',medium:'badge-medium',low:'badge-low'};return'<span class="badge '+(m[s]||'')+'">'+s+'</span>'}
function modeBadge(m){const map={enabled:'badge-enabled',staging:'badge-staging',disabled:'badge-disabled'};return'<span class="badge '+(map[m]||'')+'">'+m+'</span>'}
function fbBadge(f){const m={false_positive:'badge-fp','false_positive':'badge-fp',confirmed_attack:'badge-attack',undecided:'badge-undecided'};return'<span class="badge '+(m[f]||'')+'">'+f.replace('_',' ')+'</span>'}
function fpBadge(rate){if(rate===0)return'<span class="badge badge-enabled">0%</span>';if(rate<0.05)return'<span class="badge badge-enabled">'+(rate*100).toFixed(1)+'%</span>';if(rate<0.2)return'<span class="badge badge-medium">'+(rate*100).toFixed(1)+'%</span>';return'<span class="badge badge-fp">'+(rate*100).toFixed(1)+'%</span>'}
function statusBadge(s){const m={pending:'badge-pending',approved:'badge-approved',rejected:'badge-rejected'};return'<span class="badge '+(m[s]||'')+'">'+s+'</span>'}
function filterSigs(f,btn){_sigFilter=f;document.querySelectorAll('#sig-filter button').forEach(b=>b.classList.remove('active'));btn.classList.add('active');loadSignatures()}
function filterVios(f,btn){_vioFilter=f;document.querySelectorAll('#vio-filter button').forEach(b=>b.classList.remove('active'));btn.classList.add('active');loadViolations()}

async function loadPolicy(){
const d=await api('/violation-stats');const p=d.policy||{};
const modeClass={blocking:'badge-blocking',transparent:'badge-transparent',learning:'badge-learning'};
document.getElementById('policy-stats').innerHTML=`
<div class="stat-card"><div class="label">Enforcement Mode</div><div class="value"><span class="badge ${modeClass[p.enforcement_mode]||''}">${p.enforcement_mode}</span></div></div>
<div class="stat-card"><div class="label">Total Violations</div><div class="value">${d.total_violations}</div><div class="sub">${d.violations_last_hour}/h &middot; ${d.violations_last_24h}/24h</div></div>
<div class="stat-card"><div class="label">False Positives</div><div class="value">${d.false_positives}</div><div class="sub">${(d.overall_fp_rate*100).toFixed(1)}% FP rate</div></div>
<div class="stat-card"><div class="label">Active Signatures</div><div class="value">${p.active_signatures||0}</div><div class="sub">${p.staging_signatures||0} staging &middot; ${p.disabled_signatures||0} disabled</div></div>
<div class="stat-card"><div class="label">Exceptions</div><div class="value">${p.active_exceptions||0}</div><div class="sub">${p.pending_exceptions||0} pending</div></div>
<div class="stat-card"><div class="label">Trusted IPs</div><div class="value">${p.trusted_ip_count||0}</div></div>
<div class="stat-card"><div class="label">ML Engine</div><div class="value" style="font-size:14px;color:${(d.ml_engine||{}).lifecycle_mode==='active'?'var(--danger)':'var(--info)'}">${(d.ml_engine||{}).lifecycle_mode==='active'?'🔴 ACTIVE':'👁 Observation'}</div><div class="sub">${(d.ml_engine||{}).is_trained?'Model trained':'Not trained'}</div></div>`;
const readiness=p.enforcement_readiness||0;const color=readiness>80?'var(--success)':readiness>50?'var(--warning)':'var(--danger)';
document.getElementById('readiness').innerHTML=`<div class="readiness-bar"><div class="readiness-fill" style="width:${readiness}%;background:${color}"></div></div><p style="font-size:12px;margin-top:6px">${readiness.toFixed(1)}% ready for blocking mode</p>`;
document.getElementById('enforcement-mode').innerHTML=`<div class="toggle" style="margin-bottom:8px">
<button class="${p.enforcement_mode==='blocking'?'active':''}" onclick="setMode('blocking')">Blocking</button>
<button class="${p.enforcement_mode==='transparent'?'active':''}" onclick="setMode('transparent')">Transparent</button>
<button class="${p.enforcement_mode==='learning'?'active':''}" onclick="setMode('learning')">Learning</button>
</div><p style="font-size:10px;color:var(--muted)">Blocking=active enforcement | Transparent=log only | Learning=discover only</p>`;
const hc=document.getElementById('hourly-chart');const hd=d.hourly_distribution||{};let hhtml='';const maxH=Math.max(...Object.values(hd),1);
for(const[h,c]of Object.entries(hd)){hhtml+=`<div style="flex:1;display:flex;flex-direction:column;align-items:center"><div class="chart-bar" style="height:${c/maxH*100}%" title="${c}"></div><div class="chart-label">${h}</div></div>`}
hc.innerHTML=hhtml||'<div class="empty">No data</div>';
const tr=document.getElementById('top-reasons');let thtml='<table><thead><tr><th>Reason</th><th>Hits</th></tr></thead><tbody>';
for(const r of d.top_reasons||[]){thtml+=`<tr><td><span class="tag">${esc(r.reason)}</span></td><td>${r.hits}</td></tr>`}
thtml+='</tbody></table>';tr.innerHTML=thtml}

async function setMode(m){await api('/policy/mode','PUT',{mode:m});loadPolicy()}

async function loadSignatures(){
const d=await api('/signatures?limit=100&mode='+(_sigFilter==='all'?'':_sigFilter));
const q=(document.getElementById('sig-search')||{}).value||'';
let h='';
for(const s of d){if(q&&!s.signature_id.includes(q)&&!s.name.includes(q))continue;
h+=`<tr><td><span class="tag">${esc(s.signature_id)}</span> ${esc(s.name)}</td><td>${esc(s.category)||'-'}</td><td>${modeBadge(s.mode)}</td><td>${sevBadge(s.severity)}</td><td>${s.hit_count}</td><td>${fpBadge(s.fp_rate)}</td><td>${((s.true_positive_count||0)+(s.false_positive_count||0))===0?'<span style="color:var(--muted)">—</span>':(s.confidence*100).toFixed(0)+'%'}</td><td class="actions">
${s.mode==='staging'?`<button class="btn btn-sm btn-success" onclick="setSigMode('${esc(s.signature_id)}','enabled')">Enable</button>`:''}
${s.mode==='enabled'?`<button class="btn btn-sm" onclick="setSigMode('${esc(s.signature_id)}','staging')">Stage</button><button class="btn btn-sm btn-danger" onclick="setSigMode('${esc(s.signature_id)}','disabled')">Disable</button>`:''}
${s.mode==='disabled'?`<button class="btn btn-sm btn-success" onclick="setSigMode('${esc(s.signature_id)}','enabled')">Enable</button>`:''}
</td></tr>`}
document.querySelector('#sig-table tbody').innerHTML=h||'<tr><td colspan="8" class="empty">No signatures</td></tr>'}

async function setSigMode(id,mode){await api('/signatures/'+id+'/mode','PUT',{mode});loadSignatures()}
async function recomputeSigCounters(){
  if(!confirm('Recalcule false_positive_count et true_positive_count pour TOUTES les signatures depuis la liste des violations.\n\nUtilisez ce bouton si vous voyez des chiffres incohérents (fp_count > hits par exemple).\n\nContinuer ?'))return;
  const r=await api('/signatures/recompute-counters','POST',{});
  if(r&&r.ok){alert('✅ Recompute terminé\n'+r.signatures_fixed+' signature(s) corrigée(s)');loadSignatures()}
  else{alert('❌ Recompute failed: '+(r.error||'unknown'))}
}

async function loadExceptions(){
const d=await api('/exceptions');
let h='';
for(const e of d){const scope=esc(e.scope_type)+': '+esc(e.scope_value)+(e.scope_method?' ['+esc(e.scope_method)+']':'');
h+=`<tr><td>${esc(e.name)}</td><td><span class="tag">${scope}</span></td><td>${e.signature_filter&&e.signature_filter.length?e.signature_filter.map(s=>'<span class="tag">'+esc(s)+'</span>').join(' '):'All'}</td><td>${statusBadge(e.status)}</td><td>${e.hit_count}</td><td>${e.expires_in?fmtDur(e.expires_in):(e.expires_at?'Expired':'Never')}</td><td>${e.source==='policy_builder'?'<span class="badge badge-staging">Auto</span>':'Manual'}</td><td class="actions">
${e.status==='pending'?`<button class="btn btn-sm btn-success" onclick="approveExc('${e.exception_id}')">Approve</button><button class="btn btn-sm btn-danger" onclick="rejectExc('${e.exception_id}')">Reject</button>`:''}
<button class="btn btn-sm btn-danger" onclick="deleteExc('${e.exception_id}')">Delete</button></td></tr>`}
document.querySelector('#exc-table tbody').innerHTML=h||'<tr><td colspan="8" class="empty">No exceptions</td></tr>'}

async function approveExc(id){await api('/exceptions/'+id+'/approve','POST');loadExceptions()}
async function rejectExc(id){await api('/exceptions/'+id+'/reject','POST');loadExceptions()}
async function deleteExc(id){if(!confirm('Delete?'))return;await api('/exceptions/'+id,'DELETE');loadExceptions()}

async function loadViolations(){
// Map UI shortcuts to API feedback values
const FB_MAP={fp:'false_positive',attack:'confirmed_attack',undecided:'undecided'};
const fb=_vioFilter==='all'?'':(FB_MAP[_vioFilter]||_vioFilter);
const d=await api('/violations?limit=500'+(fb?'&feedback='+fb:''));
let h='';
for(const v of d){const act=v.feedback==='undecided'?
`<button class="btn btn-sm btn-danger" onclick="markFP('${v.violation_id}')">FP</button><button class="btn btn-sm btn-success" onclick="markAttack('${v.violation_id}')">Attack</button>`:
fbBadge(v.feedback);
h+=`<tr><td>${fmtTime(v.timestamp)}</td><td>${esc(v.client_ip)}</td><td>${esc(v.method)}</td><td style="max-width:180px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(v.url)}</td><td><span class="tag">${esc(v.reason)}</span></td><td>${esc(v.violation_type)}</td><td>${sevBadge(v.severity)}</td><td>${act}</td></tr>`}
document.querySelector('#vio-table tbody').innerHTML=h||'<tr><td colspan="9" class="empty">No violations</td></tr>'}

async function markFP(id){await api('/violations/'+id+'/feedback','POST',{feedback:'false_positive',feedback_by:'dashboard'});loadViolations()}
async function markAttack(id){await api('/violations/'+id+'/feedback','POST',{feedback:'confirmed_attack',feedback_by:'dashboard'});loadViolations()}

async function loadBlocking(){
const d=await api('/blocking-settings');
let h='';
for(const b of d){h+=`<tr><td>${b.violation_type}</td>
<td><input type="checkbox" ${b.alarm?'checked':''} onchange="setBlocking('${b.violation_type}','alarm',this.checked)"></td>
<td><input type="checkbox" ${b.block?'checked':''} onchange="setBlocking('${b.violation_type}','block',this.checked)"></td>
<td><input type="checkbox" ${b.learn?'checked':''} onchange="setBlocking('${b.violation_type}','learn',this.checked)"></td></tr>`}
document.querySelector('#blocking-table tbody').innerHTML=h}

async function setBlocking(vt,field,val){const d={};d[field]=val;await api('/blocking-settings/'+vt,'PUT',d)}

async function loadIPs(){
const trusted=await api('/trusted-ips');const disallowed=await api('/disallowed-ips');
let th='';for(const t of trusted){th+=`<tr><td>${esc(t.ip_address)}</td><td>${esc(t.description)||'-'}</td><td>${esc(t.added_by)}</td><td>${t.is_active?'<span class="badge badge-enabled">Active</span>':'<span class="badge badge-disabled">Expired</span>'}</td><td><button class="btn btn-sm btn-danger" onclick="removeTrusted('${esc(t.ip_address)}')">Remove</button></td></tr>`}
document.querySelector('#trusted-table tbody').innerHTML=th||'<tr><td colspan="5" class="empty">No trusted IPs</td></tr>';
let dh='';for(const d of disallowed){dh+=`<tr><td>${esc(d.ip_address)}</td><td>${esc(d.description)||'-'}</td><td>${esc(d.added_by)}</td><td>${d.is_active?'<span class="badge badge-fp">Blocked</span>':'<span class="badge badge-disabled">Expired</span>'}</td><td><button class="btn btn-sm btn-danger" onclick="removeDisallowed('${esc(d.ip_address)}')">Remove</button></td></tr>`}
document.querySelector('#disallowed-table tbody').innerHTML=dh||'<tr><td colspan="5" class="empty">No disallowed IPs</td></tr>'}

async function removeTrusted(ip){await api('/trusted-ips/'+ip,'DELETE');loadIPs()}
async function removeDisallowed(ip){await api('/disallowed-ips/'+ip,'DELETE');loadIPs()}

async function loadLearning(){
const d=await api('/learning-suggestions');
let h='';
for(const s of d){h+=`<tr><td>${esc(s.entity_value)}</td><td>${esc(s.entity_type)}</td><td>${s.hit_count}</td><td>${s.is_stable?'<span class="badge badge-enabled">Yes</span>':'<span class="badge badge-staging">No</span>'}</td><td>${(s.confidence*100).toFixed(0)}%</td><td>${esc(s.suggestion_type)}</td><td><button class="btn btn-sm btn-success" onclick="acceptLearning('${esc(s.entity_type)}:${esc(s.entity_value)}')">Accept</button></td></tr>`}
document.querySelector('#learning-table tbody').innerHTML=h||'<tr><td colspan="7" class="empty">No learning suggestions yet</td></tr>'}

async function acceptLearning(key){await api('/learning-suggestions/'+encodeURIComponent(key)+'/accept','POST');loadLearning()}

async function loadAutoTune(){
const d=await api('/auto-tune');const c=d.config;
document.getElementById('autotune-config').innerHTML=`<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:10px">
<div class="form-group"><label>Enabled</label><select id="at-enabled"><option value="true" ${c.enabled?'selected':''}>Yes</option><option value="false" ${!c.enabled?'selected':''}>No</option></select></div>
<div class="form-group"><label>Target FP Rate</label><input type="number" id="at-target" value="${c.target_fp_rate}" step="0.01" min="0" max="0.5"></div>
<div class="form-group"><label>Min Samples</label><input type="number" id="at-min-samples" value="${c.min_samples}" min="10"></div>
<div class="form-group"><label>Cooldown (hours)</label><input type="number" id="at-cooldown" value="${c.adjustment_cooldown_hours}" min="1"></div>
</div><button class="btn btn-primary" style="margin-top:10px" onclick="saveAutoTune()">Save</button>`;
let th='';for(const[r,t]of Object.entries(d.threshold_overrides||{})){th+=`<tr><td><span class="tag">${esc(r)}</span></td><td>${t.toFixed(3)}</td><td><button class="btn btn-sm btn-danger" onclick="removeThreshold('${esc(r)}')">Remove</button></td></tr>`}
document.querySelector('#threshold-table tbody').innerHTML=th||'<tr><td colspan="3" class="empty">No overrides</td></tr>';
let hh='';for(const a of(d.history||[])){hh+=`<tr><td>${fmtTime(a.timestamp)}</td><td><span class="tag">${esc(a.reason)}</span></td><td>${a.old_value.toFixed(3)}</td><td>${a.new_value.toFixed(3)}</td><td style="max-width:250px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(a.trigger)}</td></tr>`}
document.querySelector('#tuning-history-table tbody').innerHTML=hh||'<tr><td colspan="5" class="empty">No adjustments</td></tr>'}

async function saveAutoTune(){const d={enabled:document.getElementById('at-enabled').value==='true',target_fp_rate:parseFloat(document.getElementById('at-target').value),min_samples:parseInt(document.getElementById('at-min-samples').value),adjustment_cooldown_hours:parseInt(document.getElementById('at-cooldown').value)};await api('/auto-tune/config','PUT',d);loadAutoTune()}
async function removeThreshold(r){await api('/auto-tune/threshold/'+r,'DELETE');loadAutoTune()}

async function exportPolicy(){const d=await api('/policy/export');document.getElementById('policy-json').value=JSON.stringify(d,null,2);loadVersions()}
async function importPolicy(ev){const f=ev.target.files[0];if(!f)return;const txt=await f.text();const data=JSON.parse(txt);await api('/policy/import','POST',data);alert('Policy imported');loadAll()}
async function loadVersions(){const d=await api('/policy/versions');let h='';for(const v of d){h+=`<tr><td>${v.version}</td><td>${fmtTime(v.timestamp)}</td><td>${v.description}</td></tr>`}document.querySelector('#versions-table tbody').innerHTML=h||'<tr><td colspan="3" class="empty">No versions</td></tr>'}

function showModal(type){const m=document.getElementById('modal-content');
if(type==='exception'){m.innerHTML=`<h3>New Exception</h3>
<div class="form-group"><label>Name</label><input id="exc-name" placeholder="e.g. Allow Kairos dates"></div>
<div class="form-group"><label>Scope Type</label><select id="exc-scope"><option value="url">URL (exact)</option><option value="url_wildcard">URL Wildcard</option><option value="parameter">Parameter</option><option value="header">Header</option><option value="cookie">Cookie</option><option value="ip">IP Address</option><option value="method">HTTP Method</option><option value="global">Global</option></select></div>
<div class="form-group"><label>Scope Value</label><input id="exc-value" placeholder="e.g. /api/chantiers or 10.0.0.1"><div class="hint">For URL Wildcard use * e.g. /api/QuarentineMP/*</div></div>
<div class="form-group"><label>HTTP Method Filter (optional)</label><select id="exc-method"><option value="">Any</option><option value="GET">GET</option><option value="POST">POST</option><option value="PUT">PUT</option><option value="DELETE">DELETE</option></select></div>
<div class="form-group"><label>Signature Filter (comma-separated, required)</label><input id="exc-sigs" placeholder="e.g. regex-business_logic,regex-idor_access"><div class="hint">Specify which signatures this exception bypasses. Empty = no bypass.</div></div>
<div class="form-group"><label>Expires in (hours, 0=never)</label><input id="exc-expires" type="number" value="0" min="0"></div>
<div class="form-group"><label>Description</label><textarea id="exc-desc"></textarea></div>
<div class="form-group"><label><input type="checkbox" id="exc-auto" checked> Auto-approve</label></div>
<button class="btn btn-primary" onclick="createException()">Create</button> <button class="btn" onclick="closeModal()">Cancel</button>`}
else if(type==='signature'){m.innerHTML=`<h3>Add Staging Rule</h3>
<div class="form-group"><label>Signature ID (rule reason)</label><input id="sig-id" placeholder="e.g. regex-cve_2025_v5"></div>
<div class="form-group"><label>Staging Duration (days)</label><input id="sig-days" type="number" value="7" min="1" max="90"></div>
<button class="btn btn-primary" onclick="addStagingSig()">Add Staging</button> <button class="btn" onclick="closeModal()">Cancel</button>`}
else if(type==='trusted_ip'){m.innerHTML=`<h3>Add Trusted IP</h3>
<div class="form-group"><label>IP Address</label><input id="tip-ip" placeholder="10.0.0.1"></div>
<div class="form-group"><label>Description</label><input id="tip-desc" placeholder="Internal scanner"></div>
<button class="btn btn-primary" onclick="addTrustedIP()">Add</button> <button class="btn" onclick="closeModal()">Cancel</button>`}
else if(type==='disallowed_ip'){m.innerHTML=`<h3>Add Disallowed IP</h3>
<div class="form-group"><label>IP Address</label><input id="dip-ip" placeholder="192.168.1.100"></div>
<div class="form-group"><label>Description</label><input id="dip-desc"></div>
<button class="btn btn-danger" onclick="addDisallowedIP()">Block</button> <button class="btn" onclick="closeModal()">Cancel</button>`}
document.getElementById('modal-overlay').classList.add('show')}
function closeModal(){document.getElementById('modal-overlay').classList.remove('show')}

async function createException(){const sigs=document.getElementById('exc-sigs').value.split(',').map(s=>s.trim()).filter(Boolean);
const d={name:document.getElementById('exc-name').value,scope_type:document.getElementById('exc-scope').value,scope_value:document.getElementById('exc-value').value,scope_method:document.getElementById('exc-method').value,signature_filter:sigs,description:document.getElementById('exc-desc').value,auto_approve:document.getElementById('exc-auto').checked};
const exp=parseInt(document.getElementById('exc-expires').value);if(exp>0)d.expires_at=Date.now()/1000+exp*3600;
await api('/exceptions','POST',d);closeModal();loadExceptions()}

async function addStagingSig(){const d={signature_id:document.getElementById('sig-id').value,staging_duration_days:parseInt(document.getElementById('sig-days').value)};
await api('/signatures/staging','POST',d);closeModal();loadSignatures()}

async function addTrustedIP(){await api('/trusted-ips','POST',{ip:document.getElementById('tip-ip').value,description:document.getElementById('tip-desc').value});closeModal();loadIPs()}

 async function addDisallowedIP(){await api('/disallowed-ips','POST',{ip:document.getElementById('dip-ip').value,description:document.getElementById('dip-desc').value});closeModal();loadIPs()}

async function loadDiscover(){
try{
  const stats=await api('/route-registry/stats');
  const projDiv=document.getElementById('project-routes');
  if(projDiv){
    let ph='';for(const[k,v]of Object.entries(stats.by_project||{})){
      ph+=`<span class="tag">${k}</span> ${v} routes  `;
    }
    projDiv.innerHTML=ph||'<span style="color:var(--muted)">No projects discovered yet.</span>';
  }
  const fp=await api('/route-registry/fp-exceptions');
  let h='';for(const e of fp.exceptions||[]){
    h+=`<tr><td><span class="tag">${e.project}</span></td><td>${e.type}</td><td>${e.route_count}</td><td>${(e.prefixes||[]).length}</td><td>${(e.categories_to_ignore||[]).map(c=>'<span class="tag">'+c+'</span>').join(' ')}</td></tr>`;
  }
  document.querySelector('#disc-table tbody').innerHTML=h||'<tr><td colspan="5" class="empty">No FP exceptions yet. Click "Scrape & Apply" to start.</td></tr>';
}catch(e){}}

async function scrapeRoutes(){
  document.getElementById('disc-status').innerHTML='Scraping routes from backend projects...';
  try{
    const d=await api('/route-registry/scrape','POST');
    let msg=`✅ Scraped! ${d.stats?.total_routes||0} routes across ${Object.keys(d.stats?.by_project||{}).length} projects.\n`;
    msg+=Object.entries(d.stats?.by_project||{}).map(([k,v])=>`  • ${k}: ${v} routes`).join('\n');
    document.getElementById('disc-status').innerHTML=msg.replace(/\n/g,'<br>');
    loadDiscover();
  }catch(e){document.getElementById('disc-status').innerHTML='❌ Error: '+e.message;}
}

async function populateFP(){
  document.getElementById('disc-status').innerHTML='⏳ Creating FP exceptions...';
  try{
    const d=await api('/route-registry/populate-fp','POST');
    let msg=`✅ Created FP exceptions! ${d.stats?.fp_exceptions||0} exceptions for ${d.stats?.total_routes||0} routes.\n`;
    msg+=Object.entries(d.stats?.by_project||{}).map(([k,v])=>`  • ${k}: ${v} routes`).join('\n');
    document.getElementById('disc-status').innerHTML=msg.replace(/\n/g,'<br>');
    loadDiscover();
  }catch(e){document.getElementById('disc-status').innerHTML='❌ Error: '+e.message;}
}

async function scrapeAndApply(){
  document.getElementById('disc-status').innerHTML='⏳ Running full pipeline: Scrape → Reload → Populate FP...';
  try{
    const d=await api('/route-registry/scrape-and-apply','POST');
    if(!d.ok){document.getElementById('disc-status').innerHTML='❌ Failed: '+JSON.stringify(d);return;}
    let msg=`✅ One-Click Auto-Discovery Complete!\n\n`;
    d.steps.forEach(s=>{msg+=s.ok?`  ✅ ${s.step}\n`:`  ❌ ${s.step}: ${s.error}\n`;});
    msg+=`\n📊 Stats:\n`;
    msg+=`  Routes: ${d.stats?.total_routes||0}\n`;
    msg+=`  Projects: ${Object.keys(d.stats?.by_project||{}).length}\n`;
    msg+=`  FP Exceptions: ${d.stats?.fp_exceptions||0}\n`;
    msg+=Object.entries(d.stats?.by_project||{}).map(([k,v])=>`  • ${k}: ${v} routes`).join('\n');
    document.getElementById('disc-status').innerHTML=msg.replace(/\n/g,'<br>');
    loadDiscover();
  }catch(e){document.getElementById('disc-status').innerHTML='❌ Error: '+e.message;}
}

 function loadTab(t){const loaders={policy:loadPolicy,signatures:loadSignatures,exceptions:loadExceptions,violations:loadViolations,blocking:loadBlocking,ips:loadIPs,learning:loadLearning,autotune:loadAutoTune,discover:loadDiscover,export:loadVersions,mlengine:loadMlEngine};if(loaders[t])loaders[t]()}
 function loadAll(){['policy','signatures','exceptions','violations','blocking','ips','learning','autotune','discover','export','mlengine'].forEach(t=>loadTab(t))}
document.addEventListener('DOMContentLoaded',()=>{const h=location.hash.replace('#','');if(h&&VALID_TABS.includes(h)){showTab(h,false)}else{loadPolicy()}setInterval(()=>{const a=document.querySelector('.tab-content.active');if(a)loadTab(a.id.replace('tab-',''))},30000)});

// ═══════════════════ ML ENGINE TAB JS ═══════════════════
async function loadMlEngine(){
  const d=await api('/ml/status');
  if(!d||d.error)return;

  // Stats cards
  const lc=d.lifecycle_mode||'observation';
  const trained=d.is_trained;
  const ds=d.dataset||{};
  document.getElementById('ml-stats-cards').innerHTML=`
    <div class="stat-card"><div class="label">Lifecycle Mode</div>
      <div class="value" style="font-size:16px;color:${lc==='active'?'var(--danger)':'var(--info)'}">
        ${lc==='active'?'🔴 ACTIVE':'👁 OBSERVATION'}</div>
      <div class="sub">${trained?'Model trained':'No model — collect data first'}</div></div>
    <div class="stat-card"><div class="label">Dataset Size</div>
      <div class="value">${(ds.total||0).toLocaleString()}</div>
      <div class="sub">${(ds.normal||0).toLocaleString()} normal · ${(ds.attack||0).toLocaleString()} attack</div></div>
    <div class="stat-card"><div class="label">Attack Ratio</div>
      <div class="value">${((ds.attack_ratio||0)*100).toFixed(1)}%</div>
      <div class="sub">in collected dataset</div></div>
    <div class="stat-card"><div class="label">Last Trained</div>
      <div class="value" style="font-size:14px">${d.last_trained_at?fmtTime(d.last_trained_at):'Never'}</div>
      <div class="sub">Attack threshold: ${d.attack_threshold||0.70}</div></div>
  `;

  // Lifecycle display
  document.getElementById('ml-lifecycle-display').innerHTML=`
    <span class="badge badge-${lc==='active'?'blocking':'staging'}">${lc.toUpperCase()}</span>
    <span style="font-size:11px;color:var(--muted);margin-left:8px">
      ${lc==='active'?'ML is blocking requests above threshold':'ML runs silently — no blocking'}</span>
  `;
  document.getElementById('btn-obs').className='btn'+(lc==='observation'?' btn-primary':'');
  document.getElementById('btn-active').className='btn'+(lc==='active'?' btn-danger':'');

  // Dataset display
  const oldestStr=ds.oldest_ts?fmtTime(ds.oldest_ts):'—';
  const newestStr=ds.newest_ts?fmtTime(ds.newest_ts):'—';
  document.getElementById('ml-dataset-display').innerHTML=`
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;font-size:12px">
      <div><b>${(ds.total||0).toLocaleString()}</b> total samples</div>
      <div><b>${(ds.normal||0).toLocaleString()}</b> normal (label 0)</div>
      <div><b>${(ds.attack||0).toLocaleString()}</b> attack (label 1)</div>
      <div><b>${((ds.attack_ratio||0)*100).toFixed(1)}%</b> attack ratio</div>
      <div style="color:var(--muted)">From: ${oldestStr}</div>
      <div style="color:var(--muted)">To: ${newestStr}</div>
    </div>
  `;

  // Model metrics
  const ts=d.training_stats||{};
  const ens=ts.models?.ensemble;
  if(ens){
    document.getElementById('ml-model-metrics').innerHTML=`
      <div style="display:grid;grid-template-columns:repeat(4,1fr);gap:8px;margin-bottom:12px">
        <div><div style="color:var(--muted);font-size:10px">ACCURACY</div><b>${(ens.accuracy*100).toFixed(1)}%</b></div>
        <div><div style="color:var(--muted);font-size:10px">PRECISION</div><b>${(ens.precision*100).toFixed(1)}%</b></div>
        <div><div style="color:var(--muted);font-size:10px">RECALL</div><b>${(ens.recall*100).toFixed(1)}%</b></div>
        <div><div style="color:var(--muted);font-size:10px">F1</div><b>${(ens.f1*100).toFixed(1)}%</b></div>
      </div>
      <div style="font-size:11px;color:var(--muted)">
        Samples: ${ts.samples_total||0} total · ${ts.samples_train||0} train · ${ts.samples_test||0} test
      </div>
    `;
  } else {
    document.getElementById('ml-model-metrics').innerHTML='<div style="color:var(--muted)">No training stats yet — train the model first.</div>';
  }

  // Config
  if(d.attack_threshold)document.getElementById('ml-threshold').value=d.attack_threshold;
  if(d.weights){document.getElementById('ml-w-rf').value=d.weights.random_forest||0.45;document.getElementById('ml-w-gb').value=d.weights.gradient_boosting||0.55}
}

async function mlSetMode(mode){
  const r=await api('/ml/mode','PUT',{mode});
  if(r&&r.ok){alert('Mode changed to: '+mode);loadMlEngine();}
}

async function mlTrain(){
  const btn=event.target;btn.disabled=true;btn.textContent='Training…';
  document.getElementById('ml-train-status').textContent='Training in progress… (may take 30–120s)';
  try{
    const r=await fetch(API+'/ml/train',{method:'POST',headers:{'X-FP-API-Key':window.BEEWAF_FP_API_KEY||'','Content-Type':'application/json'},body:'{}' });
    const d=await r.json();
    if(d.ok){
      const ens=d.models?.ensemble;
      document.getElementById('ml-train-status').innerHTML=
        ens?`✅ Training complete — Accuracy: ${(ens.accuracy*100).toFixed(1)}%  F1: ${(ens.f1*100).toFixed(1)}%  Samples: ${d.samples_total}`:
        '✅ Training complete';
      loadMlEngine();
    } else {
      document.getElementById('ml-train-status').innerHTML='❌ '+d.error;
    }
  }catch(e){document.getElementById('ml-train-status').innerHTML='❌ Error: '+e.message;}
  btn.disabled=false;btn.textContent='Train on Collected Data';
}

async function mlTrainCsic(){
  if(!confirm('Train on CSIC benchmark dataset? This overwrites the current model.'))return;
  const btn=event.target;btn.disabled=true;btn.textContent='Training…';
  document.getElementById('ml-train-status').textContent='Training on CSIC data… (may take 60–180s)';
  try{
    const r=await fetch(API+'/ml/train-csic',{method:'POST',headers:{'X-FP-API-Key':window.BEEWAF_FP_API_KEY||'','Content-Type':'application/json'},body:'{}'});
    const d=await r.json();
    if(d.ok){
      const ens=d.models?.ensemble;
      document.getElementById('ml-train-status').innerHTML=
        ens?`✅ CSIC training complete — Accuracy: ${(ens.accuracy*100).toFixed(1)}%  F1: ${(ens.f1*100).toFixed(1)}%`:
        '✅ CSIC training complete';
      loadMlEngine();
    } else {
      document.getElementById('ml-train-status').innerHTML='❌ '+JSON.stringify(d);
    }
  }catch(e){document.getElementById('ml-train-status').innerHTML='❌ Error: '+e.message;}
  btn.disabled=false;btn.textContent='Train on CSIC Benchmark';
}

async function mlSaveDataset(){
  const r=await api('/ml/dataset/save','POST',{});
  if(r&&r.ok)alert('Dataset saved to disk ('+r.samples+' samples)');
}

async function mlClearDataset(){
  if(!confirm('Clear all collected samples from RAM?\n\nThe disk file is NOT deleted — you can restore via "Reload from Disk".'))return;
  const r=await api('/ml/dataset/clear','DELETE');
  if(r&&r.ok){alert('Cleared '+r.removed+' samples from RAM\n(Disk file preserved, use "Reload from Disk" to restore)');loadMlEngine();}
}

async function mlReloadDataset(){
  const r=await api('/ml/dataset/reload','POST',{});
  if(r&&r.ok){alert('Dataset reloaded from disk\n'+r.total+' samples ('+r.normal+' normal, '+r.attack+' attack)');loadMlEngine();}
  else{alert('Reload failed: '+(r.error||'unknown error'));}
}

async function mlSaveConfig(){
  const threshold=parseFloat(document.getElementById('ml-threshold').value);
  const rf=parseFloat(document.getElementById('ml-w-rf').value);
  const gb=parseFloat(document.getElementById('ml-w-gb').value);
  if(isNaN(threshold)||threshold<0.1||threshold>0.99){alert('Threshold must be between 0.1 and 0.99');return;}
  if(Math.abs(rf+gb-1.0)>0.01){alert('RF + GB weights must sum to 1.0');return;}
  const r=await api('/ml/config','PUT',{attack_threshold:threshold,weights:{random_forest:rf,gradient_boosting:gb}});
  if(r&&r.ok){alert('Configuration saved');loadMlEngine();}
}

async function mlTest(){
  const url=document.getElementById('ml-test-url').value;
  const body=document.getElementById('ml-test-body').value;
  if(!url){alert('Enter a URL to test');return;}
  const r=await api('/ml/predict','POST',{url,body});
  if(!r)return;
  const color=r.is_attack?'var(--danger)':r.attack_score>0.4?'var(--warning)':'var(--success)';
  document.getElementById('ml-test-result').innerHTML=`
    <div style="color:${color};font-size:14px;font-weight:700">${r.is_attack?'⚠ ATTACK DETECTED':'✅ NORMAL'}</div>
    <div>Score: <b>${(r.attack_score*100).toFixed(1)}%</b>  |  Type: <b>${r.attack_type||'—'}</b></div>
    <div style="color:var(--muted);margin-top:4px">
      RF: ${((r.model_scores?.random_forest||0)*100).toFixed(1)}%
      GB: ${((r.model_scores?.gradient_boosting||0)*100).toFixed(1)}%
    </div>
  `;
}
</script>
<!-- v8.10: API key from sessionStorage or URL param. Redirect to login if missing. -->
<script>
(function(){
  // Try URL param first (set by login page), then sessionStorage
  var params = new URLSearchParams(window.location.search);
  var k = params.get('fp_api_key') || sessionStorage.getItem('beewaf_fp_api_key');
  if(k){
    sessionStorage.setItem('beewaf_fp_api_key', k);
    // Clean URL (remove key from address bar)
    if(params.has('fp_api_key')){
      params.delete('fp_api_key');
      var clean = window.location.pathname + (params.toString()?'?'+params.toString():'');
      window.history.replaceState({}, '', clean);
    }
  }
  if(!k){
    // No key at all — redirect to login
    window.location.href='/fp-dashboard/';
    return;
  }
  window.BEEWAF_FP_API_KEY = k;
  window.beewafResetKey = function(){ sessionStorage.removeItem('beewaf_fp_api_key'); window.location.href='/fp-dashboard/'; };
})();
</script>
</body>
</html>"""


# ── Login page shown when accessing /fp-dashboard/ without valid API key ──
_LOGIN_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>BeeWAF — Login</title>
<style>
:root{--bg:#0f1117;--card:#1a1d27;--border:#2a2d3a;--text:#e1e4ed;--muted:#8b8fa3;--primary:#6c8cff;--danger:#ff6b6b}
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;background:var(--bg);color:var(--text);min-height:100vh;display:flex;align-items:center;justify-content:center}
.login-card{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:32px;width:380px;text-align:center}
.login-card h1{font-size:22px;color:var(--primary);margin-bottom:4px}
.login-card p{font-size:12px;color:var(--muted);margin-bottom:20px}
.login-card input{width:100%;padding:10px 14px;background:var(--bg);border:1px solid var(--border);border-radius:6px;color:var(--text);font-size:13px;margin-bottom:12px}
.login-card input:focus{outline:none;border-color:var(--primary)}
.login-card button{width:100%;padding:10px;background:var(--primary);border:none;border-radius:6px;color:#fff;font-size:13px;font-weight:600;cursor:pointer}
.login-card button:hover{opacity:.9}
.error{color:var(--danger);font-size:11px;margin-top:8px;display:none}
</style>
</head>
<body>
<div class="login-card">
  <h1>BeeWAF ASM</h1>
  <p>Security Policy Manager — enter your API key to continue</p>
  <form onsubmit="return doLogin(event)">
    <input type="password" id="key" placeholder="API Key (X-FP-API-Key)" autofocus>
    <button type="submit">Sign In</button>
  </form>
  <div class="error" id="err">Invalid API key. Please try again.</div>
</div>
<script>
async function doLogin(e){
  e.preventDefault();
  var k=document.getElementById('key').value.trim();
  if(!k)return false;
  var r=await fetch('/fp-dashboard/api/policy',{headers:{'X-FP-API-Key':k}});
  if(r.ok){
    sessionStorage.setItem('beewaf_fp_api_key',k);
    window.location.href='/fp-dashboard/?fp_api_key='+encodeURIComponent(k);
  } else {
    document.getElementById('err').style.display='block';
  }
  return false;
}
</script>
</body>
</html>"""


# ============================================================================
# REST API ENDPOINTS
# ============================================================================

# FIX CRITIQUE v8.1: API Key authentication for all write/delete endpoints
# The FP Dashboard allows modifying security policy (exceptions, trusted IPs,
# blocking settings, etc.) — must be protected from unauthorized access.
import os
import secrets
from fastapi import Depends, HTTPException
from fastapi.security import APIKeyHeader, APIKeyQuery

_FP_API_KEY = os.environ.get("BEEWAF_API_KEY", "changeme-default-key-not-secure")
_fp_api_key_header = APIKeyHeader(name="X-FP-API-Key", auto_error=False)
_fp_api_key_query = APIKeyQuery(name="fp_api_key", auto_error=False)


async def verify_fp_api_key(
    header_key: str = Depends(_fp_api_key_header),
    query_key: str = Depends(_fp_api_key_query),
) -> str:
    """Verify API key for FP Dashboard write operations.
    Accepts key via X-FP-API-Key header or ?fp_api_key= query param.
    """
    api_key = header_key or query_key
    if not api_key:
        raise HTTPException(status_code=401, detail="Missing FP API Key")
    if not secrets.compare_digest(api_key, _FP_API_KEY):
        raise HTTPException(status_code=403, detail="Invalid FP API Key")
    return api_key


# ALL endpoints require auth — dashboard page included (v8.10 security fix).
# The HTML page now requires a valid API key via query param or header.
# Without it, a login form is shown instead of the full dashboard.


@router.get("/", response_class=HTMLResponse)
async def dashboard_page(
    fp_api_key: Optional[str] = None,
    header_key: str = Depends(_fp_api_key_header),
):
    """Serve dashboard HTML only if authenticated via header or ?fp_api_key= query."""
    api_key = header_key or fp_api_key
    if api_key and secrets.compare_digest(api_key, _FP_API_KEY):
        return DASHBOARD_HTML
    # Not authenticated → show minimal login page
    return _LOGIN_HTML


# --- Policy ---


@router.get("/api/policy")
async def api_get_policy(_api_key: str = Depends(verify_fp_api_key)):
    mgr = fp_manager.get_manager()
    with mgr._lock:
        return mgr.get_policy_summary()


@router.put("/api/policy/mode")
async def api_set_policy_mode(request: Request, _api_key: str = Depends(verify_fp_api_key)):
    data = await request.json()
    mode = data.get("mode", "blocking")
    return fp_manager.get_manager().set_enforcement_mode(mode)


@router.get("/api/violation-stats")
async def api_violation_stats(_api_key: str = Depends(verify_fp_api_key)):
    stats = fp_manager.get_manager().get_violation_stats()
    # Augment with ML engine status so Policy tab shows ML info
    try:
        engine = ml_engine.get_engine()
        stats["ml_engine"] = {
            "lifecycle_mode": engine.lifecycle_mode,
            "is_trained": engine.is_trained,
            "last_trained_at": engine.last_trained_at,
            "attack_threshold": engine.attack_threshold,
        }
    except Exception:
        stats["ml_engine"] = {"lifecycle_mode": "unavailable", "is_trained": False}
    return stats


# --- Signatures ---


@router.get("/api/signatures")
async def api_list_signatures(
    mode: Optional[str] = None, category: Optional[str] = None, limit: int = 100,
    _api_key: str = Depends(verify_fp_api_key),
):
    return fp_manager.get_manager().list_signatures(
        mode=mode, category=category, limit=limit
    )


@router.post("/api/signatures/staging")
async def api_add_staging_signature(request: Request, _api_key: str = Depends(verify_fp_api_key)):
    data = await request.json()
    sig = fp_manager.get_manager().register_signature(
        signature_id=data.get("signature_id", ""),
        name=data.get("signature_id", ""),
        mode=fp_manager.SIGNATURE_STAGING,
        staging_duration_days=data.get("staging_duration_days", 7),
    )
    return {"ok": True, "signature_id": sig.signature_id}


@router.put("/api/signatures/{signature_id}/mode")
async def api_set_signature_mode(signature_id: str, request: Request, _api_key: str = Depends(verify_fp_api_key)):
    data = await request.json()
    sig = fp_manager.get_manager().set_signature_mode(
        signature_id, data.get("mode", "enabled")
    )
    if not sig:
        return JSONResponse(status_code=404, content={"error": "not found"})
    return {"ok": True, "mode": sig.mode}


@router.post("/api/signatures/recompute-counters")
async def api_recompute_signature_counters(_api_key: str = Depends(verify_fp_api_key)):
    """Recompute false_positive_count and true_positive_count for ALL signatures
    based on the actual violations list (source of truth). Use this to fix
    drift caused by historical bugs (e.g. fp_count > hit_count).
    """
    mgr = fp_manager.get_manager()
    fixed = []
    with mgr._lock:
        # Build per-signature counts from violations
        from collections import defaultdict
        fp_counts = defaultdict(int)
        tp_counts = defaultdict(int)
        for v in mgr.violations:
            if v.feedback == "false_positive":
                fp_counts[v.reason] += 1
            elif v.feedback == "confirmed_attack":
                tp_counts[v.reason] += 1
        # Apply to signatures
        for sig_id, sig in mgr.policy.signatures.items():
            old_fp = sig.false_positive_count
            old_tp = sig.true_positive_count
            new_fp = fp_counts.get(sig_id, 0)
            new_tp = tp_counts.get(sig_id, 0)
            if old_fp != new_fp or old_tp != new_tp:
                sig.false_positive_count = new_fp
                sig.true_positive_count = new_tp
                fixed.append({
                    "signature_id": sig_id,
                    "old_fp": old_fp, "new_fp": new_fp,
                    "old_tp": old_tp, "new_tp": new_tp,
                    "hit_count": sig.hit_count,
                })
        mgr.policy.updated_at = time.time()
        mgr._schedule_save()
    return {"ok": True, "signatures_fixed": len(fixed), "details": fixed}


# --- Exceptions ---


@router.get("/api/exceptions")
async def api_list_exceptions(
    status: Optional[str] = None, scope_type: Optional[str] = None,
    _api_key: str = Depends(verify_fp_api_key),
):
    return fp_manager.get_manager().list_exceptions(
        status=status, scope_type=scope_type
    )


@router.post("/api/exceptions")
async def api_create_exception(request: Request, _api_key: str = Depends(verify_fp_api_key)):
    data = await request.json()
    exc = fp_manager.get_manager().create_exception(
        name=data.get("name", ""),
        scope_type=data.get("scope_type", "url"),
        scope_value=data.get("scope_value", ""),
        scope_method=data.get("scope_method", ""),
        signature_filter=data.get("signature_filter", []),
        violation_type_filter=data.get("violation_type_filter", []),
        description=data.get("description", ""),
        expires_at=data.get("expires_at"),
        auto_approve=data.get("auto_approve", False),
        source=data.get("source", "manual"),
    )
    return {"ok": True, "exception_id": exc.exception_id}


@router.post("/api/exceptions/{exc_id}/approve")
async def api_approve_exception(exc_id: str, _api_key: str = Depends(verify_fp_api_key)):
    exc = fp_manager.get_manager().approve_exception(exc_id)
    if not exc:
        return JSONResponse(status_code=404, content={"error": "not found"})
    return {"ok": True}


@router.post("/api/exceptions/{exc_id}/reject")
async def api_reject_exception(exc_id: str, _api_key: str = Depends(verify_fp_api_key)):
    exc = fp_manager.get_manager().reject_exception(exc_id)
    if not exc:
        return JSONResponse(status_code=404, content={"error": "not found"})
    return {"ok": True}


@router.delete("/api/exceptions/{exc_id}")
async def api_delete_exception(exc_id: str, _api_key: str = Depends(verify_fp_api_key)):
    ok = fp_manager.get_manager().delete_exception(exc_id)
    if not ok:
        return JSONResponse(status_code=404, content={"error": "not found"})
    return {"ok": True}


# --- Violations ---


@router.get("/api/violations")
async def api_list_violations(
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    reason: Optional[str] = None,
    violation_type: Optional[str] = None,
    feedback: Optional[str] = None,
    _api_key: str = Depends(verify_fp_api_key),
):
    return fp_manager.get_manager().list_violations(
        limit=limit,
        offset=offset,
        reason=reason,
        violation_type=violation_type,
        feedback=feedback,
    )


def _record_feedback_metric(feedback: str, reason: str) -> None:
    """v8.2: Increment Prometheus FP/Attack counters."""
    try:
        from app import main as _m
        if feedback == fp_manager.FEEDBACK_FP:
            _m.FP_TOTAL.labels(reason=reason or "unknown").inc()
        elif feedback == fp_manager.FEEDBACK_ATTACK:
            _m.ATTACK_CONFIRMED_TOTAL.labels(reason=reason or "unknown").inc()
    except Exception:
        pass


@router.post("/api/violations/{vio_id}/feedback")
async def api_violation_feedback(vio_id: str, request: Request, _api_key: str = Depends(verify_fp_api_key)):
    data = await request.json()
    feedback = data.get("feedback", "undecided")
    v = fp_manager.get_manager().submit_feedback(
        violation_id=vio_id,
        feedback=feedback,
        feedback_by=data.get("feedback_by", "dashboard"),
        notes=data.get("notes", ""),
    )
    if not v:
        return JSONResponse(status_code=404, content={"error": "not found"})
    _record_feedback_metric(feedback, v.reason)

    # Collect labeled ML sample from user feedback
    if feedback in ("false_positive", "confirmed_attack"):
        label = 0 if feedback == "false_positive" else 1
        try:
            ml_engine.collect_sample(
                v.url or "", v.body_preview or "",
                v.request_headers or {}, v.method or "GET",
                label=label, reason=v.reason,
            )
        except Exception:
            pass

    return {"ok": True}


@router.post("/api/feedback")
async def api_submit_feedback_by_reason(request: Request, _api_key: str = Depends(verify_fp_api_key)):
    data = await request.json()
    feedback = data.get("feedback", data.get("feedback_type", "false_positive"))
    reason = data.get("reason", "")
    result = fp_manager.get_manager().submit_feedback_by_reason(
        reason=reason,
        client_ip=data.get("client_ip", ""),
        method=data.get("method", ""),
        path=data.get("path", ""),
        feedback=feedback,
        feedback_by=data.get("feedback_by", "dashboard"),
        notes=data.get("notes", ""),
    )
    _record_feedback_metric(feedback, reason)

    # Bulk label: collect samples for all matching violations
    if feedback in ("false_positive", "confirmed_attack"):
        label = 0 if feedback == "false_positive" else 1
        try:
            mgr = fp_manager.get_manager()
            path_filter = data.get("path", "")
            for v in mgr.list_violations(reason=reason if reason else None):
                if path_filter and v.url and path_filter not in v.url:
                    continue
                ml_engine.collect_sample(
                    v.url or "", v.body_preview or "",
                    v.request_headers or {}, v.method or "GET",
                    label=label, reason=v.reason,
                )
        except Exception:
            pass

    return {"ok": True, "result": result}


# --- Blocking Settings ---


@router.get("/api/blocking-settings")
async def api_get_blocking_settings(_api_key: str = Depends(verify_fp_api_key)):
    return fp_manager.get_manager().get_blocking_settings()


@router.put("/api/blocking-settings/{violation_type}")
async def api_set_blocking_setting(violation_type: str, request: Request, _api_key: str = Depends(verify_fp_api_key)):
    data = await request.json()
    return fp_manager.get_manager().set_blocking_setting(
        violation_type=violation_type,
        alarm=data.get("alarm", True),
        block=data.get("block", True),
        learn=data.get("learn", False),
    )


# --- Trusted / Disallowed IPs ---


@router.get("/api/trusted-ips")
async def api_list_trusted_ips(_api_key: str = Depends(verify_fp_api_key)):
    return fp_manager.get_manager().list_trusted_ips()


@router.post("/api/trusted-ips")
async def api_add_trusted_ip(request: Request, _api_key: str = Depends(verify_fp_api_key)):
    data = await request.json()
    ip = data.get("ip", "") or data.get("ip_address", "")
    if not ip:
        return JSONResponse(status_code=400, content={"error": "ip required"})
    tip = fp_manager.get_manager().add_trusted_ip(
        ip=ip,
        description=data.get("description", ""),
    )
    return {"ok": True, "ip": tip.ip_address}


@router.delete("/api/trusted-ips/{ip:path}")
async def api_remove_trusted_ip(ip: str, _api_key: str = Depends(verify_fp_api_key)):
    ok = fp_manager.get_manager().remove_trusted_ip(ip)
    if not ok:
        return JSONResponse(status_code=404, content={"error": "not found"})
    return {"ok": True}


@router.post("/api/unblock-ip")
async def api_unblock_ip(request: Request, _api_key: str = Depends(verify_fp_api_key)):
    """v8.13: Manually unblock an IP from the in-memory DDoS auto-blocklist."""
    from app.main import ip_blocklist
    data = await request.json()
    ip = data.get("ip", "").strip()
    if not ip:
        return JSONResponse(status_code=400, content={"error": "ip required"})
    ip_blocklist.unblock_ip(ip)
    return {"ok": True, "ip": ip, "message": "IP unblocked from DDoS auto-blocklist"}


@router.get("/api/disallowed-ips")
async def api_list_disallowed_ips(_api_key: str = Depends(verify_fp_api_key)):
    return fp_manager.get_manager().list_disallowed_ips()


@router.post("/api/disallowed-ips")
async def api_add_disallowed_ip(request: Request, _api_key: str = Depends(verify_fp_api_key)):
    data = await request.json()
    dip = fp_manager.get_manager().add_disallowed_ip(
        ip=data.get("ip", ""),
        description=data.get("description", ""),
    )
    return {"ok": True, "ip": dip.ip_address}


@router.delete("/api/disallowed-ips/{ip:path}")
async def api_remove_disallowed_ip(ip: str, _api_key: str = Depends(verify_fp_api_key)):
    with fp_manager.get_manager()._lock:
        if ip in fp_manager.get_manager().policy.disallowed_ips:
            del fp_manager.get_manager().policy.disallowed_ips[ip]
            fp_manager.get_manager()._schedule_save()
            return {"ok": True}
    return JSONResponse(status_code=404, content={"error": "not found"})


# --- Learning ---


@router.get("/api/learning-suggestions")
async def api_learning_suggestions(_api_key: str = Depends(verify_fp_api_key)):
    return fp_manager.get_manager().get_learning_suggestions()


@router.post("/api/learning-suggestions/{entity_key:path}/accept")
async def api_accept_suggestion(entity_key: str, _api_key: str = Depends(verify_fp_api_key)):
    result = fp_manager.get_manager().accept_learning_suggestion(entity_key)
    if not result:
        return JSONResponse(status_code=404, content={"error": "not found"})
    return result


# --- Auto-Tuning ---


@router.get("/api/auto-tune")
async def api_auto_tune_status(_api_key: str = Depends(verify_fp_api_key)):
    return fp_manager.get_manager().get_auto_tuning_status()


@router.put("/api/auto-tune/config")
async def api_update_auto_tune(request: Request, _api_key: str = Depends(verify_fp_api_key)):
    data = await request.json()
    config = fp_manager.get_manager().update_auto_tuning_config(**data)
    return {"ok": True, "config": asdict(config)}


@router.delete("/api/auto-tune/threshold/{reason:path}")
async def api_remove_threshold(reason: str, _api_key: str = Depends(verify_fp_api_key)):
    mgr = fp_manager.get_manager()
    with mgr._lock:
        if reason in mgr.ml_threshold_overrides:
            del mgr.ml_threshold_overrides[reason]
            mgr._schedule_save()
            return {"ok": True}
    return JSONResponse(status_code=404, content={"error": "not found"})


# --- Policy Import/Export ---


@router.get("/api/policy/export")
async def api_export_policy(_api_key: str = Depends(verify_fp_api_key)):
    return fp_manager.get_manager().export_policy()


@router.post("/api/policy/import")
async def api_import_policy(request: Request, _api_key: str = Depends(verify_fp_api_key)):
    data = await request.json()
    result = fp_manager.get_manager().import_policy(data, merge=data.get("merge", True))
    return result


@router.get("/api/policy/versions")
async def api_list_versions(_api_key: str = Depends(verify_fp_api_key)):
    return fp_manager.get_manager().list_versions()


# --- Auto-Discovery ---


@router.get("/api/auto-discover/stats")
async def api_auto_discover_stats(_api_key: str = Depends(verify_fp_api_key)):
    return auto_allowlist.get_stats()


@router.post("/api/auto-discover/discover")
async def api_auto_discover(request: Request, _api_key: str = Depends(verify_fp_api_key)):
    data = await request.json()
    return auto_allowlist.auto_discover(
        backend_url=data.get("backend_url", ""),
        host=data.get("host", ""),
        crawl=data.get("crawl", True),
        swagger=data.get("swagger", True),
    )


@router.post("/api/auto-discover/allow")
async def api_auto_allow(request: Request, _api_key: str = Depends(verify_fp_api_key)):
    data = await request.json()
    return auto_allowlist.auto_allow(
        host=data.get("host", ""),
        paths=data.get("paths"),
    )


@router.post("/api/auto-discover/exceptions")
async def api_auto_exceptions(request: Request, _api_key: str = Depends(verify_fp_api_key)):
    data = await request.json()
    return auto_allowlist.auto_exceptions(host=data.get("host", ""))


@router.post("/api/auto-discover/full-auto")
async def api_full_auto(request: Request, _api_key: str = Depends(verify_fp_api_key)):
    data = await request.json()
    return auto_allowlist.full_auto(
        backend_url=data.get("backend_url", ""),
        host=data.get("host", ""),
        create_exceptions=data.get("create_exceptions", True),
    )


@router.get("/api/auto-discover/discovered")
async def api_get_discovered(host: Optional[str] = None, _api_key: str = Depends(verify_fp_api_key)):
    return auto_allowlist.get_discovered(host=host)


@router.get("/api/auto-discover/allowlist")
async def api_get_allowlist(host: Optional[str] = None, _api_key: str = Depends(verify_fp_api_key)):
    return auto_allowlist.get_allowlist(host=host)


@router.delete("/api/auto-discover/allowlist/{host}")
async def api_clear_host_allowlist(host: str, _api_key: str = Depends(verify_fp_api_key)):
    engine = auto_allowlist.get_engine()
    with engine._lock:
        if host in engine.dynamic_allowlist:
            del engine.dynamic_allowlist[host]
    engine._sync_to_rules()
    return {"ok": True}


@router.delete("/api/auto-discover/allowlist/{host}/{path:path}")
async def api_remove_allowlist_entry(host: str, path: str, _api_key: str = Depends(verify_fp_api_key)):
    removed = auto_allowlist.get_engine().remove_from_allowlist(host, path)
    if not removed:
        return JSONResponse(status_code=404, content={"error": "not found"})
    return {"ok": True}


@router.post("/api/auto-discover/learn-from-violations")
async def api_learn_from_violations(_api_key: str = Depends(verify_fp_api_key)):
    return auto_allowlist.get_engine().learn_from_violations()


# ================================================================
# v8.0: Route Registry API — Centralized FP Management
# ================================================================

# FIX BLOCKERS B3+B4: replace blocking subprocess.run in async endpoints with
# in-process calls executed via asyncio.to_thread. This (a) keeps the FastAPI
# event loop responsive during scrape/populate, and (b) avoids the race where
# a child process opens its own PolicyManager and overwrites the parent's
# /app/data/policy/security_policy.json.
import asyncio as _asyncio
import sys as _sys

# Make scripts/ importable in-process
_SCRIPTS_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"
)
if _SCRIPTS_DIR not in _sys.path:
    _sys.path.insert(0, _SCRIPTS_DIR)


def _run_scraper_sync():
    """Import the scraper and call its main(). Returns the output dict."""
    import importlib
    import scrape_backend_routes  # noqa: WPS433
    importlib.reload(scrape_backend_routes)
    return scrape_backend_routes.main()


def _run_populator_sync(force: bool = True):
    """Import the populator and call populate_fp_exceptions(). Same-process,
    so it shares the same PolicyManager singleton as the FastAPI app — no
    race on security_policy.json."""
    import importlib
    import populate_fp_exceptions  # noqa: WPS433
    importlib.reload(populate_fp_exceptions)
    return populate_fp_exceptions.populate_fp_exceptions(dry_run=False, force=force)


@router.post("/api/route-registry/scrape")
async def api_route_registry_scrape(_api_key: str = Depends(verify_fp_api_key)):
    """
    Run the route scraper to auto-discover all configured projects
    and generate route_database.json. Runs in-process via asyncio.to_thread.
    """
    try:
        await _asyncio.wait_for(_asyncio.to_thread(_run_scraper_sync), timeout=120)
        # Reload the registry after scraping
        route_registry.get_registry().reload()
        stats = route_registry.get_registry().get_route_stats()
        return {"ok": True, "stats": stats}
    except _asyncio.TimeoutError:
        return JSONResponse(status_code=504, content={"error": "Scrape timed out"})
    except Exception as e:
        return JSONResponse(status_code=500, content={"error": str(e)})


@router.post("/api/route-registry/populate-fp")
async def api_route_registry_populate_fp(_api_key: str = Depends(verify_fp_api_key)):
    """
    Auto-populate FP Manager with exceptions from scraped routes.
    Creates one exception per backend/SPA/upload prefix (B1 fix).
    """
    try:
        created = await _asyncio.wait_for(
            _asyncio.to_thread(_run_populator_sync, True), timeout=60
        )
        stats = route_registry.get_registry().get_route_stats()
        return {"ok": True, "exceptions_created": created, "stats": stats}
    except _asyncio.TimeoutError:
        return JSONResponse(status_code=504, content={"error": "Populate FP timed out"})
    except Exception as e:
        return JSONResponse(status_code=500, content={"error": str(e)})


@router.post("/api/route-registry/scrape-and-apply")
async def api_route_registry_scrape_and_apply(_api_key: str = Depends(verify_fp_api_key)):
    """
    One-click: Scrape routes + Reload registry + Populate FP exceptions.
    All steps run in-process (no subprocess) so the event loop stays
    responsive and the policy singleton is not raced.
    """
    output = {"ok": True, "steps": [], "stats": None}

    # Step 1: Scrape (in-process)
    try:
        await _asyncio.wait_for(_asyncio.to_thread(_run_scraper_sync), timeout=120)
        output["steps"].append({"step": "scrape", "ok": True})
    except _asyncio.TimeoutError:
        output["steps"].append({"step": "scrape", "ok": False, "error": "timeout"})
        return JSONResponse(status_code=504, content=output)
    except Exception as e:
        output["steps"].append({"step": "scrape", "ok": False, "error": str(e)})
        return JSONResponse(status_code=500, content=output)

    # Step 2: Reload registry
    try:
        route_registry.get_registry().reload()
        output["steps"].append({"step": "reload", "ok": True})
    except Exception as e:
        output["steps"].append({"step": "reload", "ok": False, "error": str(e)})
        return JSONResponse(status_code=500, content=output)

    # Step 3: Populate FP exceptions (in-process — same PolicyManager singleton)
    try:
        created = await _asyncio.wait_for(
            _asyncio.to_thread(_run_populator_sync, True), timeout=60
        )
        output["steps"].append({"step": "populate_fp", "ok": True, "exceptions_created": created})
    except _asyncio.TimeoutError:
        output["steps"].append({"step": "populate_fp", "ok": False, "error": "timeout"})
        return JSONResponse(status_code=504, content=output)
    except Exception as e:
        output["steps"].append({"step": "populate_fp", "ok": False, "error": str(e)})
        return JSONResponse(status_code=500, content=output)

    output["stats"] = route_registry.get_registry().get_route_stats()
    return output

@router.get("/api/route-registry/stats")
async def api_route_registry_stats(_api_key: str = Depends(verify_fp_api_key)):
    """Get RouteRegistry statistics."""
    return route_registry.get_registry().get_route_stats()


@router.get("/api/route-registry/routes")
async def api_route_registry_routes(project: Optional[str] = None, route_type: Optional[str] = None, _api_key: str = Depends(verify_fp_api_key)):
    """Get all scraped routes, optionally filtered by project or type."""
    registry = route_registry.get_registry()
    routes = []
    for r in registry._routes:
        if project and r.project != project:
            continue
        if route_type and r.route_type != route_type:
            continue
        routes.append({
            "path": r.path,
            "method": r.method,
            "source": r.source,
            "project": r.project,
            "type": r.route_type,
        })
    return {"routes": routes, "total": len(routes)}


@router.get("/api/route-registry/fp-exceptions")
async def api_route_registry_fp_exceptions(_api_key: str = Depends(verify_fp_api_key)):
    """Get auto-generated FP exceptions from scraped routes."""
    registry = route_registry.get_registry()
    exceptions = []
    for exc in registry.get_fp_exceptions():
        exceptions.append({
            "project": exc.project,
            "type": exc.exc_type,
            "prefixes": exc.prefixes,
            "route_count": exc.route_count,
            "description": exc.description,
            "categories_to_ignore": exc.categories_to_ignore,
        })
    return {"exceptions": exceptions, "total": len(exceptions)}


@router.get("/api/route-registry/known-paths")
async def api_route_registry_known_paths(_api_key: str = Depends(verify_fp_api_key)):
    """Get all known safe paths from RouteRegistry."""
    return {
        "safe_paths": sorted(route_registry.get_safe_paths()),
        "safe_prefixes": sorted(route_registry.get_safe_prefixes()),
        "spa_prefixes": sorted(route_registry.get_spa_prefixes()),
        "upload_endpoints": sorted(route_registry.get_upload_endpoints()),
        "fe_domains": sorted(route_registry.get_fe_domains()),
    }


@router.post("/api/route-registry/reload")
async def api_route_registry_reload(_api_key: str = Depends(verify_fp_api_key)):
    """Reload route database from file (after re-scraping)."""
    route_registry.get_registry().reload()
    return {"ok": True, "stats": route_registry.get_registry().get_route_stats()}


# ================================================================
# ML Engine API — lifecycle, dataset, training, prediction
# ================================================================

@router.get("/api/ml/status")
async def api_ml_status(_api_key: str = Depends(verify_fp_api_key)):
    """Full ML engine status: lifecycle mode, model metrics, dataset stats."""
    engine = ml_engine.get_engine()
    return {
        "lifecycle_mode": engine.lifecycle_mode,
        "is_trained": engine.is_trained,
        "last_trained_at": engine.last_trained_at,
        "attack_threshold": engine.attack_threshold,
        "weights": engine.weights,
        "training_stats": engine.training_stats,
        "dataset": ml_engine.get_dataset_stats(),
    }


@router.put("/api/ml/mode")
async def api_ml_set_mode(request: Request, _api_key: str = Depends(verify_fp_api_key)):
    """Switch lifecycle mode: 'observation' or 'active'."""
    data = await request.json()
    mode = data.get("mode", "")
    try:
        ml_engine.set_lifecycle_mode(mode)
        engine = ml_engine.get_engine()
        if engine.is_trained and os.path.exists(_ML_ENGINE_PATH):
            engine.save(_ML_ENGINE_PATH)
    except ValueError as exc:
        return JSONResponse(status_code=400, content={"error": str(exc)})
    return {"ok": True, "lifecycle_mode": mode}


@router.post("/api/ml/train")
async def api_ml_train(_api_key: str = Depends(verify_fp_api_key)):
    """Train the ML engine from the collected traffic dataset (async to keep health probes alive)."""
    import asyncio
    result = await asyncio.get_event_loop().run_in_executor(
        None, lambda: ml_engine.train_from_dataset(_ML_ENGINE_PATH)
    )
    if not result.get("ok"):
        return JSONResponse(status_code=400, content=result)
    ml_engine.save_dataset(_ML_DATASET_PATH)
    return result


@router.post("/api/ml/train-csic")
async def api_ml_train_csic(_api_key: str = Depends(verify_fp_api_key)):
    """Train the ML engine from the CSIC 2010 benchmark dataset (runs in background thread)."""
    csic_path = os.environ.get("BEEWAF_CSIC_DATA", "data/csic_database.csv")
    if not os.path.exists(csic_path):
        return JSONResponse(status_code=404, content={"error": f"CSIC data not found: {csic_path}"})
    from waf import ml_engine as _mle
    import asyncio
    result = await asyncio.get_event_loop().run_in_executor(
        None, lambda: _mle.train_from_csic(csic_path, _ML_ENGINE_PATH)
    )
    if not result.get("ok"):
        return JSONResponse(status_code=500, content=result)
    return result


@router.get("/api/ml/dataset")
async def api_ml_dataset(_api_key: str = Depends(verify_fp_api_key)):
    """Get collected dataset statistics."""
    return ml_engine.get_dataset_stats()


@router.post("/api/ml/dataset/save")
async def api_ml_dataset_save(_api_key: str = Depends(verify_fp_api_key)):
    """Persist the collected dataset to disk."""
    stats = ml_engine.get_dataset_stats()
    ok = ml_engine.save_dataset(_ML_DATASET_PATH)
    return {"ok": ok, "samples": stats.get("total", 0), "path": _ML_DATASET_PATH}


@router.delete("/api/ml/dataset/clear")
async def api_ml_dataset_clear(_api_key: str = Depends(verify_fp_api_key)):
    """Clear all collected samples from memory (does not delete disk file)."""
    removed = ml_engine.clear_dataset()
    return {"ok": True, "removed": removed}


@router.post("/api/ml/dataset/reload")
async def api_ml_dataset_reload(_api_key: str = Depends(verify_fp_api_key)):
    """Reload the collected dataset from disk (recovery after accidental Clear)."""
    if not os.path.exists(_ML_DATASET_PATH):
        return JSONResponse(
            status_code=404,
            content={"ok": False, "error": f"Dataset file not found: {_ML_DATASET_PATH}"},
        )
    loaded = ml_engine.load_dataset(_ML_DATASET_PATH)
    stats = ml_engine.get_dataset_stats()
    return {
        "ok": True,
        "loaded": loaded,
        "total": stats.get("total", 0),
        "normal": stats.get("normal", 0),
        "attack": stats.get("attack", 0),
        "path": _ML_DATASET_PATH,
    }


@router.put("/api/ml/config")
async def api_ml_config(request: Request, _api_key: str = Depends(verify_fp_api_key)):
    """Update attack threshold and model weights."""
    data = await request.json()
    engine = ml_engine.get_engine()
    if "attack_threshold" in data:
        t = float(data["attack_threshold"])
        if not (0.1 <= t <= 0.99):
            return JSONResponse(status_code=400, content={"error": "threshold must be 0.1–0.99"})
        engine.attack_threshold = t
    if "weights" in data:
        w = data["weights"]
        rf = float(w.get("random_forest", engine.weights["random_forest"]))
        gb = float(w.get("gradient_boosting", engine.weights["gradient_boosting"]))
        if abs(rf + gb - 1.0) > 0.01:
            return JSONResponse(status_code=400, content={"error": "weights must sum to 1.0"})
        engine.weights["random_forest"] = rf
        engine.weights["gradient_boosting"] = gb
        engine.weights["isolation_forest"] = 0.0
    if engine.is_trained and os.path.exists(_ML_ENGINE_PATH):
        engine.save(_ML_ENGINE_PATH)
    return {"ok": True, "attack_threshold": engine.attack_threshold, "weights": engine.weights}


@router.post("/api/ml/predict")
async def api_ml_predict(request: Request, _api_key: str = Depends(verify_fp_api_key)):
    """Run a live ML prediction on a URL + body."""
    data = await request.json()
    url = data.get("url", "")
    body = data.get("body", "")
    headers = data.get("headers", {})
    method = data.get("method", "GET")
    result = ml_engine.predict_request(url, body, headers, method)
    # Convert numpy types to native Python so FastAPI can serialize the response
    return {
        "is_attack": bool(result.get("is_attack", False)),
        "attack_score": float(result.get("attack_score", 0)),
        "attack_type": result.get("attack_type"),
        "model_scores": {k: float(v) for k, v in (result.get("model_scores") or {}).items() if isinstance(v, (int, float)) or hasattr(v, '__float__')},
        "reason": result.get("reason"),
    }
