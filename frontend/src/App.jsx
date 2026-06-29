import { useState, useMemo, useCallback, useEffect, useRef } from "react";

// ═══════════════════════════════════════════════════════════════
// DESIGN TOKENS  (unchanged)
// ═══════════════════════════════════════════════════════════════
const C = {
  bg:"#070b14", bg2:"#0a0e1a", surface:"#0d1220", surface2:"#111827",
  surface3:"#1a2235", border:"#1e2a3d", border2:"#243045",
  text:"#e2e8f0", textMuted:"#8896b0", textDim:"#4b5a73",
  primary:"#6366f1", primaryHover:"#818cf8",
  cyan:"#22d3ee", green:"#22c55e", yellow:"#f59e0b",
  red:"#ef4444", orange:"#f97316",
  risk:{
    safe:      {bg:"#052010",text:"#22c55e",border:"#166534",icon:"#22c55e",glow:"rgba(34,197,94,0.3)",     label:"Safe",            emoji:"🟢"},
    suspicious:{bg:"#1a1206",text:"#f59e0b",border:"#92400e",icon:"#f59e0b",glow:"rgba(245,158,11,0.3)",   label:"Suspicious",      emoji:"🟡"},
    dangerous: {bg:"#1a0505",text:"#ef4444",border:"#7f1d1d",icon:"#ef4444",glow:"rgba(239,68,68,0.35)",   label:"Potential Malware",emoji:"🔴"},
  }
};

// ═══════════════════════════════════════════════════════════════
// MITRE ATT&CK DATABASE
// Only flags that GENUINELY warrant MITRE mapping are listed.
// Flags that appear on SAFE/low-risk files (e.g. LOW_IMPORT_COUNT,
// ELEVATED_API) are intentionally excluded — they do not constitute
// ATT&CK technique evidence.
// ═══════════════════════════════════════════════════════════════
const MITRE_MAP = {
  INJECTION_CHAIN_DETECTED:    [{id:"T1055",    name:"Process Injection",              tactic:"Defense Evasion"}],
  DANGEROUS_API_MULTI:         [{id:"T1055",    name:"Process Injection",              tactic:"Defense Evasion"},
                                {id:"T1134",    name:"Access Token Manipulation",      tactic:"Privilege Escalation"}],
  CRITICAL_API:                [{id:"T1055.012",name:"Process Hollowing",              tactic:"Defense Evasion"}],
  LIKELY_PACKED_ADVANCED:      [{id:"T1027",    name:"Obfuscated Files/Information",   tactic:"Defense Evasion"}],
  HIGH_ENTROPY_OBFUSCATION:    [{id:"T1027",    name:"Obfuscated Files/Information",   tactic:"Defense Evasion"}],
  HEAVILY_PACKED:              [{id:"T1027.002",name:"Software Packing",               tactic:"Defense Evasion"}],
  OBFUSCATED_STRINGS:          [{id:"T1027",    name:"Obfuscated Files/Information",   tactic:"Defense Evasion"}],
  BEACONING_PATTERN:           [{id:"T1071",    name:"Application Layer Protocol",     tactic:"Command & Control"},
                                {id:"T1008",    name:"Fallback Channels",              tactic:"Command & Control"}],
  C2_COMMAND_CONTROL:          [{id:"T1071",    name:"Application Layer Protocol",     tactic:"Command & Control"}],
  DGA_BEACONING:               [{id:"T1568.002",name:"Domain Generation Algorithms",   tactic:"Command & Control"}],
  NETWORK_ACTIVITY_INDICATORS: [{id:"T1071",    name:"Application Layer Protocol",     tactic:"Command & Control"}],
  BROKEN_PE:                   [{id:"T1036",    name:"Masquerading",                   tactic:"Defense Evasion"}],
  MULTI_SIGNAL_CONVERGENCE:    [{id:"T1059",    name:"Command & Scripting Interpreter",tactic:"Execution"}],
  EXCESSIVE_NETWORK_ACTIVITY:  [{id:"T1048",    name:"Exfiltration Over Alt Protocol", tactic:"Exfiltration"}],
  YARA_MATCH:                  [{id:"T1588",    name:"Obtain Capabilities",            tactic:"Resource Development"}],
  UNSIGNED_SYSTEM_FILE:        [{id:"T1036.005",name:"Match Legitimate Name/Location", tactic:"Defense Evasion"}],
  SYSTEM_PROCESS_C2_CONTACT:   [{id:"T1036",    name:"Masquerading",                   tactic:"Defense Evasion"}],
};

// ═══════════════════════════════════════════════════════════════
// BEHAVIOR MAP
// Each entry has a `minVerdictLevel` field:
//   0 = show for any verdict (safe/suspicious/malicious)
//   1 = show only for suspicious or malicious
//   2 = show only for malicious
// This prevents SAFE verdicts from displaying alarming behavior text.
// ═══════════════════════════════════════════════════════════════
const BEHAVIOR_MAP = {
  DANGEROUS_API_MULTI:         {icon:"fa-shield-halved",       text:"Potential process manipulation capability detected",          severity:"high",     score:35, minVerdictLevel:1},
  CRITICAL_API:                {icon:"fa-triangle-exclamation",text:"Advanced code-injection capability observed",                 severity:"critical", score:45, minVerdictLevel:1},
  INJECTION_CHAIN_DETECTED:    {icon:"fa-syringe",             text:"Process injection behavior chain identified",                 severity:"critical", score:40, minVerdictLevel:2},
  LIKELY_PACKED_ADVANCED:      {icon:"fa-box-archive",         text:"Binary appears packed or compressed",                        severity:"high",     score:30, minVerdictLevel:1},
  HIGH_ENTROPY_OBFUSCATION:    {icon:"fa-lock",                text:"Elevated entropy may indicate encrypted or obfuscated content",severity:"high",    score:25, minVerdictLevel:1},
  HEAVILY_PACKED:              {icon:"fa-compress",            text:"Binary shows signs of packing",                              severity:"high",     score:20, minVerdictLevel:1},
  OBFUSCATED_STRINGS:          {icon:"fa-eye-slash",           text:"Obfuscated string constants detected",                       severity:"medium",   score:15, minVerdictLevel:1},
  BEACONING_PATTERN:           {icon:"fa-satellite-dish",      text:"Possible periodic network communication pattern observed",    severity:"high",     score:35, minVerdictLevel:1},
  C2_COMMAND_CONTROL:          {icon:"fa-server",              text:"Command-and-control communication indicators detected",       severity:"critical", score:40, minVerdictLevel:2},
  DGA_BEACONING:               {icon:"fa-dice",                text:"Domain generation algorithm pattern observed",                severity:"high",     score:30, minVerdictLevel:1},
  NETWORK_ACTIVITY_INDICATORS: {icon:"fa-globe",               text:"External network communication references identified",        severity:"medium",   score:20, minVerdictLevel:0},
  BROKEN_PE:                   {icon:"fa-file-circle-xmark",   text:"PE structure anomaly detected",                              severity:"high",     score:25, minVerdictLevel:1},
  MULTI_SIGNAL_CONVERGENCE:    {icon:"fa-diagram-project",     text:"Multiple corroborating indicators converge",                  severity:"critical", score:40, minVerdictLevel:2},
  EXCESSIVE_NETWORK_ACTIVITY:  {icon:"fa-network-wired",       text:"Unusually high volume of external connections",               severity:"medium",   score:15, minVerdictLevel:1},
  YARA_MATCH:                  {icon:"fa-virus",               text:"Matches known malware or threat signatures (YARA)",           severity:"critical", score:35, minVerdictLevel:1},
  LOW_IMPORT_COUNT:            {icon:"fa-cube",                text:"Low system API import count (possible obfuscation or .NET)", severity:"low",      score:5,  minVerdictLevel:0},
  UNSIGNED_SYSTEM_FILE:        {icon:"fa-signature",           text:"File appears unsigned in a system-like context",              severity:"high",     score:25, minVerdictLevel:1},
  SYSTEM_PROCESS_C2_CONTACT:   {icon:"fa-user-secret",         text:"System process with possible C2 contact detected",            severity:"critical", score:45, minVerdictLevel:2},
};

const SEV_ORDER = {critical:0,high:1,medium:2,low:3,info:4};

// ═══════════════════════════════════════════════════════════════
// VERDICT LEVEL HELPER
// Returns 0=safe, 1=suspicious, 2=malicious
// Used to gate behavior and MITRE display
// ═══════════════════════════════════════════════════════════════
function verdictLevel(riskLevel) {
  if (riskLevel === "dangerous") return 2;
  if (riskLevel === "suspicious") return 1;
  return 0;
}

// ═══════════════════════════════════════════════════════════════
// HELPERS
// ═══════════════════════════════════════════════════════════════
function formatBytes(b){
  if(!b||b===0)return"0 B";
  const k=1024,sz=["B","KB","MB","GB"];
  const i=Math.floor(Math.log(b)/Math.log(k));
  return parseFloat((b/Math.pow(k,i)).toFixed(2))+" "+sz[i];
}

function getFileTypeDescription(filename){
  if(!filename)return"Unknown File";
  const lower=filename.toLowerCase();
  const parts=lower.split(".");
  const ext=parts.pop();
  if(parts.length>=1&&["exe","dll","scr","bat","cmd"].includes(ext)){
    const fake=parts[parts.length-1];
    if(["pdf","doc","docx","xls","xlsx","jpg","png","txt","zip"].includes(fake))
      return`Windows Application disguised as ${fake.toUpperCase()} document ⚠️`;
    return"Windows Application (Executable)";
  }
  const typeMap={
    exe:"Windows Application",dll:"Windows System Library",pdf:"PDF Document",
    doc:"Word Document",docx:"Word Document",xls:"Excel Spreadsheet",
    xlsx:"Excel Spreadsheet",zip:"Compressed Archive",rar:"Compressed Archive",
    jpg:"Image File",jpeg:"Image File",png:"Image File",txt:"Text File",
    scr:"Windows Screensaver ⚠️",sys:"Windows System Driver",drv:"Windows Driver",
    ps1:"PowerShell Script ⚠️",vbs:"VBScript ⚠️",
  };
  return typeMap[ext]||`${ext?.toUpperCase()} File`;
}

function getRiskLevel(score,classification){
  if(classification){
    const cls=classification.toUpperCase();
    if(cls.includes("MALICIOUS")||cls.includes("DANGEROUS"))
      return{level:"dangerous",desc:"Strong evidence of malicious behavior detected. Do not execute this file."};
    if(cls.includes("SUSPICIOUS"))
      return{level:"suspicious",desc:"Unusual patterns detected that warrant closer inspection."};
    if(cls.includes("BENIGN")||cls.includes("SAFE")||cls==="UNKNOWN"){
      if(score>=40)return{level:"suspicious",desc:"Some unusual patterns detected. Manual review may be warranted."};
      return{level:"safe",desc:"No significant suspicious behavior detected — file appears safe to use."};
    }
  }
  if(score>=70)return{level:"dangerous",desc:"Strong evidence of malicious behavior detected. Do not execute this file."};
  if(score>=40)return{level:"suspicious",desc:"File shows unusual patterns that warrant closer investigation."};
  return{level:"safe",desc:"No significant suspicious behavior detected — file appears safe to use."};
}

// ─── Network Risk — verdict-aware phrasing ──────────────────────────────────
// For SAFE verdicts, avoid alarming language even if there are domain references.
function getNetworkRisk(domains, ips, whitelistedRatio, riskLevel){
  const total=domains.length+(ips?.length||0);
  if(total===0)return{level:"low",text:"No external network connections detected",safe:true};

  // For safe-verdict files, use reassuring phrasing regardless of raw counts
  if(riskLevel==="safe"){
    if(whitelistedRatio>=0.70)
      return{level:"low",text:`${total} connection${total>1?"s":""} — all verified hosts`,safe:true};
    if(total<=10)
      return{level:"low",text:`${total} connection${total>1?"s":""} — no suspicious indicators`,safe:true};
    return{level:"low",text:`${total} connection${total>1?"s":""} — assessed as low risk`,safe:true};
  }

  // Standard logic for suspicious/malicious verdicts
  if(whitelistedRatio>=0.80)return{level:"low",text:`${total} connection${total>1?"s":""} — mostly verified hosts`,safe:true};
  if(whitelistedRatio>=0.60)return{level:"low",text:`${total} connection${total>1?"s":""} — majority verified hosts`,safe:true};
  const highRisk=domains.filter(d=>d.risk_level==="high"&&!d.whitelisted).length;
  const mediumRisk=domains.filter(d=>d.risk_level==="medium"&&!d.whitelisted).length;
  if(highRisk>0)return{level:"high",text:`${highRisk} high-risk server${highRisk>1?"s":""} detected`,safe:false};
  if(mediumRisk>0)return{level:"medium",text:`${mediumRisk} potentially suspicious server${mediumRisk>1?"s":""}`,safe:false};
  if((ips?.length||0)>0)return{level:"medium",text:`${total} external connection${total>1?"s":""} found`,safe:false};
  return{level:"low",text:`${total} connection${total>1?"s":""} — appear safe`,safe:true};
}

// ─── Confidence from all signals ────────────────────────────────────────────
function computeConfidence(rawResult, score, behaviors, yaraMatches, domains){
  // Prefer the backend's computed confidence — it is more precise
  const backendConf = rawResult?.threat_intel?.confidence || rawResult?.scoring?.confidence || 0;
  if(backendConf>0) return backendConf;

  // Fallback: estimate from available signals
  let signals=0, total=0;
  const entropy = rawResult?.threat_intel?.context?.pe?.entropy || 0;
  total++;
  if(entropy>7.2) signals++;
  else if(entropy>6.5) signals+=0.5;

  const apiTiers = rawResult?.threat_intel?.context?.api_analysis?.tier_counts || {};
  total++;
  if((apiTiers.critical||0)+(apiTiers.dangerous||0)>0) signals++;
  else if((apiTiers.elevated||0)>2) signals+=0.5;

  const suspDomains = domains.filter(d=>d.risk_level==="high"&&!d.whitelisted).length;
  total++;
  if(suspDomains>0) signals++;

  total++;
  if(yaraMatches.length>0) signals++;

  const peOk = rawResult?.threat_intel?.context?.pe?.structure_ok;
  total++;
  if(peOk===false) signals++;

  total++;
  const critBehaviors = behaviors.filter(b=>b.severity==="critical"||b.severity==="high").length;
  if(critBehaviors>=3) signals++;
  else if(critBehaviors>=1) signals+=0.5;

  const scoreSignal = score>=70 ? 1 : score>=40 ? 0.7 : 0.3;
  signals += scoreSignal; total++;
  return Math.min(signals/total, 1);
}

// ─── Recommended actions — calibrated per verdict ────────────────────────────
function getRecommendedActions(riskLevel, score, hasYara, hasC2){
  if(riskLevel==="dangerous"){
    const actions=[
      {icon:"fa-ban",         color:"#ef4444", text:"Do not execute this file under any circumstances"},
      {icon:"fa-trash-can",   color:"#ef4444", text:"Delete or quarantine the file immediately"},
      {icon:"fa-shield-virus",color:"#f97316", text:"Run a full system antivirus scan on the affected host"},
      {icon:"fa-magnifying-glass-chart",color:"#f97316",text:"Conduct a deeper forensic investigation"},
      {icon:"fa-bell",        color:"#f59e0b", text:"Escalate to your security team or SOC"},
    ];
    if(hasC2) actions.push({icon:"fa-plug-circle-xmark",color:"#ef4444",text:"Block associated network indicators at the firewall"});
    if(hasYara) actions.push({icon:"fa-virus-slash",color:"#ef4444",text:"Submit sample to a threat intelligence platform"});
    return actions;
  }
  if(riskLevel==="suspicious"){
    return[
      {icon:"fa-eye",          color:"#f59e0b", text:"Treat with caution — avoid running in production environments"},
      {icon:"fa-microscope",   color:"#f59e0b", text:"Consider submitting for deeper sandbox analysis"},
      {icon:"fa-shield-halved",color:"#6366f1", text:"Monitor for similar files across your environment"},
      {icon:"fa-circle-info",  color:"#6366f1", text:"Verify the file origin and digital signature"},
      {icon:"fa-clock-rotate-left",color:"#8896b0",text:"Continue monitoring over the next 24–48 hours"},
    ];
  }
  // SAFE — reassuring, proportionate actions
  return[
    {icon:"fa-check-circle", color:"#22c55e", text:"File appears safe — no immediate action required"},
    {icon:"fa-clock",        color:"#22c55e", text:"Continue routine security monitoring as normal"},
    {icon:"fa-shield-check", color:"#6366f1", text:"Verify the file origin as a general security best practice"},
  ];
}


// ─── HTML report generator — Professional Enterprise Edition ─────────────────
function generateHtmlReport(report, advancedMode, timeline, sessionId){
  const r        = report;
  const risk     = r.risk;
  const ts       = new Date().toLocaleString();
  const confPct  = Math.round((r.confidence||0)*100);
  const actions  = getRecommendedActions(risk.level, r.score,
    r.technical.yaraMatches.length>0,
    r.behavior.flags.some(f=>["BEACONING_PATTERN","C2_COMMAND_CONTROL","DGA_BEACONING"].includes(f)));

  const riskColorHex = risk.level==="dangerous"?"#ef4444":risk.level==="suspicious"?"#f59e0b":"#22c55e";
  const riskBg       = risk.level==="dangerous"?"#1a0505":risk.level==="suspicious"?"#1a1206":"#052010";
  const riskBorder   = risk.level==="dangerous"?"rgba(239,68,68,0.25)":risk.level==="suspicious"?"rgba(245,158,11,0.20)":"rgba(34,197,94,0.20)";
  const classLabel   = r.classification||(risk.level==="dangerous"?"MALICIOUS":risk.level==="suspicious"?"SUSPICIOUS":"BENIGN / LOW RISK");
  const sessionDiv   = sessionId?`<div style="font-size:10px;color:#4b5a73;font-family:monospace;margin-top:3px">Session: ${sessionId}</div>`:"";
  const trustSpan    = advancedMode&&r.trustTier?`<span style="background:rgba(34,197,94,0.12);color:#22c55e;padding:3px 10px;border-radius:5px;font-size:11px;font-weight:600">${r.trustTier.replace(/_/g," ")}</span>`:"";

  // ── Risk breakdown buckets (mirrors ExpertRiskBreakdown logic) ──
  const ctx      = r.raw?.threat_intel?.context||{};
  const netCtx   = ctx.network||{};
  const c2Like   = netCtx.c2_likelihood||0;
  const dgaProb  = netCtx.dga_probability||0;
  const entropy  = r.technical.peEntropy||0;
  const dangerApis  = r.technical.apiTierCounts?.dangerous||0;
  const criticalApis= r.technical.apiTierCounts?.critical||0;
  const yaraCount   = r.technical.yaraMatches?.length||0;
  const anomalyCount= r.technical.sectionAnomalyCount||0;

  const riskBuckets = [];
  if(entropy>7.2)      riskBuckets.push({label:"High Entropy (packing/encryption)", delta:18, pos:false});
  else if(entropy>6.5) riskBuckets.push({label:"Elevated Entropy", delta:8, pos:false});
  else if(entropy>0)   riskBuckets.push({label:"Normal Entropy Profile", delta:-5, pos:true});
  if(criticalApis>0)   riskBuckets.push({label:`Critical APIs (×${criticalApis})`, delta:criticalApis*15, pos:false});
  if(dangerApis>0)     riskBuckets.push({label:`Dangerous APIs (×${dangerApis})`, delta:dangerApis*6, pos:false});
  if(c2Like>60)        riskBuckets.push({label:`C2 Likelihood (${c2Like.toFixed(0)}%)`, delta:25, pos:false});
  else if(c2Like>30)   riskBuckets.push({label:`Possible C2 Signal (${c2Like.toFixed(0)}%)`, delta:12, pos:false});
  if(dgaProb>40)       riskBuckets.push({label:`DGA Pattern (${dgaProb.toFixed(0)}%)`, delta:15, pos:false});
  if(yaraCount>0)      riskBuckets.push({label:`YARA Matches (${yaraCount} rules)`, delta:yaraCount*12, pos:false});
  if(anomalyCount>0)   riskBuckets.push({label:`PE Anomalies (${anomalyCount})`, delta:anomalyCount*8, pos:false});
  if(!r.technical.peStructureOk) riskBuckets.push({label:"Invalid PE Structure", delta:10, pos:false});
  if(r.technical.publisherTrusted) riskBuckets.push({label:"Trusted Publisher (reduction)", delta:-20, pos:true});
  if(r.technical.reputationStatus==="known_good") riskBuckets.push({label:"Known-Good Hash (reduction)", delta:-30, pos:true});

  const riskBreakdownHtml = riskBuckets.length>0
    ? riskBuckets.sort((a,b)=>Math.abs(b.delta)-Math.abs(a.delta)).map(b=>{
        const isPos = b.delta<0;
        const dc = isPos?"#22c55e":Math.abs(b.delta)>=20?"#ef4444":Math.abs(b.delta)>=10?"#f97316":"#f59e0b";
        return `<tr>
          <td style="padding:7px 12px;border-bottom:1px solid #1e2a3d;color:#e2e8f0;font-size:12px">${b.label}</td>
          <td style="padding:7px 12px;border-bottom:1px solid #1e2a3d;text-align:right;font-family:monospace;font-weight:700;color:${dc};font-size:13px">${b.delta>0?"+":""}${b.delta}</td>
        </tr>`;
      }).join("")+`<tr style="background:#111827">
        <td style="padding:8px 12px;color:#8896b0;font-weight:700;font-size:12px">Composite Risk Score</td>
        <td style="padding:8px 12px;text-align:right;font-family:monospace;font-weight:900;color:${riskColorHex};font-size:16px">${r.score} / 100</td>
      </tr>`
    : `<tr><td colspan="2" style="padding:14px 12px;color:#8896b0;font-size:12px">Bayesian combination of ${(r.raw?.threat_intel?.signals||[]).length} signals evaluated.</td></tr>`;

  // ── Behaviors table ──
  const behaviorsHtml = r.behavior.behaviors.map(b=>{
    const bBg = b.severity==="critical"?"rgba(239,68,68,0.12)":b.severity==="high"?"rgba(249,115,22,0.12)":"rgba(245,158,11,0.10)";
    const bCl = b.severity==="critical"?"#ef4444":b.severity==="high"?"#f97316":"#f59e0b";
    const mitreIds = (MITRE_MAP[b.flag]||[]).map(m=>m.id).join(", ")||"—";
    return `<tr>
      <td style="padding:9px 12px;border-bottom:1px solid #1e2a3d">
        <span style="background:${bBg};color:${bCl};padding:3px 9px;border-radius:12px;font-size:10px;font-weight:700;text-transform:uppercase">${b.severity}</span>
      </td>
      <td style="padding:9px 12px;border-bottom:1px solid #1e2a3d;color:#e2e8f0;font-size:13px">${b.text}</td>
      <td style="padding:9px 12px;border-bottom:1px solid #1e2a3d;color:#22d3ee;font-family:monospace;font-size:11px">${mitreIds}</td>
      <td style="padding:9px 12px;border-bottom:1px solid #1e2a3d;color:#ef4444;font-family:monospace;font-size:12px;font-weight:700">+${b.score}</td>
    </tr>`;
  }).join("");

  // ── Network intelligence table ──
  const netDomains = r.network.allDomains.slice(0,15);
  const domainsHtml = netDomains.map(d=>{
    const isWl = d.whitelisted;
    const dc = isWl?"#22c55e":d.risk_level==="high"?"#ef4444":d.risk_level==="medium"?"#f59e0b":"#8896b0";
    const dlbl = isWl?"Trusted":d.risk_level;
    const dgaPct = d.dga_score>0?`${Math.round(d.dga_score*100)}%`:"—";
    const c2lbl = d.c2_suspicion?"⚠ Suspected":"—";
    const inds = (d.risk_indicators||[]).slice(0,1).join("; ")||"—";
    return `<tr>
      <td style="padding:8px 12px;border-bottom:1px solid #1e2a3d;color:#e2e8f0;font-family:monospace;font-size:12px">${d.domain}</td>
      <td style="padding:8px 12px;border-bottom:1px solid #1e2a3d;font-family:monospace;font-size:11px;color:#8896b0">${d.tld||"—"}</td>
      <td style="padding:8px 12px;border-bottom:1px solid #1e2a3d">
        <span style="background:${dc}18;color:${dc};padding:2px 8px;border-radius:10px;font-size:10px;font-weight:700;text-transform:uppercase">${dlbl}</span>
      </td>
      <td style="padding:8px 12px;border-bottom:1px solid #1e2a3d;color:${d.c2_suspicion?"#ef4444":"#4b5a73"};font-size:12px">${c2lbl}</td>
      <td style="padding:8px 12px;border-bottom:1px solid #1e2a3d;color:${d.dga_score>=0.65?"#ef4444":d.dga_score>=0.40?"#f97316":"#4b5a73"};font-size:11px;font-family:monospace">${dgaPct}</td>
      <td style="padding:8px 12px;border-bottom:1px solid #1e2a3d;color:#4b5a73;font-size:11px;max-width:180px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${inds}</td>
    </tr>`;
  }).join("");

  // IP table
  const ipsHtml = r.network.allIps.slice(0,8).map(ip=>
    `<tr>
      <td style="padding:7px 12px;border-bottom:1px solid #1e2a3d;color:#e2e8f0;font-family:monospace;font-size:12px">${ip}</td>
      <td style="padding:7px 12px;border-bottom:1px solid #1e2a3d;color:#8896b0;font-size:11px">Public IP (static analysis extraction)</td>
    </tr>`
  ).join("");

  // ── MITRE ATT&CK table — with evidence ──
  const mitreHtml = r.behavior.mitreAttacks.map(a=>{
    const ev = MITRE_EXPERT_EVIDENCE[a.id];
    const conf = getMitreTechniqueConfidence(a, r.behavior.behaviors);
    const confBar = `<div style="display:inline-block;width:${conf.pct}px;height:5px;background:${conf.color};border-radius:3px;vertical-align:middle;margin-right:5px"></div>`;
    const apisStr = ev ? ev.apis.slice(0,4).join(", ") : "—";
    const whyStr  = ev ? ev.why : "Static analysis pattern matched.";
    return `<tr>
      <td style="padding:9px 12px;border-bottom:1px solid #1e2a3d">
        <span style="background:rgba(34,211,238,0.12);color:#22d3ee;border:1px solid rgba(34,211,238,0.22);padding:3px 9px;border-radius:5px;font-family:monospace;font-size:11px;font-weight:700">${a.id}</span>
      </td>
      <td style="padding:9px 12px;border-bottom:1px solid #1e2a3d;color:#e2e8f0;font-size:13px;font-weight:600">${a.name}</td>
      <td style="padding:9px 12px;border-bottom:1px solid #1e2a3d;color:#8896b0;font-size:11px">${a.tactic}</td>
      <td style="padding:9px 12px;border-bottom:1px solid #1e2a3d;font-size:11px">
        ${confBar}<span style="color:${conf.color};font-weight:700;font-size:10px">${conf.label} (${conf.pct}%)</span>
      </td>
      <td style="padding:9px 12px;border-bottom:1px solid #1e2a3d;color:#4b5a73;font-size:11px;max-width:200px">${whyStr}</td>
    </tr>`;
  }).join("");

  // ── Actions ──
  const actionsHtml = actions.map(a=>
    `<li style="padding:7px 0;display:flex;align-items:center;gap:10px;color:#e2e8f0;font-size:13px">
       <span style="color:${a.color};font-size:15px">✓</span> ${a.text}</li>`
  ).join("");

  // ── Hashes ──
  const hashesHtml = [["MD5",r.file.hashes.md5],["SHA-1",r.file.hashes.sha1],["SHA-256",r.file.hashes.sha256]]
    .filter(([,v])=>v).map(([l,v])=>
      `<tr>
        <td style="padding:6px 14px;color:#4b5a73;font-weight:700;font-size:12px;white-space:nowrap;width:80px">${l}</td>
        <td style="padding:6px 14px;color:#8896b0;font-family:monospace;font-size:11px;word-break:break-all">${v}</td>
      </tr>`
    ).join("");

  const netSummary = r.network.riskSummary||{};
  const netProfile = netSummary.description||"No network intelligence available.";

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>RAVEN Security Report — ${r.file.name}</title>
<style>
  *{box-sizing:border-box;margin:0;padding:0}
  body{font-family:'Segoe UI',system-ui,-apple-system,sans-serif;background:#070b14;color:#e2e8f0;padding:32px 24px;line-height:1.5}
  .page{max-width:940px;margin:0 auto}
  .section{background:#0d1220;border-radius:14px;padding:28px 30px;border:1px solid #1e2a3d;margin-bottom:24px;break-inside:avoid}
  .section-title{font-size:10px;font-weight:800;color:#4b5a73;text-transform:uppercase;letter-spacing:2px;margin-bottom:20px;display:flex;align-items:center;gap:10px}
  .section-title::after{content:"";flex:1;height:1px;background:#1e2a3d}
  .label{font-size:10px;font-weight:700;color:#4b5a73;text-transform:uppercase;letter-spacing:1px;margin-bottom:4px}
  table{width:100%;border-collapse:collapse;font-size:13px}
  th{background:#111827;padding:9px 12px;text-align:left;font-size:9px;color:#4b5a73;text-transform:uppercase;letter-spacing:1.2px;font-weight:800}
  .pill{display:inline-block;padding:3px 10px;border-radius:20px;font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:0.3px}
  .grid-2{display:grid;grid-template-columns:1fr 1fr;gap:20px}
  .grid-3{display:grid;grid-template-columns:1fr 1fr 1fr;gap:16px}
  .stat-box{background:#111827;border-radius:10px;padding:16px 18px;border:1px solid #1e2a3d;text-align:center}
  .stat-val{font-size:28px;font-weight:900;letter-spacing:-1px}
  .stat-lbl{font-size:9px;color:#4b5a73;text-transform:uppercase;letter-spacing:1.2px;font-weight:700;margin-top:4px}
  .reason-item{display:flex;align-items:flex-start;gap:10px;padding:10px 14px;border-radius:8px;margin-bottom:8px;font-size:13px;line-height:1.6}
  .divider{height:1px;background:linear-gradient(90deg,transparent,#1e2a3d,transparent);margin:20px 0}
  code{font-family:'Cascadia Code','Fira Code',monospace}
  @media print{.section{break-inside:avoid;page-break-inside:avoid}}
</style>
</head>
<body>
<div class="page">

  <!-- ═══ HEADER ════════════════════════════════════════════════════ -->
  <div style="display:flex;align-items:center;gap:18px;margin-bottom:30px;padding-bottom:20px;border-bottom:1px solid #1e2a3d">
    <div style="width:52px;height:52px;background:linear-gradient(135deg,#6366f1,#4338ca);border-radius:16px;display:flex;align-items:center;justify-content:center;font-size:26px;flex-shrink:0;box-shadow:0 0 24px rgba(99,102,241,0.4)">🛡</div>
    <div>
      <div style="font-size:20px;font-weight:900;color:#e2e8f0;letter-spacing:-0.5px">RAVEN Malware Analysis Platform</div>
      <div style="font-size:12px;color:#4b5a73;margin-top:2px">Enterprise Threat Intelligence Report · ${ts}</div>
    </div>
    <div style="margin-left:auto;text-align:right">
      ${sessionDiv}
      ${trustSpan}
      <div style="font-size:10px;color:#4b5a73;margin-top:3px">Automated static analysis — human review advised</div>
    </div>
  </div>

  <!-- ═══ EXECUTIVE SUMMARY ════════════════════════════════════════ -->
  <div class="section" style="border:2px solid ${riskBorder};background:${riskBg}">
    <div class="section-title" style="color:${riskColorHex}">Executive Summary</div>
    <div style="display:flex;align-items:center;gap:28px;flex-wrap:wrap">
      <div style="width:110px;height:110px;border-radius:50%;background:${riskColorHex}12;border:3px solid ${riskColorHex}35;display:flex;flex-direction:column;align-items:center;justify-content:center;flex-shrink:0;box-shadow:0 0 28px ${riskColorHex}20">
        <div style="font-size:38px;font-weight:900;color:${riskColorHex};line-height:1">${r.score}</div>
        <div style="font-size:9px;color:#8896b0;text-transform:uppercase;letter-spacing:1px;margin-top:3px">/ 100</div>
      </div>
      <div style="flex:1;min-width:240px">
        <div style="display:flex;align-items:center;gap:12px;margin-bottom:10px">
          <span style="font-size:26px;font-weight:900;color:${riskColorHex}">${risk.label.toUpperCase()}</span>
          <span class="pill" style="background:${riskColorHex}18;color:${riskColorHex};border:1px solid ${riskColorHex}28">${classLabel}</span>
        </div>
        <div style="font-size:13px;color:#8896b0;line-height:1.7;margin-bottom:10px">${risk.desc}</div>
        ${r.humanSummary?.verdict_sentence?`<div style="font-size:13px;color:#e2e8f0;line-height:1.7;padding:10px 14px;background:rgba(255,255,255,0.04);border-radius:8px;border-left:3px solid ${riskColorHex}40">${r.humanSummary.verdict_sentence}</div>`:""}
      </div>
      <div style="display:flex;flex-direction:column;gap:12px;flex-shrink:0">
        <div class="stat-box">
          <div class="stat-val" style="color:${confPct>=80?"#22c55e":confPct>=50?"#f59e0b":"#8896b0"}">${confPct}%</div>
          <div class="stat-lbl">Confidence</div>
        </div>
        <div class="stat-box">
          <div class="stat-val" style="color:#6366f1">${r.behavior.mitreAttacks.length}</div>
          <div class="stat-lbl">MITRE TTPs</div>
        </div>
      </div>
    </div>
    ${r.humanSummary?.context_note?`<div style="margin-top:18px;padding:10px 14px;background:rgba(255,255,255,0.04);border-radius:8px;font-size:12px;color:#8896b0;line-height:1.6;border:1px solid #1e2a3d">
      <strong style="color:#e2e8f0">Analyst Note:</strong> ${r.humanSummary.context_note}</div>`:""}
  </div>

  <!-- ═══ QUICK STATS ═══════════════════════════════════════════════ -->
  <div style="display:grid;grid-template-columns:repeat(4,1fr);gap:16px;margin-bottom:24px">
    ${[
      ["Connections",r.network.totalConnections,r.network.risk.level==="high"?"#ef4444":r.network.risk.level==="medium"?"#f59e0b":"#22c55e"],
      ["APIs Imported",r.technical.apis.length,"#6366f1"],
      ["YARA Matches",r.technical.yaraMatches.length,r.technical.yaraMatches.length>0?"#ef4444":"#22c55e"],
      ["MITRE TTPs",r.behavior.mitreAttacks.length,r.behavior.mitreAttacks.length>0?"#f97316":"#22c55e"],
    ].map(([label,val,color])=>`
      <div class="stat-box">
        <div class="stat-val" style="color:${color}">${val}</div>
        <div class="stat-lbl">${label}</div>
      </div>`).join("")}
  </div>

  <!-- ═══ FILE INFORMATION ══════════════════════════════════════════ -->
  <div class="section">
    <div class="section-title">File Information</div>
    <div class="grid-2">
      <table>
        <tr><td style="padding:7px 14px;color:#4b5a73;font-weight:700;font-size:12px">Filename</td><td style="padding:7px 14px;font-family:monospace;font-size:12px;word-break:break-all">${r.file.name}</td></tr>
        <tr><td style="padding:7px 14px;color:#4b5a73;font-weight:700;font-size:12px">File Size</td><td style="padding:7px 14px;font-size:12px">${r.file.size}</td></tr>
        <tr><td style="padding:7px 14px;color:#4b5a73;font-weight:700;font-size:12px">File Type</td><td style="padding:7px 14px;font-size:12px">${r.file.type}</td></tr>
        <tr><td style="padding:7px 14px;color:#4b5a73;font-weight:700;font-size:12px">PE Entropy</td><td style="padding:7px 14px;font-family:monospace;font-size:12px;color:${r.technical.peEntropy>7.2?"#ef4444":r.technical.peEntropy>6.5?"#f59e0b":"#22c55e"}">${r.technical.peEntropy?.toFixed(4)||"N/A"}</td></tr>
        <tr><td style="padding:7px 14px;color:#4b5a73;font-weight:700;font-size:12px">PE Structure</td><td style="padding:7px 14px;font-size:12px;color:${r.technical.peStructureOk?"#22c55e":"#ef4444"}">${r.technical.peStructureOk?"Valid":"Anomalous ⚠"}</td></tr>
      </table>
      <table>
        ${hashesHtml}
      </table>
    </div>
  </div>

  <!-- ═══ ANALYSIS SUMMARY / REASONS ══════════════════════════════ -->
  ${r.behavior.reasons.length>0?`
  <div class="section">
    <div class="section-title">Analysis Summary</div>
    ${r.behavior.reasons.map(reason=>`
      <div class="reason-item" style="background:${risk.level==="safe"?"rgba(34,197,94,0.07)":"rgba(255,255,255,0.03)"};border:1px solid ${risk.level==="safe"?"rgba(34,197,94,0.15)":"#1e2a3d"}">
        <span style="color:${risk.level==="safe"?"#22c55e":"#8896b0"};flex-shrink:0;margin-top:1px">${risk.level==="safe"?"✓":"›"}</span>
        <span>${reason}</span>
      </div>`).join("")}
  </div>`:""

  }

  <!-- ═══ DETECTED BEHAVIORS ════════════════════════════════════════ -->
  ${r.behavior.behaviors.length>0?`
  <div class="section">
    <div class="section-title">Detected Behaviors (${r.behavior.behaviors.length})</div>
    <table>
      <thead><tr><th>Severity</th><th>Behavior</th><th>MITRE IDs</th><th>Score Impact</th></tr></thead>
      <tbody>${behaviorsHtml}</tbody>
    </table>
  </div>`:""

  }

  <!-- ═══ RISK SCORE BREAKDOWN ══════════════════════════════════════ -->
  <div class="section">
    <div class="section-title">Risk Score Breakdown</div>
    <table>
      <thead><tr><th>Signal Category</th><th style="text-align:right;width:100px">Contribution</th></tr></thead>
      <tbody>${riskBreakdownHtml}</tbody>
    </table>
    <div style="margin-top:14px;padding:10px 14px;background:#111827;border-radius:8px;font-size:11px;color:#4b5a73;border:1px solid #1e2a3d;line-height:1.7">
      Score methodology: Bayesian combination with correlation dampening. 
      Prior probability: 5% malicious base rate. 
      Score caps apply when no dangerous APIs, C2, YARA, or PE anomalies are present.
    </div>
  </div>

  <!-- ═══ YARA SIGNATURE MATCHES ════════════════════════════════════ -->
  ${r.technical.yaraMatches.length>0?`
  <div class="section" style="border-color:rgba(239,68,68,0.20)">
    <div class="section-title" style="color:#ef4444">YARA Signature Matches (${r.technical.yaraMatches.length})</div>
    <div style="display:flex;flex-wrap:wrap;gap:8px">
      ${r.technical.yaraMatches.slice(0,30).map(m=>`
        <div style="padding:5px 12px;border-radius:8px;background:rgba(239,68,68,0.10);border:1px solid rgba(239,68,68,0.20);font-family:monospace;font-size:12px;color:#e2e8f0">
          <span style="color:#ef4444;margin-right:6px">▸</span>${m.rule_name||m}
          ${m.severity?`<span style="margin-left:6px;font-size:10px;font-weight:700;color:${m.severity==="critical"?"#ef4444":m.severity==="high"?"#f97316":"#f59e0b"}">${m.severity.toUpperCase()}</span>`:""}
        </div>`).join("")}
    </div>
  </div>`:""

  }

  <!-- ═══ NETWORK INTELLIGENCE ══════════════════════════════════════ -->
  ${r.network.totalConnections>0?`
  <div class="section">
    <div class="section-title">Network Intelligence (${r.network.totalConnections} connections)</div>

    <!-- Network summary stats -->
    <div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(120px,1fr));gap:12px;margin-bottom:20px">
      ${[
        ["Total",r.network.totalConnections,"#6366f1"],
        ["Suspicious",r.network.allDomains.filter(d=>d.risk_level==="high"&&!d.whitelisted).length,"#ef4444"],
        ["Caution",r.network.allDomains.filter(d=>d.risk_level==="medium"&&!d.whitelisted).length,"#f59e0b"],
        ["Trusted",r.network.allDomains.filter(d=>d.whitelisted).length,"#22c55e"],
        ["IPs",r.network.allIps.length,"#8896b0"],
      ].map(([l,v,c])=>`
        <div class="stat-box">
          <div style="font-size:22px;font-weight:900;color:${c}">${v}</div>
          <div class="stat-lbl">${l}</div>
        </div>`).join("")}
    </div>

    <!-- Network profile -->
    <div style="padding:10px 14px;border-radius:8px;background:#111827;border:1px solid #1e2a3d;margin-bottom:18px;font-size:12px;color:#8896b0;line-height:1.6">
      <strong style="color:#e2e8f0">Network Assessment:</strong> ${netProfile}
    </div>

    ${r.network.allDomains.length>0?`
    <!-- Domains table -->
    <table>
      <thead>
        <tr>
          <th>Domain</th><th>TLD</th><th>Risk</th><th>C2 Signal</th><th>DGA Score</th><th>Indicators</th>
        </tr>
      </thead>
      <tbody>${domainsHtml}</tbody>
    </table>`:""
    }

    ${r.network.allIps.length>0?`
    <div style="margin-top:16px">
      <div class="label" style="margin-bottom:10px">IP Addresses Extracted</div>
      <table>
        <thead><tr><th>IP Address</th><th>Context</th></tr></thead>
        <tbody>${ipsHtml}</tbody>
      </table>
    </div>`:""
    }

    ${r.network.suspiciousPaths&&r.network.suspiciousPaths.length>0?`
    <div style="margin-top:16px">
      <div class="label" style="margin-bottom:10px">Suspicious Endpoint Paths</div>
      <div style="display:flex;flex-wrap:wrap;gap:7px">
        ${r.network.suspiciousPaths.map(p=>`
          <span style="padding:4px 12px;border-radius:7px;background:rgba(239,68,68,0.10);border:1px solid rgba(239,68,68,0.22);font-family:monospace;font-size:11px;color:#ef4444">${p}</span>
        `).join("")}
      </div>
    </div>`:""
    }
  </div>`:""

  }

  <!-- ═══ MITRE ATT&CK TECHNIQUES ══════════════════════════════════ -->
  ${r.behavior.mitreAttacks.length>0?`
  <div class="section" style="border-color:rgba(34,211,238,0.18)">
    <div class="section-title" style="color:#22d3ee">MITRE ATT&CK Techniques (${r.behavior.mitreAttacks.length})</div>
    <table>
      <thead>
        <tr>
          <th style="width:100px">Technique ID</th>
          <th>Technique Name</th>
          <th>Tactic</th>
          <th style="width:140px">Confidence</th>
          <th>Evidence / Rationale</th>
        </tr>
      </thead>
      <tbody>${mitreHtml}</tbody>
    </table>
    <div style="margin-top:14px;padding:10px 14px;background:#111827;border-radius:8px;font-size:11px;color:#4b5a73;border:1px solid #1e2a3d;line-height:1.7">
      <strong style="color:#8896b0">Analyst note:</strong> Technique mappings are derived from static analysis detection flags. 
      Confidence reflects the strength and corroboration of the triggering evidence. 
      All mappings should be validated with dynamic analysis or sandbox results before reporting.
    </div>
  </div>`:""

  }

  <!-- ═══ RECOMMENDED ACTIONS ════════════════════════════════════════ -->
  <div class="section">
    <div class="section-title">Recommended Actions</div>
    <ul style="list-style:none;display:flex;flex-direction:column;gap:4px">
      ${actionsHtml}
    </ul>
  </div>

  <!-- ═══ FOOTER ════════════════════════════════════════════════════ -->
  <div style="text-align:center;padding:24px 0 8px;font-size:11px;color:#4b5a73;border-top:1px solid #1e2a3d;margin-top:8px">
    Generated by <strong style="color:#6366f1">RAVEN Malware Analysis Platform</strong> · ${ts}
    ${sessionId?` · Session <code style="font-size:10px">${sessionId}</code>`:""}
    <div style="margin-top:4px;font-size:10px;color:#374151">
      This report is generated by automated static analysis. It is not a substitute for expert human review.
    </div>
  </div>

</div>
</body>
</html>`;
}


// ═══════════════════════════════════════════════════════════════
// GENERATE UI REPORT  — verdict-consistent transformation
// This is the core function that transforms the raw backend result
// into a UI-ready report object. All sections are calibrated to
// the final verdict so no contradictions appear in the interface.
// ═══════════════════════════════════════════════════════════════
function generateUIReport(rawResult, sessionFileName){
  if(!rawResult) return null;

  const scoring   = rawResult.scoring   || {};
  const intel     = rawResult.threat_intel || {};
  const score     = typeof intel.score==="number" ? intel.score : typeof scoring.score==="number" ? scoring.score : 0;
  const classification = intel.classification || scoring.classification || "";
  const riskMeta  = getRiskLevel(score, classification);
  const vLevel    = verdictLevel(riskMeta.level);  // 0=safe, 1=suspicious, 2=malicious
  const risk      = {...C.risk[riskMeta.level], level:riskMeta.level, desc:riskMeta.desc, ...C.risk[riskMeta.level]};

  const fileInfo    = rawResult.file_info   || {};
  const staticData  = rawResult.static_analysis || {};
  const peData      = rawResult.pe_analysis || {};
  const hashes      = fileInfo.hashes || rawResult.hashes || {};
  const fileName    = fileInfo.name || sessionFileName || "Unknown";
  const fileSize    = typeof fileInfo.size==="number" ? fileInfo.size : 0;

  const domains     = staticData.domain_analysis || staticData.domains_analysis || [];
  const ips         = Array.isArray(staticData.ips) ? staticData.ips : [];
  const networkRiskSummary = staticData.network_risk_summary || {};
  const ctx         = intel.context || scoring.context || {};
  const networkCtx  = ctx.network || {};
  const whitelistedRatio = networkCtx.whitelisted_ratio ||(intel.trust_decision?.network?.whitelisted_ratio)||0;

  // Network risk is verdict-aware
  const networkRisk = getNetworkRisk(domains, ips, whitelistedRatio, riskMeta.level);

  // ── Flags — filter internal bookkeeping entries ───────────────────────────
  const rawFlags = (intel.flags || scoring.flags || []).filter(f=>
    !f.startsWith("PACKING_SCORE") &&
    !f.startsWith("score_capped") &&
    !f.startsWith("SCORING_") &&
    !f.startsWith("MANUAL_REVIEW")
  );

  // ── Behaviors — verdict-gated ─────────────────────────────────────────────
  // Only show behaviors whose minVerdictLevel <= current verdict level.
  // This prevents SAFE verdicts from displaying alarming behavior cards.
  const behaviors = [];
  rawFlags.forEach(flag => {
    const mapped = BEHAVIOR_MAP[flag];
    if(mapped && !behaviors.find(b=>b.flag===flag)){
      const minLevel = mapped.minVerdictLevel ?? 0;
      if(minLevel <= vLevel){
        behaviors.push({...mapped, flag});
      }
    }
  });
  behaviors.sort((a,b)=>(SEV_ORDER[a.severity]||99)-(SEV_ORDER[b.severity]||99));

  // ── MITRE ATT&CK — verdict-gated ─────────────────────────────────────────
  // Only map MITRE techniques from flags that were shown as behaviors,
  // AND only for suspicious/malicious verdicts. SAFE files should not
  // display MITRE technique mappings as it implies confirmed threats.
  const mitreAttacks = [];
  if(vLevel >= 1){  // only suspicious or malicious
    rawFlags.forEach(flag => {
      const mapped = BEHAVIOR_MAP[flag];
      const minLevel = mapped?.minVerdictLevel ?? 0;
      if(minLevel <= vLevel){
        (MITRE_MAP[flag]||[]).forEach(m => {
          if(!mitreAttacks.find(x=>x.id===m.id))
            mitreAttacks.push({...m, triggeredBy:flag});
        });
      }
    });
  }

  // ── Human summary — prefer backend's verdict-consistent summary ───────────
  const humanSummary = intel.human_summary || scoring.human_summary || null;

  // ── Reasons list — calibrated to verdict ─────────────────────────────────
  let reasons = [];
  if(humanSummary?.reasons?.length > 0){
    // Use the backend-generated, verdict-calibrated reasons
    reasons = humanSummary.reasons;
  } else if(behaviors.length > 0 && vLevel >= 1){
    // For suspicious/malicious: derive from visible behaviors
    reasons = behaviors.map(b => b.text);
  } else if(score >= 40 && vLevel >= 1){
    const expls = intel.explanations || scoring.explanations || [];
    const rel   = expls.filter(e => e.includes("[STRONG]")||e.includes("[DEFINITIVE]"));
    reasons     = rel.length>0 ? rel.map(e=>e.replace(/^\[.*?\]\s*/,"")) : ["Unusual patterns detected — manual review suggested"];
  } else {
    // SAFE verdict — provide reassuring language only
    reasons = ["No significant suspicious behavior was detected — file appears safe to use."];
    if(domains.length > 0 && whitelistedRatio >= 0.80)
      reasons.push(`Network references (${domains.length} total) are predominantly recognised, whitelisted infrastructure.`);
    if(domains.length > 0 && whitelistedRatio < 0.80 && whitelistedRatio >= 0.50)
      reasons.push(`Network references detected (${domains.length} total) — no confirmed suspicious indicators found.`);
  }

  // ── Risk factors panel ────────────────────────────────────────────────────
  // For SAFE verdict: show positive (green) factors, not alarming red ones
  const riskFactors = [];
  if(vLevel >= 1){
    // Suspicious/malicious: show behavior contributions as risk factors
    behaviors.forEach(b => riskFactors.push({text:b.text, delta:b.score, positive:false, flag:b.flag}));
  }
  if(score < 40 && behaviors.length === 0){
    riskFactors.push({text:"No malicious signatures detected", delta:15, positive:true});
    if(whitelistedRatio >= 0.70 && domains.length > 0)
      riskFactors.push({text:"Network connections are predominantly whitelisted", delta:10, positive:true});
  }

  // ── Technical data ────────────────────────────────────────────────────────
  const ctxIdentity    = ctx.identity       || {};
  const ctxPE          = ctx.pe             || {};
  const ctxSections    = ctx.sections       || {};
  const ctxYara        = ctx.yara           || {};
  const ctxApiAnalysis = ctx.api_analysis   || {};
  const yaraMatches    = staticData.yara_matches || ctxYara.matches?.map(m=>({rule_name:m})) || [];

  // ── Confidence ────────────────────────────────────────────────────────────
  const confidence = computeConfidence(rawResult, score, behaviors, yaraMatches, domains);

  const trustDecision = intel.trust_decision || {};
  const trustTier     = trustDecision.tier || null;

  return {
    score, risk, classification, confidence, trustTier, humanSummary,
    file: {
      name: fileName,
      size: formatBytes(fileSize),
      rawSize: fileSize,
      type: getFileTypeDescription(fileName),
      hashes,
    },
    network: {
      totalConnections: domains.length + ips.length,
      domainCount: domains.length,
      ipCount: ips.length,
      risk: networkRisk,
      whitelistedRatio,
      domains: domains.slice(0,5),
      allDomains: domains,
      allIps: ips,
      riskSummary: networkRiskSummary,
      urls: networkRiskSummary.urls_detected || 0,
      suspiciousPaths: networkRiskSummary.suspicious_paths || [],
      expertIocTable: networkRiskSummary.expert_ioc_table || [],
      rawIndicators: networkRiskSummary.raw_indicators || [],
    },
    behavior: {
      behaviors,
      reasons,
      flags: rawFlags,
      mitreAttacks,
      riskFactors,
      hasThreats: vLevel >= 1,
      explanations: intel.explanations || scoring.explanations || [],
    },
    technical: {
      apis: staticData.apis || ctxApiAnalysis.hits?.map(h=>h.normalized) || [],
      apiTierCounts: ctxApiAnalysis.tier_counts || {},
      strings: staticData.strings || [],
      yaraMatches,
      peAnalysis: peData,
      stringAnalysis: staticData.string_analysis || {},
      ipMetadata: staticData.ip_metadata || {},
      peEntropy: ctxPE.entropy || 0,
      peStructureOk: ctxPE.structure_ok !== false,
      stringObfuscated: ctxPE.string_obfuscated || false,
      sectionCount: ctxSections.count || peData?.sections?.length || 0,
      sectionAnomalyCount: ctxSections.anomaly_count || 0,
      entryPoint: peData?.optional_header?.address_of_entry_point || peData?.entry_point || null,
      imageBase: peData?.optional_header?.image_base || null,
      publisherTrusted: ctxIdentity.publisher_trusted || false,
      reputationStatus: ctxIdentity.reputation_status || "unknown",
      trustScore: ctxIdentity.trust_score || 0,
    },
    raw: rawResult,
  };
}

// ═══════════════════════════════════════════════════════════════
// SCAN PHASES
// ═══════════════════════════════════════════════════════════════
const SCAN_PHASES=[
  {id:"upload",  label:"File Upload",        icon:"fa-cloud-arrow-up", range:[0,10]  },
  {id:"static",  label:"Static Analysis",     icon:"fa-microchip",      range:[10,30] },
  {id:"pe",      label:"PE Inspection",        icon:"fa-file-binary",    range:[30,55] },
  {id:"strings", label:"String Extraction",    icon:"fa-font",           range:[55,65] },
  {id:"network", label:"Network Correlation",  icon:"fa-globe",          range:[65,80] },
  {id:"behavior",label:"Behavioral Analysis",  icon:"fa-brain",          range:[80,90] },
  {id:"yara",    label:"YARA Engine",          icon:"fa-virus",          range:[90,96] },
  {id:"scoring", label:"Threat Scoring",       icon:"fa-chart-bar",      range:[96,100]},
];

// ═══════════════════════════════════════════════════════════════
// COMMAND PALETTE DATA
// ═══════════════════════════════════════════════════════════════
const CMD_ITEMS=[
  {label:"Go to Dashboard",         icon:"fa-chart-pie",         action:"nav:dashboard"},
  {label:"Go to Network View",      icon:"fa-globe",             action:"nav:network"  },
  {label:"Go to Behavior Analysis", icon:"fa-brain",             action:"nav:behavior" },
  {label:"Go to YARA Analysis",     icon:"fa-virus",             action:"nav:yara"     },
  {label:"Go to MITRE ATT&CK",     icon:"fa-crosshairs",        action:"nav:mitre"    },
  {label:"Go to Timeline",          icon:"fa-clock-rotate-left", action:"nav:timeline" },
  {label:"Go to Scan History",      icon:"fa-history",           action:"nav:history"  },
  {label:"Upload File",             icon:"fa-cloud-arrow-up",    action:"upload"       },
  {label:"Toggle Expert Mode",      icon:"fa-user-gear",         action:"toggleExpert" },
  {label:"Save HTML Report",        icon:"fa-download",          action:"save"         },
  {label:"Why Was This Flagged?",   icon:"fa-circle-question",   action:"whyFlagged"   },
  {label:"Quarantine Threat",       icon:"fa-lock",              action:"quarantine"   },
  {label:"Remove Threat File",      icon:"fa-trash-can",         action:"removeThreat" },
  {label:"Clear Results",           icon:"fa-trash-can",         action:"clear"        },
];

// ═══════════════════════════════════════════════════════════════
// UTILITY COMPONENTS
// ═══════════════════════════════════════════════════════════════
function CopyButton({value,label=""}){
  const[copied,setCopied]=useState(false);
  const copy=(e)=>{
    e.stopPropagation();
    navigator.clipboard?.writeText(value).then(()=>{setCopied(true);setTimeout(()=>setCopied(false),1800);});
  };
  return(
    <button className={`copy-btn${copied?" copied":""}`} onClick={copy} data-tip={copied?"Copied!":"Copy"} style={{marginLeft:4}}>
      <i className={`fa-solid ${copied?"fa-check":"fa-copy"}`}></i>
      {label&&<span style={{marginLeft:3}}>{label}</span>}
    </button>
  );
}

function SevPill({severity}){
  return(
    <span className={`sev-${severity||"info"}`}
      style={{fontSize:10,fontWeight:700,padding:"2px 8px",borderRadius:20,
        textTransform:"uppercase",letterSpacing:0.4,fontFamily:"var(--mono)"}}>
      {severity||"info"}
    </span>
  );
}

function MitreBadge({id,name}){
  return(
    <span className="mitre-badge" data-tip={name} style={{display:"inline-flex",alignItems:"center",gap:4}}>
      {id}
    </span>
  );
}

function Collapsible({title,icon,children,accentColor,defaultOpen=false,badge}){
  const[open,setOpen]=useState(defaultOpen);
  const color=accentColor||C.primary;
  return(
    <div style={{border:`1px solid ${color}25`,borderRadius:8,overflow:"hidden",marginTop:12}}>
      <button onClick={()=>setOpen(o=>!o)}
        style={{width:"100%",display:"flex",alignItems:"center",justifyContent:"space-between",
          padding:"9px 14px",background:`${color}0d`,border:"none",cursor:"pointer",fontFamily:"inherit"}}>
        <span style={{display:"flex",alignItems:"center",gap:8,fontSize:11,color,textTransform:"uppercase",letterSpacing:1.2,fontWeight:700}}>
          <i className={`fa-solid ${icon}`}></i> {title}
          {badge!=null&&<span style={{background:`${color}20`,color,padding:"1px 7px",borderRadius:10,fontSize:10}}>{badge}</span>}
        </span>
        <i className={`fa-solid fa-chevron-${open?"up":"down"}`} style={{color,fontSize:9}}></i>
      </button>
      {open&&<div style={{padding:"12px 14px",background:C.bg,borderTop:`1px solid ${color}15`}} className="animate-fast">{children}</div>}
    </div>
  );
}

function SkeletonCard({h=120}){
  return <div className="skeleton" style={{height:h,borderRadius:12,marginBottom:16}}></div>;
}

// ═══════════════════════════════════════════════════════════════
// RADIAL RISK SCORE
// ═══════════════════════════════════════════════════════════════
function RadialScore({score,risk}){
  const[animated,setAnimated]=useState(0);
  useEffect(()=>{const t=setTimeout(()=>setAnimated(score),100);return()=>clearTimeout(t);},[score]);
  const R=58,circ=2*Math.PI*R;
  const offset=circ-(animated/100)*circ;
  const color=risk.level==="dangerous"?C.red:risk.level==="suspicious"?C.yellow:C.green;
  return(
    <div style={{position:"relative",width:148,height:148,flexShrink:0}}>
      <svg width={148} height={148} className="radial-progress">
        <circle cx={74} cy={74} r={R} fill="none" stroke={C.border2} strokeWidth={8}/>
        <circle cx={74} cy={74} r={R} fill="none" stroke={`${color}20`} strokeWidth={14}/>
        <circle cx={74} cy={74} r={R} fill="none" stroke={color} strokeWidth={8}
          strokeLinecap="round" strokeDasharray={circ} strokeDashoffset={offset}
          transform="rotate(-90 74 74)"
          style={{filter:`drop-shadow(0 0 6px ${color})`,transition:"stroke-dashoffset 1.2s cubic-bezier(0.4,0,0.2,1)"}}/>
      </svg>
      <div style={{position:"absolute",inset:0,display:"flex",flexDirection:"column",alignItems:"center",justifyContent:"center"}}>
        <div style={{fontSize:34,fontWeight:900,color,fontFamily:"var(--heading)",letterSpacing:-1,lineHeight:1}}>{animated}</div>
        <div style={{fontSize:10,color:C.textDim,textTransform:"uppercase",letterSpacing:1.5,fontWeight:600,marginTop:3}}>Risk Score</div>
      </div>
    </div>
  );
}

// ═══════════════════════════════════════════════════════════════
// CONFIDENCE GAUGE
// ═══════════════════════════════════════════════════════════════
function ConfidenceGauge({confidence}){
  const[anim,setAnim]=useState(0);
  useEffect(()=>{const t=setTimeout(()=>setAnim(confidence),200);return()=>clearTimeout(t);},[confidence]);
  const pct=Math.round(anim*100);
  const color=pct>=80?C.green:pct>=50?C.yellow:C.textMuted;
  const label=pct>=80?"High":pct>=50?"Medium":"Low";
  return(
    <div style={{padding:"14px 16px",background:C.surface2,borderRadius:10,border:`1px solid ${C.border}`}}>
      <div style={{fontSize:10,color:C.textDim,textTransform:"uppercase",letterSpacing:1.2,fontWeight:700,marginBottom:10}}>
        Confidence Level
      </div>
      <div style={{display:"flex",alignItems:"center",gap:12}}>
        <div style={{flex:1}}>
          <div style={{height:8,background:C.border,borderRadius:4,overflow:"hidden"}}>
            <div style={{height:"100%",width:`${pct}%`,background:`linear-gradient(90deg,${color}80,${color})`,
              borderRadius:4,transition:"width 1s cubic-bezier(0.4,0,0.2,1)",
              boxShadow:`0 0 8px ${color}50`}}></div>
          </div>
        </div>
        <div style={{textAlign:"right",minWidth:80}}>
          <span style={{fontSize:18,fontWeight:800,color,fontFamily:"var(--heading)"}}>{pct}%</span>
          <span style={{fontSize:11,color:C.textDim,marginLeft:6}}>{label}</span>
        </div>
      </div>
      <div style={{marginTop:8,fontSize:11,color:C.textDim}}>
        Based on entropy, APIs, network indicators, PE structure & YARA signatures
      </div>
    </div>
  );
}

// ═══════════════════════════════════════════════════════════════
// FINAL VERDICT CARD
// ═══════════════════════════════════════════════════════════════
function FinalVerdictCard({report,onWhyFlagged,onQuarantine,onRemove,sessionId,onSave}){
  const{score,risk,classification,confidence,file}=report;
  const[showBanner,setShowBanner]=useState(false);
  const confPct=Math.round((confidence||0)*100);
  const confLabel=confPct>=80?"High":confPct>=50?"Medium":"Low";
  const confColor=confPct>=80?C.green:confPct>=50?C.yellow:C.textMuted;
  const glowClass=risk.level==="dangerous"?"glow-danger":risk.level==="suspicious"?"glow-warn":"glow-safe";
  useEffect(()=>{const t=setTimeout(()=>setShowBanner(true),80);return()=>clearTimeout(t);},[score]);

  // Derive a clean classification label
  const classLabel = classification || (risk.level==="dangerous"?"MALICIOUS":risk.level==="suspicious"?"SUSPICIOUS":"BENIGN / LOW RISK");

  return(
    <div className={`card-hover ${glowClass}`}
      style={{background:C.surface,borderRadius:14,padding:"28px 28px 22px",
        border:`2px solid ${risk.icon}30`,position:"relative",overflow:"hidden",
        animation:"fadeIn 0.5s ease-out forwards",opacity:showBanner?1:0,
        transition:"opacity 0.4s ease"}}>
      <div style={{position:"absolute",top:-80,right:-80,width:220,height:220,
        borderRadius:"50%",background:risk.glow,opacity:0.1,filter:"blur(50px)",pointerEvents:"none"}}/>
      <div style={{position:"absolute",bottom:0,left:0,right:0,height:3,
        background:`linear-gradient(90deg,transparent,${risk.icon}60,transparent)`}}/>

      <div style={{fontSize:10,color:C.textDim,textTransform:"uppercase",letterSpacing:2.5,
        fontWeight:700,marginBottom:14,display:"flex",alignItems:"center",gap:8}}>
        <i className="fa-solid fa-shield-halved" style={{color:risk.icon}}/>
        Final Verdict
        <div style={{marginLeft:"auto",display:"flex",alignItems:"center",gap:6,
          background:`${confColor}12`,padding:"3px 10px",borderRadius:20,
          border:`1px solid ${confColor}25`}}>
          <i className="fa-solid fa-gauge-simple" style={{color:confColor,fontSize:10}}/>
          <span style={{fontSize:10,color:confColor,fontWeight:700}}>
            {confLabel} Confidence · {confPct}%
          </span>
        </div>
      </div>

      <div style={{display:"flex",alignItems:"center",gap:24}}>
        <RadialScore score={score} risk={risk}/>
        <div style={{flex:1}}>
          <div style={{fontSize:36,fontWeight:900,color:risk.text,letterSpacing:-1.5,
            fontFamily:"var(--heading)",lineHeight:1,display:"flex",alignItems:"center",gap:12}}>
            <span style={{fontSize:32}}>{risk.emoji}</span>
            {risk.label.toUpperCase()}
          </div>
          <div style={{display:"flex",flexWrap:"wrap",gap:6,marginTop:10}}>
            <span style={{padding:"4px 12px",borderRadius:6,background:`${risk.icon}15`,
              color:risk.text,fontSize:11,fontWeight:700,border:`1px solid ${risk.border}40`,
              fontFamily:"var(--mono)"}}>
              {classLabel}
            </span>
          </div>
          <p style={{marginTop:10,fontSize:13,color:C.textMuted,lineHeight:1.6,maxWidth:440}}>
            {risk.desc}
          </p>
          {/* Human summary sentence */}
          {report.humanSummary?.verdict_sentence&&(
            <p style={{marginTop:6,fontSize:12,color:C.textDim,lineHeight:1.5,maxWidth:440,fontStyle:"italic"}}>
              {report.humanSummary.verdict_sentence}
            </p>
          )}
          <div style={{display:"flex",flexWrap:"wrap",gap:8,marginTop:16}}>
            <button onClick={onWhyFlagged}
              style={{display:"flex",alignItems:"center",gap:7,padding:"8px 16px",
                borderRadius:8,border:`1px solid ${C.primary}40`,
                background:`${C.primary}12`,color:C.primary,
                fontSize:12,fontWeight:700,cursor:"pointer",fontFamily:"inherit",
                transition:"all 0.2s"}}
              onMouseEnter={e=>{e.currentTarget.style.background=`${C.primary}22`;}}
              onMouseLeave={e=>{e.currentTarget.style.background=`${C.primary}12`;}}>
              <i className="fa-solid fa-circle-question"/>
              Why Was This Flagged?
            </button>
            {risk.level!=="safe"&&(
              <>
                <button onClick={onQuarantine}
                  style={{display:"flex",alignItems:"center",gap:7,padding:"8px 16px",
                    borderRadius:8,border:`1px solid ${C.yellow}40`,
                    background:`${C.yellow}10`,color:C.yellow,
                    fontSize:12,fontWeight:700,cursor:"pointer",fontFamily:"inherit",
                    transition:"all 0.2s"}}
                  onMouseEnter={e=>{e.currentTarget.style.background=`${C.yellow}20`;}}
                  onMouseLeave={e=>{e.currentTarget.style.background=`${C.yellow}10`;}}>
                  <i className="fa-solid fa-lock"/>
                  Quarantine Threat
                </button>
                <button onClick={onRemove}
                  style={{display:"flex",alignItems:"center",gap:7,padding:"8px 16px",
                    borderRadius:8,border:`1px solid ${C.red}40`,
                    background:`${C.red}10`,color:C.red,
                    fontSize:12,fontWeight:700,cursor:"pointer",fontFamily:"inherit",
                    transition:"all 0.2s"}}
                  onMouseEnter={e=>{e.currentTarget.style.background=`${C.red}20`;}}
                  onMouseLeave={e=>{e.currentTarget.style.background=`${C.red}10`;}}>
                  <i className="fa-solid fa-trash-can"/>
                  Remove Threat
                </button>
              </>
            )}
            <button onClick={onSave}
              style={{display:"flex",alignItems:"center",gap:7,padding:"8px 16px",
                borderRadius:8,border:`1px solid ${C.border2}`,
                background:"transparent",color:C.textMuted,
                fontSize:12,fontWeight:700,cursor:"pointer",fontFamily:"inherit",
                transition:"all 0.2s",marginLeft:"auto"}}
              onMouseEnter={e=>{e.currentTarget.style.color=C.text;}}
              onMouseLeave={e=>{e.currentTarget.style.color=C.textMuted;}}>
              <i className="fa-solid fa-download"/>
              Save Report
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

// ═══════════════════════════════════════════════════════════════
// WHY FLAGGED MODAL  — verdict-consistent content
// ═══════════════════════════════════════════════════════════════
function WhyFlaggedModal({report,onClose}){
  if(!report) return null;
  const{behavior,risk,score,technical,humanSummary}=report;
  const isSafe = risk.level==="safe";

  return(
    <div className="drawer-overlay" style={{zIndex:600,display:"flex",alignItems:"center",justifyContent:"center"}}
      onClick={onClose}>
      <div style={{width:"min(620px,96vw)",background:C.surface,borderRadius:14,
        border:`1px solid ${C.border2}`,boxShadow:"0 24px 80px rgba(0,0,0,0.7)",
        maxHeight:"88vh",overflow:"hidden",display:"flex",flexDirection:"column",
        animation:"slideInUp 0.22s ease-out"}}
        onClick={e=>e.stopPropagation()}>
        <div style={{padding:"20px 24px",borderBottom:`1px solid ${C.border}`,
          display:"flex",alignItems:"center",justifyContent:"space-between",flexShrink:0}}>
          <div style={{display:"flex",alignItems:"center",gap:12}}>
            <div style={{width:36,height:36,borderRadius:10,background:`${risk.icon}15`,
              display:"flex",alignItems:"center",justifyContent:"center",color:risk.icon,fontSize:16}}>
              <i className="fa-solid fa-circle-question"/>
            </div>
            <div>
              <div style={{fontSize:15,fontWeight:800,color:C.text,fontFamily:"var(--heading)"}}>
                Why Was This Flagged?
              </div>
              <div style={{fontSize:11,color:C.textDim,marginTop:2}}>
                Transparent threat detection reasoning
              </div>
            </div>
          </div>
          <button onClick={onClose}
            style={{background:"none",border:"none",color:C.textDim,fontSize:20,cursor:"pointer",padding:6}}>
            <i className="fa-solid fa-xmark"/>
          </button>
        </div>
        <div style={{overflowY:"auto",padding:"20px 24px",display:"flex",flexDirection:"column",gap:14}}>
          {/* Verdict summary */}
          <div style={{padding:"14px 16px",borderRadius:10,
            background:isSafe?`${C.green}08`:`${risk.icon}08`,
            border:`1px solid ${isSafe?C.green+"18":risk.icon+"15"}`}}>
            <div style={{fontSize:12,fontWeight:700,color:risk.text,marginBottom:6}}>
              {risk.emoji} {risk.label} — Score {score}/100
            </div>
            <p style={{fontSize:13,color:C.textMuted,lineHeight:1.6,margin:0}}>{risk.desc}</p>
            {humanSummary?.verdict_sentence&&(
              <p style={{fontSize:12,color:C.textDim,lineHeight:1.5,margin:"8px 0 0",fontStyle:"italic"}}>
                {humanSummary.verdict_sentence}
              </p>
            )}
          </div>

          {/* Detection reasons */}
          <div>
            <div style={{fontSize:10,color:C.textDim,textTransform:"uppercase",
              letterSpacing:1.5,fontWeight:700,marginBottom:10}}>
              {isSafe?"Analysis Summary":"Detection Reasons"}
            </div>
            {behavior.reasons.map((reason,i)=>(
              <div key={i} style={{display:"flex",alignItems:"flex-start",gap:10,
                padding:"10px 14px",borderRadius:8,marginBottom:6,
                background:isSafe?`${C.green}06`:`${risk.icon}05`,
                border:`1px solid ${isSafe?C.green+"15":risk.icon+"12"}`}}>
                <i className={`fa-solid ${isSafe?"fa-check":"fa-circle-info"}`}
                  style={{color:isSafe?C.green:C.textMuted,marginTop:2,flexShrink:0}}/>
                <span style={{fontSize:13,color:C.text,lineHeight:1.6}}>{reason}</span>
              </div>
            ))}
            {humanSummary?.context_note&&(
              <div style={{padding:"10px 14px",borderRadius:8,marginTop:4,
                background:C.surface2,border:`1px solid ${C.border}`}}>
                <i className="fa-solid fa-circle-info" style={{color:C.primary,marginRight:8}}/>
                <span style={{fontSize:12,color:C.textDim,fontStyle:"italic"}}>{humanSummary.context_note}</span>
              </div>
            )}
          </div>

          {/* Behaviors — only shown for suspicious/malicious */}
          {behavior.behaviors.length>0&&(
            <div>
              <div style={{fontSize:10,color:C.textDim,textTransform:"uppercase",
                letterSpacing:1.5,fontWeight:700,marginBottom:10}}>
                Detected Indicators ({behavior.behaviors.length})
              </div>
              {behavior.behaviors.slice(0,8).map((b,i)=>{
                const bc=b.severity==="critical"?C.red:b.severity==="high"?C.orange:b.severity==="medium"?C.yellow:C.green;
                return(
                  <div key={i} style={{display:"flex",alignItems:"center",gap:10,
                    padding:"9px 12px",borderRadius:8,marginBottom:5,
                    background:`${bc}06`,border:`1px solid ${bc}18`}}>
                    <i className={`fa-solid ${b.icon}`} style={{color:bc,fontSize:14,width:20,textAlign:"center"}}/>
                    <span style={{flex:1,fontSize:13,color:C.text}}>{b.text}</span>
                    <SevPill severity={b.severity}/>
                  </div>
                );
              })}
            </div>
          )}

          {/* YARA — only shown when matches exist */}
          {technical.yaraMatches.length>0&&(
            <div style={{padding:"12px 14px",borderRadius:10,
              background:`${C.red}06`,border:`1px solid ${C.red}20`}}>
              <div style={{fontSize:11,color:C.red,fontWeight:700,
                textTransform:"uppercase",letterSpacing:1,marginBottom:6}}>
                <i className="fa-solid fa-virus" style={{marginRight:6}}/>
                YARA Signature Matches ({technical.yaraMatches.length})
              </div>
              <div style={{display:"flex",flexWrap:"wrap",gap:5}}>
                {technical.yaraMatches.slice(0,6).map((m,i)=>(
                  <span key={i} style={{padding:"3px 8px",borderRadius:5,
                    background:`${C.red}15`,color:C.red,
                    border:`1px solid ${C.red}25`,fontSize:11,
                    fontFamily:"var(--mono)",fontWeight:600}}>
                    {m.rule_name||m}
                  </span>
                ))}
                {technical.yaraMatches.length>6&&(
                  <span style={{fontSize:11,color:C.textDim}}>+{technical.yaraMatches.length-6} more</span>
                )}
              </div>
            </div>
          )}

          {/* Technical details */}
          {technical.peEntropy>0&&(
            <div style={{display:"grid",gridTemplateColumns:"1fr 1fr",gap:10}}>
              <div style={{padding:"10px 12px",borderRadius:8,
                background:technical.peEntropy>7.2?`${C.red}08`:C.surface2,
                border:`1px solid ${technical.peEntropy>7.2?C.red+"25":C.border}`}}>
                <div style={{fontSize:9,color:C.textDim,textTransform:"uppercase",
                  letterSpacing:1,fontWeight:700,marginBottom:4}}>PE Entropy</div>
                <div style={{fontSize:18,fontWeight:800,
                  color:technical.peEntropy>7.2?C.red:C.text,fontFamily:"var(--mono)"}}>
                  {technical.peEntropy.toFixed(3)}
                  {technical.peEntropy>7.2&&<span style={{fontSize:11,color:C.red,marginLeft:6}}> — Elevated</span>}
                </div>
              </div>
              <div style={{padding:"10px 12px",borderRadius:8,background:C.surface2,border:`1px solid ${C.border}`}}>
                <div style={{fontSize:9,color:C.textDim,textTransform:"uppercase",
                  letterSpacing:1,fontWeight:700,marginBottom:4}}>PE Structure</div>
                <div style={{fontSize:18,fontWeight:800,
                  color:technical.peStructureOk?C.green:C.red,fontFamily:"var(--mono)"}}>
                  {technical.peStructureOk?"Valid":"Anomalous"}
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

// ═══════════════════════════════════════════════════════════════
// RECOMMENDED ACTIONS PANEL
// ═══════════════════════════════════════════════════════════════
function RecommendedActionsPanel({report,onQuarantine,onRemove}){
  const hasYara=report.technical.yaraMatches.length>0;
  const hasC2=report.behavior.flags.some(f=>["BEACONING_PATTERN","C2_COMMAND_CONTROL","DGA_BEACONING"].includes(f));
  const actions=getRecommendedActions(report.risk.level,report.score,hasYara,hasC2);
  const accentColor=report.risk.level==="dangerous"?C.red:report.risk.level==="suspicious"?C.yellow:C.green;

  return(
    <div style={{background:C.surface,borderRadius:12,padding:"22px 24px",
      border:`1px solid ${accentColor}25`}} className="card-hover">
      <div style={{display:"flex",alignItems:"center",gap:10,marginBottom:16}}>
        <div style={{width:32,height:32,borderRadius:8,background:`${accentColor}15`,
          display:"flex",alignItems:"center",justifyContent:"center",color:accentColor}}>
          <i className="fa-solid fa-shield-halved"/>
        </div>
        <span style={{fontSize:15,fontWeight:700,color:C.text,fontFamily:"var(--heading)"}}>
          Recommended Actions
        </span>
      </div>
      <div style={{display:"flex",flexDirection:"column",gap:8}}>
        {actions.map((action,i)=>(
          <div key={i} style={{display:"flex",alignItems:"center",gap:12,
            padding:"10px 14px",borderRadius:8,
            background:`${action.color}08`,border:`1px solid ${action.color}18`}}>
            <div style={{width:28,height:28,borderRadius:8,flexShrink:0,
              background:`${action.color}15`,display:"flex",alignItems:"center",
              justifyContent:"center",color:action.color,fontSize:12}}>
              <i className={`fa-solid ${action.icon}`}/>
            </div>
            <span style={{fontSize:13,color:C.text,flex:1}}>{action.text}</span>
          </div>
        ))}
      </div>
      {report.risk.level!=="safe"&&(
        <div style={{display:"flex",gap:10,marginTop:16,paddingTop:14,
          borderTop:`1px solid ${C.border}`}}>
          <button onClick={onQuarantine}
            style={{flex:1,display:"flex",alignItems:"center",justifyContent:"center",gap:8,
              padding:"9px 0",borderRadius:8,
              border:`1px solid ${C.yellow}40`,background:`${C.yellow}12`,
              color:C.yellow,fontSize:12,fontWeight:700,cursor:"pointer",fontFamily:"inherit",
              transition:"all 0.2s"}}
            onMouseEnter={e=>e.currentTarget.style.background=`${C.yellow}22`}
            onMouseLeave={e=>e.currentTarget.style.background=`${C.yellow}12`}>
            <i className="fa-solid fa-lock"/>Quarantine
          </button>
          <button onClick={onRemove}
            style={{flex:1,display:"flex",alignItems:"center",justifyContent:"center",gap:8,
              padding:"9px 0",borderRadius:8,
              border:`1px solid ${C.red}40`,background:`${C.red}10`,
              color:C.red,fontSize:12,fontWeight:700,cursor:"pointer",fontFamily:"inherit",
              transition:"all 0.2s"}}
            onMouseEnter={e=>e.currentTarget.style.background=`${C.red}22`}
            onMouseLeave={e=>e.currentTarget.style.background=`${C.red}10`}>
            <i className="fa-solid fa-trash-can"/>Remove
          </button>
        </div>
      )}
    </div>
  );
}

// ═══════════════════════════════════════════════════════════════
// TOAST NOTIFICATIONS
// ═══════════════════════════════════════════════════════════════
function Toast({message,type,onDismiss}){
  useEffect(()=>{
    const t=setTimeout(()=>onDismiss(),4500);
    return()=>clearTimeout(t);
  },[onDismiss]);
  const color=type==="success"?C.green:type==="error"?C.red:type==="warning"?C.yellow:C.primary;
  const icon=type==="success"?"fa-check-circle":type==="error"?"fa-circle-xmark":
    type==="warning"?"fa-triangle-exclamation":"fa-circle-info";
  return(
    <div style={{display:"flex",alignItems:"center",gap:12,padding:"12px 16px",
      background:C.surface,border:`1px solid ${color}40`,borderRadius:10,
      boxShadow:`0 8px 32px rgba(0,0,0,0.5),0 0 16px ${color}15`,
      animation:"slideInUp 0.25s ease-out",minWidth:280,maxWidth:400,cursor:"pointer"}}
      onClick={onDismiss}>
      <i className={`fa-solid ${icon}`} style={{color,fontSize:16,flexShrink:0}}/>
      <span style={{fontSize:13,color:C.text,flex:1,lineHeight:1.4}}>{message}</span>
      <button style={{background:"none",border:"none",color:C.textDim,cursor:"pointer",
        fontSize:14,padding:2,flexShrink:0}}>
        <i className="fa-solid fa-xmark"/>
      </button>
    </div>
  );
}

function ToastContainer({toasts,removeToast}){
  if(!toasts.length) return null;
  return(
    <div style={{position:"fixed",bottom:24,right:24,zIndex:9998,
      display:"flex",flexDirection:"column-reverse",gap:8}}>
      {toasts.map(t=>(
        <Toast key={t.id} message={t.message} type={t.type} onDismiss={()=>removeToast(t.id)}/>
      ))}
    </div>
  );
}

// ═══════════════════════════════════════════════════════════════
// CONFIRM MODAL
// ═══════════════════════════════════════════════════════════════
function ConfirmModal({title,message,confirmLabel,confirmColor,onConfirm,onCancel}){
  return(
    <div className="drawer-overlay" style={{zIndex:700,display:"flex",alignItems:"center",justifyContent:"center"}}
      onClick={onCancel}>
      <div style={{width:"min(420px,94vw)",background:C.surface,borderRadius:14,
        border:`1px solid ${C.border2}`,boxShadow:"0 24px 80px rgba(0,0,0,0.7)",
        padding:"28px 28px 22px",animation:"slideInUp 0.2s ease-out"}}
        onClick={e=>e.stopPropagation()}>
        <div style={{display:"flex",alignItems:"center",gap:12,marginBottom:16}}>
          <div style={{width:38,height:38,borderRadius:10,background:`${confirmColor||C.red}15`,
            display:"flex",alignItems:"center",justifyContent:"center",fontSize:18}}>
            <i className="fa-solid fa-triangle-exclamation" style={{color:confirmColor||C.red}}/>
          </div>
          <div style={{fontSize:16,fontWeight:800,color:C.text,fontFamily:"var(--heading)"}}>{title}</div>
        </div>
        <p style={{fontSize:14,color:C.textMuted,lineHeight:1.6,marginBottom:24}}>{message}</p>
        <div style={{display:"flex",gap:10}}>
          <button onClick={onCancel}
            style={{flex:1,padding:"10px 0",borderRadius:8,border:`1px solid ${C.border2}`,
              background:"transparent",color:C.textMuted,fontSize:13,fontWeight:700,
              cursor:"pointer",fontFamily:"inherit"}}>
            Cancel
          </button>
          <button onClick={onConfirm}
            style={{flex:1,padding:"10px 0",borderRadius:8,border:"none",
              background:confirmColor||C.red,color:"#fff",fontSize:13,fontWeight:700,
              cursor:"pointer",fontFamily:"inherit",
              boxShadow:`0 0 16px ${(confirmColor||C.red)}40`}}>
            {confirmLabel||"Confirm"}
          </button>
        </div>
      </div>
    </div>
  );
}

// ═══════════════════════════════════════════════════════════════
// SCAN HISTORY VIEW
// ═══════════════════════════════════════════════════════════════
function ScanHistoryView({history,onRestore,onClear}){
  if(!history.length){
    return(
      <div style={{display:"flex",flexDirection:"column",gap:18}} className="animate-fade">
        <div style={{background:C.surface,borderRadius:12,padding:60,border:`1px solid ${C.border}`,
          textAlign:"center"}}>
          <i className="fa-solid fa-clock-rotate-left" style={{fontSize:48,color:C.textDim,marginBottom:16,opacity:0.4}}/>
          <h3 style={{color:C.text,marginBottom:8,fontSize:18,fontFamily:"var(--heading)"}}>No Scan History</h3>
          <p style={{color:C.textMuted,fontSize:14}}>Completed scans will appear here automatically.</p>
        </div>
      </div>
    );
  }
  return(
    <div style={{display:"flex",flexDirection:"column",gap:18}} className="animate-fade stagger">
      <div style={{background:C.surface,borderRadius:12,padding:"22px 24px",
        border:`1px solid ${C.border}`}}>
        <div style={{display:"flex",alignItems:"center",justifyContent:"space-between",marginBottom:18}}>
          <div style={{display:"flex",alignItems:"center",gap:10}}>
            <div style={{width:32,height:32,borderRadius:8,background:`${C.primary}15`,
              display:"flex",alignItems:"center",justifyContent:"center",color:C.primary}}>
              <i className="fa-solid fa-history"/>
            </div>
            <div>
              <div style={{fontSize:15,fontWeight:700,color:C.text,fontFamily:"var(--heading)"}}>
                Scan History
              </div>
              <div style={{fontSize:11,color:C.textDim,marginTop:2}}>
                {history.length} scan{history.length!==1?"s":""} in this session
              </div>
            </div>
          </div>
          <button onClick={onClear}
            style={{display:"flex",alignItems:"center",gap:6,padding:"7px 14px",
              borderRadius:8,border:`1px solid ${C.border}`,background:"transparent",
              color:C.textDim,fontSize:12,fontWeight:600,cursor:"pointer",fontFamily:"inherit"}}>
            <i className="fa-solid fa-trash-can" style={{fontSize:11}}/>Clear History
          </button>
        </div>
        <div style={{display:"flex",flexDirection:"column",gap:8}}>
          {history.map((item)=>{
            const riskColor=item.riskLevel==="dangerous"?C.red:item.riskLevel==="suspicious"?C.yellow:C.green;
            const riskEmoji=item.riskLevel==="dangerous"?"🔴":item.riskLevel==="suspicious"?"🟡":"🟢";
            return(
              <div key={item.id} style={{display:"flex",alignItems:"center",gap:14,
                padding:"14px 16px",borderRadius:10,background:C.surface2,
                border:`1px solid ${C.border}`,cursor:"pointer",
                transition:"all 0.18s"}}
                onMouseEnter={e=>{e.currentTarget.style.borderColor=C.border2;e.currentTarget.style.background=C.surface3;}}
                onMouseLeave={e=>{e.currentTarget.style.borderColor=C.border;e.currentTarget.style.background=C.surface2;}}
                onClick={()=>onRestore(item)}>
                <div style={{width:36,height:36,borderRadius:10,flexShrink:0,
                  background:`${riskColor}15`,display:"flex",alignItems:"center",
                  justifyContent:"center",fontSize:18}}>{riskEmoji}</div>
                <div style={{flex:1,minWidth:0}}>
                  <div style={{fontSize:13,fontWeight:700,color:C.text,
                    overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap"}}>
                    {item.fileName}
                  </div>
                  <div style={{fontSize:11,color:C.textDim,marginTop:2,display:"flex",gap:8}}>
                    <span>{item.scannedAt}</span>
                    <span style={{color:riskColor,fontWeight:600,textTransform:"capitalize"}}>
                      {item.riskLevel}
                    </span>
                  </div>
                </div>
                <div style={{textAlign:"right",flexShrink:0}}>
                  <div style={{fontSize:22,fontWeight:900,color:riskColor,
                    fontFamily:"var(--heading)",letterSpacing:-1}}>{item.score}</div>
                  <div style={{fontSize:9,color:C.textDim,textTransform:"uppercase",letterSpacing:1}}>Score</div>
                </div>
                <i className="fa-solid fa-chevron-right" style={{color:C.textDim,fontSize:12,flexShrink:0}}/>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}

// ═══════════════════════════════════════════════════════════════
// SCAN PIPELINE
// ═══════════════════════════════════════════════════════════════
function ScanPipeline({progress,done}){
  const activePhase=done?SCAN_PHASES.length:SCAN_PHASES.findIndex(p=>progress<p.range[1]);
  return(
    <div style={{padding:"16px 28px",background:C.surface,borderBottom:`1px solid ${C.border}`}}>
      <div style={{height:3,background:C.border,borderRadius:2,overflow:"hidden",marginBottom:12}}>
        <div style={{height:"100%",width:`${progress}%`,
          background:`linear-gradient(90deg,${C.primary},${C.cyan})`,
          borderRadius:2,transition:"width 0.25s ease",
          boxShadow:`0 0 8px ${C.primary}60`}}></div>
      </div>
      <div style={{display:"flex",gap:0,position:"relative"}}>
        {SCAN_PHASES.map((phase,i)=>{
          const isDone=done||progress>phase.range[1];
          const isActive=!done&&i===activePhase;
          const color=isDone?C.green:isActive?C.cyan:C.textDim;
          return(
            <div key={phase.id} style={{flex:1,display:"flex",flexDirection:"column",
              alignItems:"center",gap:4,position:"relative"}}>
              {i>0&&<div style={{position:"absolute",top:11,right:"50%",left:"-50%",height:1,
                background:isDone?`${C.green}40`:C.border,zIndex:0}}></div>}
              <div className={`phase-check${isActive?" spin":""}`}
                style={{width:24,height:24,borderRadius:"50%",zIndex:1,
                  background:isDone?`${C.green}20`:isActive?`${C.cyan}20`:C.surface2,
                  border:`1px solid ${isDone?C.green:isActive?C.cyan:C.border}`,
                  display:"flex",alignItems:"center",justifyContent:"center",
                  fontSize:9,color,
                  boxShadow:isActive?`0 0 12px ${C.cyan}60`:"none"}}>
                <i className={`fa-solid ${isDone?"fa-check":phase.icon}`}></i>
              </div>
              <div style={{fontSize:9,color,fontWeight:isActive?700:500,
                textAlign:"center",letterSpacing:0.3,lineHeight:1.2,
                maxWidth:60,textTransform:"uppercase"}}>
                {phase.label}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}

// ═══════════════════════════════════════════════════════════════
// EMPTY STATE
// ═══════════════════════════════════════════════════════════════
function EmptyState({onUpload}){
  return(
    <div style={{display:"flex",flexDirection:"column",alignItems:"center",justifyContent:"center",
      height:"100%",padding:40}} className="animate-fade">
      <div style={{position:"relative",width:160,height:160,marginBottom:32}}>
        <svg width={160} height={160} style={{position:"absolute",inset:0}}>
          <circle cx={80} cy={80} r={70} fill="none" stroke={`${C.primary}15`} strokeWidth={1}/>
          <circle cx={80} cy={80} r={50} fill="none" stroke={`${C.primary}10`} strokeWidth={1}/>
          <circle cx={80} cy={80} r={30} fill="none" stroke={`${C.primary}10`} strokeWidth={1}/>
          <line x1={80} y1={80} x2={80} y2={10} stroke={`${C.primary}30`} strokeWidth={1}
            style={{transformOrigin:"80px 80px",animation:"radarSweep 3s linear infinite"}}/>
        </svg>
        <div style={{position:"absolute",inset:0,display:"flex",alignItems:"center",justifyContent:"center"}}>
          <div className="float" style={{width:56,height:56,borderRadius:18,
            background:`linear-gradient(135deg,${C.primary}30,${C.cyan}20)`,
            border:`2px solid ${C.primary}40`,display:"flex",alignItems:"center",
            justifyContent:"center",boxShadow:`0 0 30px ${C.primary}25`}}>
            <i className="fa-solid fa-shield-halved" style={{fontSize:26,color:C.primary}}></i>
          </div>
        </div>
      </div>
      <h2 style={{fontSize:24,fontWeight:800,marginBottom:10,color:C.text,
        fontFamily:"var(--heading)",letterSpacing:-0.5}}>Ready for Analysis</h2>
      <p style={{color:C.textMuted,maxWidth:360,textAlign:"center",lineHeight:1.7,
        marginBottom:28,fontSize:14}}>
        Upload any executable or binary to begin deep malware analysis. RAVEN examines PE structure,
        network indicators, behavioral patterns, and matches against YARA signatures.
      </p>
      <button onClick={onUpload}
        style={{display:"flex",alignItems:"center",gap:9,padding:"12px 28px",borderRadius:10,
          border:"none",background:`linear-gradient(135deg,${C.primary},#4f46e5)`,
          color:"#fff",fontSize:14,fontWeight:700,cursor:"pointer",fontFamily:"inherit",
          boxShadow:`0 0 24px ${C.primary}40,0 4px 16px rgba(0,0,0,0.3)`,
          transition:"all 0.2s ease"}}
        onMouseEnter={e=>e.currentTarget.style.transform="translateY(-2px)"}
        onMouseLeave={e=>e.currentTarget.style.transform="translateY(0)"}>
        <i className="fa-solid fa-cloud-arrow-up"></i> Upload File
      </button>
      <div style={{marginTop:32,display:"flex",gap:24,color:C.textDim,fontSize:12}}>
        {[["fa-bolt","Instant Results"],["fa-lock","Fully Local"],["fa-virus","YARA Engine"],["fa-network-wired","Network Intel"]].map(([ic,lb])=>(
          <span key={lb}><i className={`fa-solid ${ic}`} style={{marginRight:4,color:C.primary}}></i>{lb}</span>
        ))}
      </div>
      <div style={{marginTop:20,padding:"8px 16px",borderRadius:8,
        background:C.surface2,border:`1px solid ${C.border}`,
        color:C.textDim,fontSize:11,fontFamily:"var(--mono)"}}>
        <i className="fa-solid fa-keyboard" style={{marginRight:6}}></i>
        Press <kbd style={{background:C.surface3,border:`1px solid ${C.border2}`,borderRadius:4,
          padding:"1px 6px",fontSize:11,color:C.textMuted}}>Ctrl+K</kbd> for command palette
      </div>
    </div>
  );
}

// ═══════════════════════════════════════════════════════════════
// RISK FACTORS PANEL
// ═══════════════════════════════════════════════════════════════
function RiskFactorsPanel({riskFactors,score}){
  const max=Math.max(...riskFactors.map(f=>Math.abs(f.delta)),10);
  return(
    <div style={{marginTop:4}}>
      <div style={{fontSize:11,color:C.textDim,textTransform:"uppercase",letterSpacing:1.2,
        fontWeight:700,marginBottom:12}}>Risk Factor Breakdown</div>
      <div style={{display:"flex",flexDirection:"column",gap:7}}>
        {riskFactors.map((f,i)=>(
          <div key={i} style={{display:"flex",alignItems:"center",gap:10}}>
            <span style={{color:f.positive?C.green:C.red,fontSize:12,fontWeight:700,
              fontFamily:"var(--mono)",minWidth:34,textAlign:"right"}}>
              {f.positive?"-":"+"}{f.delta}
            </span>
            <div style={{flex:1}}>
              <div style={{height:5,borderRadius:3,overflow:"hidden",background:C.border}}>
                <div style={{height:"100%",width:`${(Math.abs(f.delta)/max)*100}%`,
                  background:f.positive?C.green:C.red,
                  boxShadow:`0 0 6px ${f.positive?C.green:C.red}60`,
                  transition:"width 1s ease",borderRadius:3}}></div>
              </div>
            </div>
            <span style={{fontSize:12,color:C.textMuted,minWidth:200}}>{f.text}</span>
          </div>
        ))}
      </div>
      <div style={{marginTop:14,paddingTop:12,borderTop:`1px solid ${C.border}`,
        display:"flex",justifyContent:"space-between",alignItems:"center"}}>
        <span style={{fontSize:12,color:C.textMuted}}>Composite score</span>
        <span style={{fontSize:16,fontWeight:800,fontFamily:"var(--mono)",
          color:score>=70?C.red:score>=40?C.yellow:C.green}}>{score} / 100</span>
      </div>
    </div>
  );
}

// ═══════════════════════════════════════════════════════════════
// EXPERT RISK BREAKDOWN
// Shows transparent score contribution per signal category
// ═══════════════════════════════════════════════════════════════
function ExpertRiskBreakdown({report}){
  if(!report) return null;
  const ctx       = report.raw?.threat_intel?.context || report.raw?.scoring?.context || {};
  const signals   = report.raw?.threat_intel?.signals || report.raw?.scoring?.signals || [];
  const score     = report.score || 0;
  const behaviors = report.behavior.behaviors || [];
  const technical = report.technical;

  // Compute contribution buckets from available signals and behaviors
  const buckets = [];

  // Entropy contribution
  const entropy = technical.peEntropy || 0;
  if(entropy > 7.2)       buckets.push({label:"High Entropy (packing/encryption)",  delta:18, color:C.orange, icon:"fa-lock"});
  else if(entropy > 6.5)  buckets.push({label:"Elevated Entropy",                   delta:8,  color:C.yellow, icon:"fa-wave-square"});
  else if(entropy > 0)    buckets.push({label:"Normal Entropy",                      delta:-5, color:C.green,  icon:"fa-wave-square"});

  // API contribution
  const dangerApis   = technical.apiTierCounts?.dangerous || 0;
  const criticalApis = technical.apiTierCounts?.critical  || 0;
  if(criticalApis > 0)    buckets.push({label:`Critical APIs (×${criticalApis})`,   delta:criticalApis*15, color:C.red,    icon:"fa-triangle-exclamation"});
  if(dangerApis  > 0)     buckets.push({label:`Dangerous APIs (×${dangerApis})`,    delta:dangerApis*6,   color:C.orange, icon:"fa-shield-halved"});

  // Network contribution
  const netCtx       = ctx.network || {};
  const c2Like       = netCtx.c2_likelihood || 0;
  const dgaProb      = netCtx.dga_probability || 0;
  if(c2Like > 60)         buckets.push({label:`C2 Likelihood (${c2Like.toFixed(0)}%)`,  delta:25, color:C.red,    icon:"fa-server"});
  else if(c2Like > 30)    buckets.push({label:`Possible C2 Signal (${c2Like.toFixed(0)}%)`, delta:12, color:C.orange, icon:"fa-globe"});
  if(dgaProb > 40)        buckets.push({label:`DGA Pattern (${dgaProb.toFixed(0)}%)`,   delta:15, color:C.orange, icon:"fa-dice"});

  // YARA contribution
  const yaraCount = technical.yaraMatches?.length || 0;
  if(yaraCount > 0)       buckets.push({label:`YARA Matches (${yaraCount} rules)`,   delta:yaraCount*12, color:C.red,    icon:"fa-virus"});

  // PE anomaly contribution
  const anomalyCount = technical.sectionAnomalyCount || 0;
  if(anomalyCount > 0)    buckets.push({label:`PE Anomalies (${anomalyCount})`,       delta:anomalyCount*8, color:C.orange, icon:"fa-file-circle-xmark"});
  if(!technical.peStructureOk) buckets.push({label:"Invalid PE Structure",            delta:10, color:C.red,    icon:"fa-file-circle-exclamation"});

  // Behavioral chains
  const chainRisk = behaviors.filter(b=>b.severity==="critical"||b.severity==="high").length;
  if(chainRisk > 1)       buckets.push({label:`Behavior Chains (${chainRisk} critical/high)`, delta:chainRisk*8, color:C.red, icon:"fa-diagram-project"});

  // Trust/signature benefits
  if(technical.publisherTrusted) buckets.push({label:"Trusted Publisher",            delta:-20, color:C.green, icon:"fa-certificate"});
  if(technical.reputationStatus==="known_good") buckets.push({label:"Known-Good Hash", delta:-30, color:C.green, icon:"fa-shield-check"});

  // If no buckets derived, show generic note
  if(buckets.length === 0){
    return(
      <div style={{padding:"16px 20px",borderRadius:10,background:C.surface2,
        border:`1px solid ${C.border}`,color:C.textMuted,fontSize:13,lineHeight:1.6}}>
        Detailed per-signal breakdown not available for this analysis.
        The final score ({score}/100) reflects the Bayesian combination of all extracted signals.
      </div>
    );
  }

  const maxDelta = Math.max(...buckets.map(b=>Math.abs(b.delta)), 1);

  return(
    <div style={{display:"flex",flexDirection:"column",gap:10}}>
      {buckets.sort((a,b)=>Math.abs(b.delta)-Math.abs(a.delta)).map((b,i)=>{
        const isPos = b.delta > 0;
        const barW  = Math.round((Math.abs(b.delta)/maxDelta)*100);
        return(
          <div key={i} style={{display:"flex",alignItems:"center",gap:12}}>
            <div style={{width:28,height:28,borderRadius:7,flexShrink:0,
              background:`${b.color}15`,display:"flex",alignItems:"center",justifyContent:"center"}}>
              <i className={`fa-solid ${b.icon}`} style={{color:b.color,fontSize:12}}/>
            </div>
            <div style={{flex:1,minWidth:0}}>
              <div style={{display:"flex",justifyContent:"space-between",marginBottom:4}}>
                <span style={{fontSize:12,color:C.text,fontWeight:600}}>{b.label}</span>
                <span style={{fontSize:12,fontWeight:700,color:b.color,fontFamily:"var(--mono)",flexShrink:0,marginLeft:8}}>
                  {isPos?"+":""}{b.delta}
                </span>
              </div>
              <div style={{height:5,borderRadius:3,background:C.surface2,overflow:"hidden"}}>
                <div style={{
                  width:`${barW}%`,height:"100%",borderRadius:3,background:b.color,
                  opacity:0.7,transition:"width 0.6s ease",
                  marginLeft:isPos?"0":"auto"
                }}/>
              </div>
            </div>
          </div>
        );
      })}
      <div style={{marginTop:8,padding:"10px 14px",background:C.surface2,borderRadius:8,
        border:`1px solid ${C.border}`,fontSize:11,color:C.textDim,lineHeight:1.7}}>
        <strong style={{color:C.text}}>Score methodology:</strong> Bayesian combination with
        correlation dampening ({(signals||[]).length} signals evaluated, 5% malicious prior).
        Score caps apply for files with no dangerous APIs/C2/YARA/PE anomalies.
        Confidence: <strong style={{color:C.text}}>{Math.round((report.confidence||0)*100)}%</strong>.
      </div>
    </div>
  );
}

// ═══════════════════════════════════════════════════════════════
// DASHBOARD
// ═══════════════════════════════════════════════════════════════
function Dashboard({report,advanced,onWhyFlagged,onQuarantine,onRemove,sessionId,onSave}){
  if(!report) return null;
  const{score,risk,file,network,behavior,technical,confidence,trustTier,classification}=report;
  const confPct=Math.round((confidence||0)*100);

  return(
    <div style={{display:"flex",flexDirection:"column",gap:18}} className="animate-fade stagger">

      {/* ── FINAL VERDICT ──────────────────────── */}
      <FinalVerdictCard report={report} onWhyFlagged={onWhyFlagged}
        onQuarantine={onQuarantine} onRemove={onRemove}
        sessionId={sessionId} onSave={onSave}/>

      {/* ── TOP ROW ──────────────────────────── */}
      <div style={{display:"grid",gridTemplateColumns:"1fr 1fr",gap:18}}>

        {/* FILE OVERVIEW */}
        <div className="card-hover"
          style={{background:C.surface,borderRadius:12,padding:"22px 24px",border:`1px solid ${C.border}`}}>
          <div style={{display:"flex",alignItems:"center",gap:8,marginBottom:18,
            color:C.textDim,fontSize:11,textTransform:"uppercase",letterSpacing:1.5,fontWeight:700}}>
            <i className="fa-solid fa-file-lines"></i> File Overview
          </div>
          <div style={{display:"flex",flexDirection:"column",gap:14}}>
            <div>
              <div style={{fontSize:11,color:C.textDim,marginBottom:4,fontWeight:600,
                textTransform:"uppercase",letterSpacing:1}}>Filename</div>
              <div style={{fontSize:15,fontWeight:700,wordBreak:"break-all",color:C.text,
                display:"flex",alignItems:"center",gap:6}}>
                {file.name}<CopyButton value={file.name}/>
              </div>
            </div>
            <div style={{display:"grid",gridTemplateColumns:"1fr 1fr",gap:14}}>
              <div>
                <div style={{fontSize:11,color:C.textDim,marginBottom:4,fontWeight:600,textTransform:"uppercase",letterSpacing:1}}>Size</div>
                <div style={{fontSize:15,fontWeight:700,color:C.text}}>{file.size}</div>
              </div>
              <div>
                <div style={{fontSize:11,color:C.textDim,marginBottom:4,fontWeight:600,textTransform:"uppercase",letterSpacing:1}}>Type</div>
                <div style={{fontSize:12,fontWeight:600,color:file.type.includes("⚠️")?C.red:C.text,lineHeight:1.4}}>{file.type}</div>
              </div>
            </div>
          </div>
          {advanced&&(
            <div style={{marginTop:14,paddingTop:14,borderTop:`1px solid ${C.border}`}}>
              <div style={{fontSize:10,color:C.textDim,marginBottom:8,textTransform:"uppercase",
                letterSpacing:1,fontWeight:700}}>File Hashes</div>
              {[["MD5",file.hashes.md5],["SHA1",file.hashes.sha1],["SHA256",file.hashes.sha256]]
                .filter(([,v])=>v).map(([label,value])=>(
                <div key={label} style={{marginBottom:8}}>
                  <div style={{fontSize:10,color:C.textDim,marginBottom:2}}>{label}</div>
                  <div style={{display:"flex",alignItems:"center",gap:4}}>
                    <code style={{fontSize:11,fontFamily:"var(--mono)",color:C.textMuted,
                      wordBreak:"break-all",background:C.surface2,
                      padding:"3px 8px",borderRadius:5,border:`1px solid ${C.border}`,flex:1}}>{value}</code>
                    <CopyButton value={value}/>
                  </div>
                </div>
              ))}
            </div>
          )}
          {advanced&&technical.sectionCount>0&&(
            <Collapsible title="PE Details" icon="fa-microchip">
              <div style={{display:"grid",gridTemplateColumns:"1fr 1fr",gap:8,
                fontSize:12,fontFamily:"var(--mono)",color:C.textMuted}}>
                {[
                  ["Sections",technical.sectionCount,false],
                  ["Entropy",technical.peEntropy?.toFixed(3)??"N/A",technical.peEntropy>7.2],
                  ["Structure",technical.peStructureOk?"Valid":"Anomalous",!technical.peStructureOk],
                  ["Anomalies",technical.sectionAnomalyCount,technical.sectionAnomalyCount>0],
                  ["Entry Point",technical.entryPoint?`0x${technical.entryPoint.toString(16)}`:"N/A",false],
                  ["Image Base",technical.imageBase?`0x${technical.imageBase.toString(16)}`:"N/A",false],
                ].map(([label,val,warn])=>(
                  <div key={label} style={{padding:"6px 8px",background:C.surface2,borderRadius:6,
                    border:`1px solid ${warn?C.red+"30":C.border}`}}>
                    <div style={{fontSize:9,color:C.textDim,textTransform:"uppercase",letterSpacing:0.8,marginBottom:2}}>{label}</div>
                    <div style={{color:warn?C.red:C.text,fontWeight:600}}>{String(val)}</div>
                  </div>
                ))}
              </div>
            </Collapsible>
          )}
        </div>

        {/* CONFIDENCE + IDENTITY */}
        <div style={{display:"flex",flexDirection:"column",gap:14}}>
          <ConfidenceGauge confidence={confidence}/>
          {advanced&&(
            <div style={{background:C.surface,borderRadius:12,padding:"16px 18px",
              border:`1px solid ${C.border}`,flex:1}}>
              <div style={{fontSize:11,color:C.textDim,textTransform:"uppercase",
                letterSpacing:1.5,fontWeight:700,marginBottom:10}}>Identity & Trust</div>
              <div style={{display:"flex",flexDirection:"column",gap:6,
                fontSize:12,fontFamily:"var(--mono)",color:C.textMuted}}>
                <div>Reputation: <span style={{color:C.text}}>{technical.reputationStatus}</span></div>
                <div>Trust Score: <span style={{color:C.text}}>{(technical.trustScore*100).toFixed(0)}%</span></div>
                <div>Publisher: <span style={{color:technical.publisherTrusted?C.green:C.textDim}}>
                  {technical.publisherTrusted?"Trusted":"Untrusted"}</span></div>
                {trustTier&&<div>Trust Tier: <span style={{color:C.text}}>{trustTier}</span></div>}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* ── ANALYSIS SUMMARY ─────────────────────── */}
      <div className="card-hover" style={{background:C.surface,borderRadius:12,
        padding:"22px 24px",border:`1px solid ${C.border}`}}>
        <div style={{display:"flex",alignItems:"center",gap:10,marginBottom:16}}>
          <div style={{width:32,height:32,borderRadius:8,background:`${risk.icon}15`,
            display:"flex",alignItems:"center",justifyContent:"center",color:risk.icon}}>
            <i className="fa-solid fa-list-check"/>
          </div>
          <span style={{fontSize:15,fontWeight:700,color:C.text,fontFamily:"var(--heading)"}}>
            {risk.level==="safe"?"Analysis Summary":"Why This File Was Flagged"}
          </span>
          <button onClick={onWhyFlagged}
            style={{marginLeft:"auto",display:"flex",alignItems:"center",gap:6,
              padding:"5px 12px",borderRadius:7,
              border:`1px solid ${C.primary}40`,background:`${C.primary}10`,
              color:C.primary,fontSize:11,fontWeight:700,cursor:"pointer",fontFamily:"inherit"}}>
            <i className="fa-solid fa-circle-question" style={{fontSize:10}}/>
            Details
          </button>
        </div>
        <div style={{display:"flex",flexDirection:"column",gap:7}}>
          {behavior.reasons.map((reason,i)=>(
            <div key={i} style={{display:"flex",alignItems:"flex-start",gap:10,
              padding:"10px 14px",borderRadius:8,
              background:risk.level==="safe"?`${C.green}08`:`${risk.icon}06`,
              border:`1px solid ${risk.level==="safe"?C.green+"18":risk.icon+"15"}`}}>
              <i className={`fa-solid ${risk.level==="safe"?"fa-check-circle":"fa-circle-info"}`}
                style={{color:risk.level==="safe"?C.green:C.textMuted,marginTop:2,flexShrink:0}}/>
              <span style={{fontSize:13,color:C.text,lineHeight:1.6}}>{reason}</span>
            </div>
          ))}
        </div>
        {behavior.riskFactors.length>0&&(
          <div style={{marginTop:18,paddingTop:14,borderTop:`1px solid ${C.border}`}}>
            <RiskFactorsPanel riskFactors={behavior.riskFactors} score={score}/>
          </div>
        )}
      </div>

      {/* ── STAT CARDS ───────────────────────── */}
      <div style={{display:"grid",gridTemplateColumns:"repeat(4,1fr)",gap:14}}>
        {[
          {icon:"fa-globe",label:"Connections",
            value:network.totalConnections,sub:network.risk.text,
            color:network.risk.level==="high"?C.red:network.risk.level==="medium"?C.yellow:C.green},
          {icon:"fa-code",label:"APIs Imported",
            value:technical.apis.length,
            sub:`${technical.apiTierCounts?.dangerous||0} dangerous / ${technical.apiTierCounts?.critical||0} critical`,
            color:(technical.apiTierCounts?.dangerous||0)+(technical.apiTierCounts?.critical||0)>0?C.red:C.primary},
          {icon:"fa-virus",label:"YARA Matches",
            value:technical.yaraMatches.length,
            sub:technical.yaraMatches.length>0?"Signatures matched":"No matches",
            color:technical.yaraMatches.length>0?C.red:C.green},
          {icon:"fa-crosshairs",label:"MITRE TTPs",
            value:behavior.mitreAttacks.length,
            sub:behavior.mitreAttacks.length>0?"ATT&CK techniques mapped":"No techniques mapped",
            color:behavior.mitreAttacks.length>0?C.orange:C.green},
        ].map(({icon,label,value,sub,color})=>(
          <div key={label} className="card-hover"
            style={{background:C.surface,borderRadius:12,padding:"16px 18px",
              border:`1px solid ${C.border}`,display:"flex",alignItems:"center",gap:12}}>
            <div style={{width:40,height:40,borderRadius:10,background:`${color}15`,
              display:"flex",alignItems:"center",justifyContent:"center",
              color,fontSize:16,flexShrink:0}}>
              <i className={`fa-solid ${icon}`}/>
            </div>
            <div>
              <div style={{fontSize:10,color:C.textDim,marginBottom:2,
                textTransform:"uppercase",letterSpacing:0.8,fontWeight:700}}>{label}</div>
              <div style={{fontSize:24,fontWeight:800,color:C.text,letterSpacing:-0.5,
                fontFamily:"var(--heading)",lineHeight:1,animation:"countUp 0.4s ease"}}>{value}</div>
              <div style={{fontSize:11,color:C.textMuted,marginTop:2,lineHeight:1.3}}>{sub}</div>
            </div>
          </div>
        ))}
      </div>

      {/* ── EXPERT MODE: Risk Score Breakdown ─────────────────── */}
      {advanced&&(
        <div style={{background:C.surface,borderRadius:12,padding:"22px 24px",border:`1px solid ${C.primary}25`}}>
          <div style={{display:"flex",alignItems:"center",gap:10,marginBottom:18}}>
            <div style={{width:32,height:32,borderRadius:8,background:`${C.primary}15`,
              display:"flex",alignItems:"center",justifyContent:"center",color:C.primary}}>
              <i className="fa-solid fa-chart-bar"/>
            </div>
            <span style={{fontSize:15,fontWeight:700,color:C.text,fontFamily:"var(--heading)"}}>
              Expert Mode — Risk Score Breakdown
            </span>
            <span style={{marginLeft:"auto",padding:"3px 10px",borderRadius:8,
              background:`${C.primary}15`,color:C.primary,fontSize:12,fontWeight:700,
              border:`1px solid ${C.primary}25`,fontFamily:"var(--heading)"}}>
              {score} / 100
            </span>
          </div>
          <ExpertRiskBreakdown report={report}/>
        </div>
      )}

      {/* ── RECOMMENDED ACTIONS ─────────────────── */}
      <RecommendedActionsPanel report={report} onQuarantine={onQuarantine} onRemove={onRemove}/>
    </div>
  );
}

// ═══════════════════════════════════════════════════════════════
// NETWORK VIEW
// ═══════════════════════════════════════════════════════════════
function NetworkView({report,advanced}){
  if(!report) return null;
  const{network}=report;
  const[search,setSearch]=useState("");
  const[filter,setFilter]=useState("all");
  const[drawer,setDrawer]=useState(null);
  const riskColor=network.risk.level==="high"?C.red:network.risk.level==="medium"?C.yellow:C.green;

  const filtered=network.allDomains.filter(d=>{
    const matchSearch=d.domain?.toLowerCase().includes(search.toLowerCase());
    const matchFilter=filter==="all"?true
      :filter==="high"?(d.risk_level==="high"&&!d.whitelisted)
      :filter==="medium"?d.risk_level==="medium"
      :filter==="trusted"?d.whitelisted:true;
    return matchSearch&&matchFilter;
  });

  const domainsByRisk={
    high:   network.allDomains.filter(d=>d.risk_level==="high"&&!d.whitelisted).length,
    medium: network.allDomains.filter(d=>d.risk_level==="medium"&&!d.whitelisted).length,
    trusted:network.allDomains.filter(d=>d.whitelisted).length,
  };

  return(
    <div style={{display:"flex",flexDirection:"column",gap:18}} className="animate-fade stagger">
      <div className="card-hover" style={{background:C.surface,borderRadius:12,
        padding:"22px 24px",border:`1px solid ${riskColor}30`,
        display:"flex",alignItems:"center",justifyContent:"space-between",gap:20}}>
        <div style={{display:"flex",alignItems:"center",gap:18}}>
          <div style={{width:64,height:64,borderRadius:18,background:`${riskColor}15`,
            display:"flex",alignItems:"center",justifyContent:"center",
            fontSize:30,border:`2px solid ${riskColor}30`,
            boxShadow:`0 0 24px ${riskColor}20`}}>
            {network.risk.level==="high"?"🔴":network.risk.level==="medium"?"🟡":"🟢"}
          </div>
          <div>
            <div style={{fontSize:10,color:C.textDim,textTransform:"uppercase",
              letterSpacing:1.8,fontWeight:700}}>Connection Risk</div>
            <div style={{fontSize:26,fontWeight:800,color:riskColor,
              textTransform:"capitalize",marginTop:2,fontFamily:"var(--heading)"}}>
              {network.risk.level} Risk
            </div>
            <div style={{fontSize:13,color:C.textMuted,marginTop:3}}>{network.risk.text}</div>
          </div>
        </div>
        <div style={{display:"flex",gap:14,textAlign:"center"}}>
          {[["Total",network.totalConnections,C.text],["Suspicious",domainsByRisk.high,C.red],
            ["Caution",domainsByRisk.medium,C.yellow],["Trusted",domainsByRisk.trusted,C.green]]
            .map(([label,val,color])=>(
            <div key={label} style={{padding:"10px 16px",borderRadius:10,
              background:C.surface2,border:`1px solid ${C.border}`}}>
              <div style={{fontSize:26,fontWeight:800,color,fontFamily:"var(--heading)",letterSpacing:-1}}>{val}</div>
              <div style={{fontSize:10,color:C.textDim,textTransform:"uppercase",letterSpacing:1,fontWeight:600,marginTop:2}}>{label}</div>
            </div>
          ))}
          {network.whitelistedRatio>0&&(
            <div style={{padding:"10px 16px",borderRadius:10,background:`${C.green}10`,
              border:`1px solid ${C.green}25`}}>
              <div style={{fontSize:26,fontWeight:800,color:C.green,fontFamily:"var(--heading)"}}>
                {Math.round(network.whitelistedRatio*100)}%
              </div>
              <div style={{fontSize:10,color:C.green+"aa",textTransform:"uppercase",letterSpacing:1,fontWeight:600,marginTop:2}}>Verified</div>
            </div>
          )}
        </div>
      </div>

      {network.allDomains.length>0?(
        <div style={{background:C.surface,borderRadius:12,padding:"22px 24px",border:`1px solid ${C.border}`}}>
          <div style={{display:"flex",alignItems:"center",justifyContent:"space-between",marginBottom:16,gap:12,flexWrap:"wrap"}}>
            <div style={{display:"flex",alignItems:"center",gap:8,
              color:C.textDim,fontSize:11,textTransform:"uppercase",letterSpacing:1.5,fontWeight:700}}>
              <i className="fa-solid fa-server"/> Network References
              <span style={{background:C.surface2,color:C.textMuted,padding:"1px 8px",
                borderRadius:10,fontSize:11,border:`1px solid ${C.border}`}}>
                {filtered.length}/{network.allDomains.length}
              </span>
            </div>
            <div style={{display:"flex",gap:8,alignItems:"center"}}>
              <div style={{position:"relative"}}>
                <i className="fa-solid fa-magnifying-glass" style={{position:"absolute",left:10,
                  top:"50%",transform:"translateY(-50%)",color:C.textDim,fontSize:11}}/>
                <input type="search" placeholder="Search domains..."
                  value={search} onChange={e=>setSearch(e.target.value)}
                  style={{paddingLeft:30,width:200,fontSize:12}}/>
              </div>
              {["all","high","medium","trusted"].map(f=>(
                <button key={f} onClick={()=>setFilter(f)}
                  style={{padding:"5px 11px",borderRadius:6,fontSize:11,fontWeight:600,
                    cursor:"pointer",border:`1px solid ${filter===f?C.primary:C.border}`,
                    background:filter===f?`${C.primary}20`:"transparent",
                    color:filter===f?C.primary:C.textMuted,fontFamily:"inherit",
                    textTransform:"capitalize",transition:"all 0.15s"}}>
                  {f}
                </button>
              ))}
            </div>
          </div>
          <div style={{overflowX:"auto"}}>
            <table className="data-table" style={{width:"100%",borderCollapse:"collapse",fontSize:13}}>
              <thead>
                <tr style={{borderBottom:`1px solid ${C.border}`}}>
                  {["Domain","TLD","Risk Level","C2 Signal","DGA Score","Whitelisted","Actions"].map(h=>(
                    <th key={h} style={{padding:"8px 12px",textAlign:"left",fontSize:10,
                      color:C.textDim,textTransform:"uppercase",letterSpacing:1,fontWeight:700,
                      background:C.surface2}}>{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {filtered.length===0?(
                  <tr><td colSpan={6} style={{padding:30,textAlign:"center",color:C.textDim}}>
                    No results match your filter
                  </td></tr>
                ):filtered.map((d,i)=>{
                  const isWl=d.whitelisted;
                  const dc=isWl?C.green:d.risk_level==="high"?C.red:d.risk_level==="medium"?C.yellow:C.green;
                  return(
                    <tr key={i} style={{borderBottom:`1px solid ${C.border}20`,cursor:"pointer"}}
                      onClick={()=>setDrawer(d)}>
                      <td style={{padding:"11px 12px"}}>
                        <div style={{display:"flex",alignItems:"center",gap:8}}>
                          <i className={`fa-solid ${isWl?"fa-shield-check":"fa-globe"}`} style={{color:dc,fontSize:13}}/>
                          <span style={{fontWeight:600,color:C.text}}>{d.domain}</span>
                          <CopyButton value={d.domain}/>
                        </div>
                      </td>
                      <td style={{padding:"11px 12px"}}>
                        <code style={{fontSize:11,color:C.textMuted,fontFamily:"var(--mono)",
                          background:C.surface2,padding:"2px 6px",borderRadius:4}}>{d.tld||"–"}</code>
                      </td>
                      <td style={{padding:"11px 12px"}}>
                        <span style={{padding:"3px 10px",borderRadius:20,fontSize:11,fontWeight:700,
                          textTransform:"uppercase",background:`${dc}15`,color:dc,border:`1px solid ${dc}25`}}>
                          {isWl?"trusted":d.risk_level}
                        </span>
                      </td>
                      <td style={{padding:"11px 12px"}}>
                        {d.c2_suspicion
                          ?<span style={{color:C.red,fontSize:11,fontWeight:600}}><i className="fa-solid fa-triangle-exclamation" style={{marginRight:4}}/>Possible</span>
                          :<span style={{color:C.textDim,fontSize:11}}>—</span>}
                      </td>
                      <td style={{padding:"11px 12px"}}>
                        {(d.dga_score||0)>0.10?(
                          <div style={{display:"flex",alignItems:"center",gap:6}}>
                            <div style={{width:36,height:5,borderRadius:3,background:C.surface2,overflow:"hidden",flexShrink:0}}>
                              <div style={{width:`${Math.round((d.dga_score||0)*100)}%`,height:"100%",borderRadius:3,
                                background:(d.dga_score||0)>=0.65?C.red:(d.dga_score||0)>=0.40?C.orange:C.yellow}}/>
                            </div>
                            <span style={{fontSize:10,fontFamily:"var(--mono)",fontWeight:700,
                              color:(d.dga_score||0)>=0.65?C.red:(d.dga_score||0)>=0.40?C.orange:C.yellow}}>
                              {Math.round((d.dga_score||0)*100)}%
                            </span>
                          </div>
                        ):<span style={{color:C.textDim,fontSize:11}}>—</span>}
                      </td>
                      <td style={{padding:"11px 12px"}}>
                        {d.whitelisted
                          ?<span style={{color:C.green,fontSize:11}}><i className="fa-solid fa-check" style={{marginRight:4}}/>Verified</span>
                          :<span style={{color:C.textDim,fontSize:11}}>—</span>}
                      </td>
                      <td style={{padding:"11px 12px"}}>
                        <button style={{padding:"4px 10px",borderRadius:6,fontSize:11,
                          background:`${C.primary}15`,color:C.primary,border:`1px solid ${C.primary}25`,
                          cursor:"pointer",fontFamily:"inherit",fontWeight:600}}>
                          Details <i className="fa-solid fa-chevron-right" style={{marginLeft:4,fontSize:9}}/>
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      ):(
        <div style={{background:C.surface,borderRadius:12,padding:50,
          border:`1px solid ${C.border}`,textAlign:"center"}}>
          <i className="fa-solid fa-shield-halved" style={{fontSize:48,color:C.green,marginBottom:16,opacity:0.5}}/>
          <h3 style={{color:C.text,marginBottom:8,fontSize:18}}>No External Connections</h3>
          <p style={{color:C.textMuted,fontSize:14}}>This file does not reference any remote servers.</p>
        </div>
      )}

      {network.allIps.length>0&&(
        <div style={{background:C.surface,borderRadius:12,padding:"20px 24px",border:`1px solid ${C.border}`}}>
          <div style={{display:"flex",alignItems:"center",gap:8,marginBottom:14,
            color:C.textDim,fontSize:11,textTransform:"uppercase",letterSpacing:1.5,fontWeight:700}}>
            <i className="fa-solid fa-network-wired"/> IP Addresses
            <span style={{color:C.textMuted}}>({network.allIps.length})</span>
          </div>
          <div style={{display:"flex",flexWrap:"wrap",gap:8}}>
            {network.allIps.map((ip,i)=>(
              <div key={i} style={{display:"flex",alignItems:"center",gap:4,
                padding:"5px 10px",borderRadius:6,background:C.surface2,
                border:`1px solid ${C.border}`,fontSize:12,fontFamily:"var(--mono)",color:C.textMuted}}>
                {ip}<CopyButton value={ip}/>
              </div>
            ))}
          </div>
        </div>
      )}

      {drawer&&(
        <>
          <div className="drawer-overlay" onClick={()=>setDrawer(null)}/>
          <div className="drawer">
            <div style={{padding:"20px 24px",borderBottom:`1px solid ${C.border}`,
              display:"flex",alignItems:"center",justifyContent:"space-between"}}>
              <div>
                <div style={{fontSize:11,color:C.textDim,textTransform:"uppercase",
                  letterSpacing:1.5,fontWeight:700,marginBottom:4}}>Domain Intelligence</div>
                <div style={{fontSize:18,fontWeight:700,color:C.text,wordBreak:"break-all"}}>{drawer.domain}</div>
              </div>
              <button onClick={()=>setDrawer(null)}
                style={{background:"none",border:"none",color:C.textDim,fontSize:18,cursor:"pointer",padding:6}}>
                <i className="fa-solid fa-xmark"/>
              </button>
            </div>
            <div style={{padding:"20px 24px",display:"flex",flexDirection:"column",gap:14}}>
              {[["Risk Level",drawer.risk_level||"low"],["TLD",drawer.tld||"—"],
                ["Whitelisted",drawer.whitelisted?"Yes (Verified Host)":"No"],
                ["C2 Suspicion",drawer.c2_suspicion?"Possible (not confirmed)":"No"],
                ["Short Domain",drawer.is_very_short_domain||drawer.is_short_domain?"Yes":"No"]]
                .map(([label,val])=>(
                <div key={label} style={{display:"flex",justifyContent:"space-between",
                  padding:"10px 14px",background:C.surface2,borderRadius:8,border:`1px solid ${C.border}`}}>
                  <span style={{fontSize:12,color:C.textDim,fontWeight:600}}>{label}</span>
                  <span style={{fontSize:12,color:C.text,fontFamily:"var(--mono)"}}>{val}</span>
                </div>
              ))}
              {advanced&&drawer.dga_score>0&&(
                <div style={{padding:"10px 14px",background:`${C.orange}10`,
                  border:`1px solid ${C.orange}25`,borderRadius:8}}>
                  <div style={{fontSize:10,color:C.orange,fontWeight:700,textTransform:"uppercase",
                    letterSpacing:1,marginBottom:6}}>DGA Analysis</div>
                  <div style={{display:"flex",alignItems:"center",gap:10}}>
                    <div style={{flex:1,height:6,borderRadius:3,background:C.surface2,overflow:"hidden"}}>
                      <div style={{width:`${Math.round(drawer.dga_score*100)}%`,height:"100%",
                        borderRadius:3,background:drawer.dga_score>=0.65?C.red:drawer.dga_score>=0.40?C.orange:C.yellow,
                        transition:"width 0.6s ease"}}/>
                    </div>
                    <span style={{fontSize:12,fontWeight:700,color:drawer.dga_score>=0.65?C.red:drawer.dga_score>=0.40?C.orange:C.yellow,
                      fontFamily:"var(--mono)",flexShrink:0}}>
                      {Math.round(drawer.dga_score*100)}%
                    </span>
                  </div>
                  <div style={{fontSize:11,color:C.textDim,marginTop:4}}>
                    {drawer.dga_score>=0.65?"High DGA likelihood — possible algorithmic generation":
                     drawer.dga_score>=0.40?"Moderate DGA signal — label has random-looking characteristics":
                     "Low DGA signal — label appears mostly natural"}
                  </div>
                </div>
              )}
              {advanced&&drawer.risk_indicators&&drawer.risk_indicators.length>0&&(
                <div style={{padding:"10px 14px",background:`${C.red}08`,
                  border:`1px solid ${C.red}20`,borderRadius:8}}>
                  <div style={{fontSize:10,color:C.red,fontWeight:700,textTransform:"uppercase",
                    letterSpacing:1,marginBottom:8}}>Risk Indicators</div>
                  {drawer.risk_indicators.map((ind,i)=>(
                    <div key={i} style={{display:"flex",alignItems:"flex-start",gap:6,marginBottom:4}}>
                      <i className="fa-solid fa-triangle-exclamation" style={{color:C.red,fontSize:10,marginTop:2,flexShrink:0}}/>
                      <span style={{fontSize:11,color:C.textMuted,lineHeight:1.5}}>{ind}</span>
                    </div>
                  ))}
                </div>
              )}
              <div style={{marginTop:8,padding:"12px 14px",background:`${C.primary}10`,
                border:`1px solid ${C.primary}25`,borderRadius:8}}>
                <div style={{fontSize:11,color:C.primary,marginBottom:6,fontWeight:700,
                  textTransform:"uppercase",letterSpacing:1}}>Copy Indicators</div>
                {[["Domain",drawer.domain],drawer.tld&&["TLD",drawer.tld]].filter(Boolean).map(([l,v])=>(
                  <div key={l} style={{display:"flex",alignItems:"center",gap:6,marginBottom:4}}>
                    <span style={{fontSize:11,color:C.textMuted,minWidth:60}}>{l}:</span>
                    <code style={{fontSize:11,fontFamily:"var(--mono)",color:C.textMuted}}>{v}</code>
                    <CopyButton value={v}/>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </>
      )}

      {/* ── EXPERT MODE: IOC TABLE ─────────────────────── */}
      {advanced&&network.expertIocTable&&network.expertIocTable.length>0&&(
        <div style={{background:C.surface,borderRadius:12,padding:"20px 24px",border:`1px solid ${C.cyan}25`}}>
          <div style={{display:"flex",alignItems:"center",gap:8,marginBottom:16,
            color:C.cyan,fontSize:11,textTransform:"uppercase",letterSpacing:1.5,fontWeight:700}}>
            <i className="fa-solid fa-table-list"/> Expert Mode — IOC Table
            <span style={{background:`${C.cyan}20`,color:C.cyan,padding:"1px 8px",
              borderRadius:10,fontSize:10,border:`1px solid ${C.cyan}25`}}>
              {network.expertIocTable.length} indicators
            </span>
          </div>
          <div style={{overflowX:"auto"}}>
            <table className="data-table" style={{width:"100%",borderCollapse:"collapse",fontSize:12}}>
              <thead>
                <tr style={{borderBottom:`1px solid ${C.border}`}}>
                  {["Indicator","Type","Risk","Confidence","Detail"].map(h=>(
                    <th key={h} style={{padding:"7px 10px",textAlign:"left",fontSize:9,
                      color:C.textDim,textTransform:"uppercase",letterSpacing:1,fontWeight:700,
                      background:C.surface2}}>{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {network.expertIocTable.map((ioc,i)=>{
                  const rc=ioc.risk==="High"?C.red:ioc.risk==="Medium"?C.yellow:C.green;
                  return(
                    <tr key={i} style={{borderBottom:`1px solid ${C.border}15`}}>
                      <td style={{padding:"8px 10px"}}>
                        <div style={{display:"flex",alignItems:"center",gap:5}}>
                          {ioc.c2&&<i className="fa-solid fa-triangle-exclamation" style={{color:C.red,fontSize:10}}/>}
                          <code style={{fontSize:11,fontFamily:"var(--mono)",color:C.textMuted,wordBreak:"break-all",maxWidth:280}}>
                            {ioc.indicator}
                          </code>
                          <CopyButton value={ioc.indicator}/>
                        </div>
                      </td>
                      <td style={{padding:"8px 10px"}}>
                        <span style={{fontSize:10,padding:"2px 7px",borderRadius:4,
                          background:`${C.primary}15`,color:C.primary,fontWeight:600}}>{ioc.type}</span>
                      </td>
                      <td style={{padding:"8px 10px"}}>
                        <span style={{fontSize:10,padding:"2px 7px",borderRadius:4,fontWeight:700,
                          background:`${rc}15`,color:rc,border:`1px solid ${rc}25`}}>{ioc.risk}</span>
                      </td>
                      <td style={{padding:"8px 10px",color:C.textMuted,fontSize:11}}>{ioc.confidence}</td>
                      <td style={{padding:"8px 10px",color:C.textDim,fontSize:11,maxWidth:200}}>{ioc.detail}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* ── EXPERT MODE: DOMAIN INTEL PANEL ─────────────────────── */}
      {advanced&&network.rawIndicators&&network.rawIndicators.length>0&&(
        <Collapsible title="Expert — Raw Risk Indicators" icon="fa-shield-exclamation" accentColor={C.orange} defaultOpen={false}>
          <div style={{display:"flex",flexDirection:"column",gap:5}}>
            {network.rawIndicators.map((ind,i)=>(
              <div key={i} style={{display:"flex",alignItems:"flex-start",gap:8,
                padding:"7px 10px",background:C.surface2,borderRadius:6,border:`1px solid ${C.border}`}}>
                <i className="fa-solid fa-circle-dot" style={{color:C.orange,fontSize:9,marginTop:3,flexShrink:0}}/>
                <span style={{fontSize:12,color:C.textMuted,lineHeight:1.5}}>{ind}</span>
              </div>
            ))}
          </div>
        </Collapsible>
      )}

      {/* ── EXPERT MODE: SUSPICIOUS PATHS ─────────────────────── */}
      {advanced&&network.suspiciousPaths&&network.suspiciousPaths.length>0&&(
        <Collapsible title="Expert — Suspicious Endpoint Paths" icon="fa-route" accentColor={C.red} defaultOpen={false}>
          <div style={{marginBottom:8,fontSize:12,color:C.textDim,lineHeight:1.5}}>
            The following HTTP endpoint paths were extracted from the binary and match known
            malware command-and-control or data exfiltration patterns.
          </div>
          <div style={{display:"flex",flexWrap:"wrap",gap:6}}>
            {network.suspiciousPaths.map((p,i)=>(
              <div key={i} style={{display:"flex",alignItems:"center",gap:4,
                padding:"4px 10px",borderRadius:6,background:`${C.red}10`,
                border:`1px solid ${C.red}25`,fontSize:11,fontFamily:"var(--mono)",color:C.red}}>
                {p}<CopyButton value={p}/>
              </div>
            ))}
          </div>
        </Collapsible>
      )}

      {/* ── EXPERT MODE: NETWORK INTELLIGENCE SUMMARY ─────────────────────── */}
      {advanced&&network.riskSummary&&(network.riskSummary.c2_suspect>0||network.riskSummary.dga_domain_count>0)&&(
        <Collapsible title="Expert — Network Intelligence Summary" icon="fa-satellite-dish" accentColor={C.cyan} defaultOpen={true}>
          <div style={{display:"grid",gridTemplateColumns:"repeat(auto-fill,minmax(140px,1fr))",gap:10,marginBottom:14}}>
            {[
              ["C2 Suspects",network.riskSummary.c2_suspect,C.red],
              ["DGA Domains",network.riskSummary.dga_domain_count,C.orange],
              ["High Risk",network.riskSummary.high_risk,C.red],
              ["Medium Risk",network.riskSummary.medium_risk,C.yellow],
              ["Trusted",network.riskSummary.whitelisted,C.green],
              ["IPs Found",network.riskSummary.risk_breakdown?.ip_count||0,C.primary],
            ].map(([label,val,color])=>(
              <div key={label} style={{textAlign:"center",padding:"10px 8px",borderRadius:8,
                background:C.surface2,border:`1px solid ${color}25`}}>
                <div style={{fontSize:20,fontWeight:800,color,fontFamily:"var(--heading)",letterSpacing:-0.5}}>{val}</div>
                <div style={{fontSize:9,color:C.textDim,textTransform:"uppercase",letterSpacing:0.8,fontWeight:700,marginTop:3}}>{label}</div>
              </div>
            ))}
          </div>
          {network.riskSummary.suspicious_tlds&&network.riskSummary.suspicious_tlds.length>0&&(
            <div style={{marginBottom:10}}>
              <div style={{fontSize:10,color:C.textDim,textTransform:"uppercase",letterSpacing:1,fontWeight:700,marginBottom:6}}>
                Suspicious TLDs Detected
              </div>
              <div style={{display:"flex",flexWrap:"wrap",gap:5}}>
                {network.riskSummary.suspicious_tlds.map((tld,i)=>(
                  <span key={i} style={{padding:"2px 9px",borderRadius:6,fontSize:11,fontWeight:700,
                    background:`${C.orange}15`,color:C.orange,border:`1px solid ${C.orange}25`,
                    fontFamily:"var(--mono)"}}>{tld}</span>
                ))}
              </div>
            </div>
          )}
          {network.riskSummary.long_subdomains&&network.riskSummary.long_subdomains.length>0&&(
            <div>
              <div style={{fontSize:10,color:C.textDim,textTransform:"uppercase",letterSpacing:1,fontWeight:700,marginBottom:6}}>
                Possible DNS Tunneling (Long Subdomains)
              </div>
              {network.riskSummary.long_subdomains.map((d,i)=>(
                <div key={i} style={{padding:"5px 10px",borderRadius:6,marginBottom:4,
                  background:`${C.red}08`,border:`1px solid ${C.red}20`,fontSize:11,
                  fontFamily:"var(--mono)",color:C.textMuted}}>
                  {d.domain}
                  <span style={{fontSize:10,color:C.red,marginLeft:8}}>({(d.domain.split(".")[0]||"").length} chars)</span>
                </div>
              ))}
            </div>
          )}
          <div style={{marginTop:10,padding:"10px 12px",background:`${C.surface}`,
            border:`1px solid ${C.border}`,borderRadius:8,fontSize:11,color:C.textDim,lineHeight:1.7}}>
            <strong style={{color:C.cyan}}>Profile:</strong> {network.riskSummary.profile} &nbsp;|&nbsp;
            <strong style={{color:C.cyan}}>Assessment:</strong> {network.riskSummary.description}
          </div>
        </Collapsible>
      )}
    </div>
  );
}

// ═══════════════════════════════════════════════════════════════
// BEHAVIOR VIEW — verdict-aware display
// ═══════════════════════════════════════════════════════════════
function BehaviorView({report,advanced}){
  if(!report) return null;
  const{behavior,score,technical,risk}=report;
  const[expandedIdx,setExpandedIdx]=useState(null);
  const isSafe = risk.level==="safe";

  return(
    <div style={{display:"flex",flexDirection:"column",gap:18}} className="animate-fade stagger">
      <div style={{background:C.surface,borderRadius:12,padding:"22px 24px",border:`1px solid ${C.border}`}}>
        <div style={{display:"flex",alignItems:"center",gap:10,marginBottom:18}}>
          <div style={{width:32,height:32,borderRadius:8,background:`${C.primary}15`,
            display:"flex",alignItems:"center",justifyContent:"center",color:C.primary}}>
            <i className="fa-solid fa-brain"/>
          </div>
          <span style={{fontSize:15,fontWeight:700,color:C.text,fontFamily:"var(--heading)"}}>
            {isSafe?"Behavioral Analysis":"Detected Behaviors"}
          </span>
          {behavior.behaviors.length>0&&(
            <span style={{marginLeft:"auto",padding:"3px 10px",borderRadius:10,
              background:`${C.red}15`,color:C.red,fontSize:12,fontWeight:700,
              border:`1px solid ${C.red}25`}}>
              {behavior.behaviors.length} detected
            </span>
          )}
        </div>

        {/* Safe verdict: show reassuring message */}
        {isSafe&&behavior.behaviors.length===0&&(
          <div style={{padding:"20px 24px",borderRadius:10,
            background:`${C.green}08`,border:`1px solid ${C.green}20`,textAlign:"center"}}>
            <i className="fa-solid fa-shield-check" style={{fontSize:36,color:C.green,marginBottom:12,display:"block",opacity:0.7}}/>
            <div style={{fontSize:15,fontWeight:700,color:C.text,marginBottom:6}}>No Suspicious Behaviors Detected</div>
            <p style={{fontSize:13,color:C.textMuted,lineHeight:1.6,margin:0,maxWidth:400,margin:"0 auto"}}>
              No high-risk behavioral patterns were identified during analysis. The file's behavior profile is consistent with normal software.
            </p>
          </div>
        )}

        {behavior.behaviors.length>0&&(
          <div style={{display:"flex",flexDirection:"column",gap:8}}>
            {behavior.behaviors.map((b,i)=>{
              const bc=b.severity==="critical"?C.red:b.severity==="high"?C.orange:b.severity==="medium"?C.yellow:C.green;
              const isExp=expandedIdx===i;
              const mitre=MITRE_MAP[b.flag]||[];
              return(
                <div key={i} style={{borderRadius:10,border:`1px solid ${bc}20`,
                  background:`${bc}05`,overflow:"hidden",cursor:"pointer"}}
                  onClick={()=>setExpandedIdx(isExp?null:i)}>
                  <div style={{display:"flex",alignItems:"center",gap:12,padding:"13px 16px"}}>
                    <div style={{width:40,height:40,borderRadius:10,flexShrink:0,
                      background:`${bc}15`,display:"flex",alignItems:"center",
                      justifyContent:"center",color:bc,fontSize:16}}>
                      <i className={`fa-solid ${b.icon}`}/>
                    </div>
                    <div style={{flex:1}}>
                      <div style={{fontSize:14,fontWeight:600,color:C.text}}>{b.text}</div>
                      <div style={{display:"flex",gap:6,marginTop:5,flexWrap:"wrap"}}>
                        <SevPill severity={b.severity}/>
                        {mitre.map(m=><MitreBadge key={m.id} id={m.id} name={m.name}/>)}
                      </div>
                    </div>
                    <i className={`fa-solid fa-chevron-${isExp?"up":"down"}`} style={{color:C.textDim,fontSize:11}}/>
                  </div>
                  {isExp&&(
                    <div style={{padding:"0 16px 14px 16px",borderTop:`1px solid ${bc}15`}} className="animate-fast">
                      <div style={{marginTop:12,display:"grid",gridTemplateColumns:"1fr 1fr",gap:10}}>
                        <div style={{padding:"8px 12px",background:C.surface2,borderRadius:8,
                          border:`1px solid ${C.border}`,fontSize:11}}>
                          <div style={{color:C.textDim,marginBottom:3,fontWeight:600,
                            textTransform:"uppercase",letterSpacing:0.8}}>Detection Flag</div>
                          <code style={{fontFamily:"var(--mono)",color:C.textMuted}}>{b.flag}</code>
                        </div>
                        <div style={{padding:"8px 12px",background:C.surface2,borderRadius:8,
                          border:`1px solid ${C.border}`,fontSize:11}}>
                          <div style={{color:C.textDim,marginBottom:3,fontWeight:600,
                            textTransform:"uppercase",letterSpacing:0.8}}>Score Contribution</div>
                          <span style={{fontFamily:"var(--mono)",color:C.red,fontWeight:700}}>+{b.score} risk points</span>
                        </div>
                      </div>
                      {mitre.length>0&&(
                        <div style={{marginTop:10,padding:"10px 12px",background:`${C.cyan}08`,
                          border:`1px solid ${C.cyan}20`,borderRadius:8}}>
                          <div style={{fontSize:10,color:C.cyan,fontWeight:700,textTransform:"uppercase",
                            letterSpacing:1,marginBottom:8}}>MITRE ATT&CK Mapping</div>
                          {mitre.map(m=>(
                            <div key={m.id} style={{display:"flex",gap:10,alignItems:"center",marginBottom:4}}>
                              <MitreBadge id={m.id} name={m.name}/>
                              <span style={{fontSize:12,color:C.textMuted}}>{m.name}</span>
                              <span style={{fontSize:11,color:C.textDim,marginLeft:"auto",fontStyle:"italic"}}>{m.tactic}</span>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>

      {advanced&&behavior.flags.length>0&&(
        <Collapsible title="All Detection Flags" icon="fa-flag" badge={behavior.flags.length}>
          <div style={{display:"flex",flexWrap:"wrap",gap:6}}>
            {behavior.flags.map((flag,i)=>(
              <span key={i} style={{padding:"4px 10px",borderRadius:6,
                background:`${C.primary}12`,color:C.primary,
                border:`1px solid ${C.primary}25`,fontSize:11,fontFamily:"var(--mono)",fontWeight:600}}>
                {flag}
              </span>
            ))}
          </div>
        </Collapsible>
      )}
      {advanced&&technical.apis.length>0&&(
        <Collapsible title="Imported APIs" icon="fa-code" badge={technical.apis.length}>
          {Object.keys(technical.apiTierCounts).length>0&&(
            <div style={{display:"flex",gap:8,flexWrap:"wrap",marginBottom:12}}>
              {Object.entries(technical.apiTierCounts).map(([tier,count])=>count>0&&(
                <span key={tier} style={{padding:"3px 10px",borderRadius:12,fontSize:11,fontWeight:700,
                  background:tier==="critical"?`${C.red}20`:tier==="dangerous"?`${C.orange}20`:tier==="elevated"?`${C.yellow}20`:`${C.green}15`,
                  color:tier==="critical"?C.red:tier==="dangerous"?C.orange:tier==="elevated"?C.yellow:C.green}}>
                  {tier}: {count}
                </span>
              ))}
            </div>
          )}
          <div style={{display:"flex",flexWrap:"wrap",gap:5}}>
            {technical.apis.slice(0,120).map((api,i)=>(
              <code key={i} style={{padding:"3px 8px",borderRadius:5,background:C.surface2,
                fontFamily:"var(--mono)",fontSize:11,color:C.textMuted,border:`1px solid ${C.border}`}}>
                {typeof api==="string"?api:api.normalized||JSON.stringify(api)}
              </code>
            ))}
            {technical.apis.length>120&&<span style={{fontSize:11,color:C.textDim,padding:"3px 8px"}}>+{technical.apis.length-120} more</span>}
          </div>
        </Collapsible>
      )}
      {advanced&&(
        <Collapsible title="String & Entropy Details" icon="fa-wave-square">
          <div style={{display:"grid",gridTemplateColumns:"repeat(3,1fr)",gap:12}}>
            {[
              ["PE Entropy",technical.peEntropy?.toFixed(3)??"N/A",technical.peEntropy>7.2],
              ["Total Strings",technical.strings.length,false],
              ["Obfuscation Ratio",`${((technical.stringAnalysis.obfuscated_ratio||0)*100).toFixed(1)}%`,
                (technical.stringAnalysis.obfuscated_ratio||0)>0.3],
            ].map(([label,value,warn])=>(
              <div key={label} style={{textAlign:"center",padding:"12px 8px",borderRadius:8,
                background:C.surface2,border:`1px solid ${warn?C.red+"30":C.border}`}}>
                <div style={{fontSize:22,fontWeight:800,color:warn?C.red:C.text,fontFamily:"var(--mono)"}}>{value}</div>
                <div style={{fontSize:10,color:C.textDim,marginTop:4,textTransform:"uppercase",letterSpacing:0.8}}>{label}</div>
              </div>
            ))}
          </div>
        </Collapsible>
      )}
    </div>
  );
}

// ═══════════════════════════════════════════════════════════════
// YARA VIEW
// ═══════════════════════════════════════════════════════════════
function YaraView({report,advanced}){
  if(!report) return null;
  const{technical}=report;
  const matches=technical.yaraMatches||[];
  const[search,setSearch]=useState("");
  const[sevFilter,setSevFilter]=useState("all");
  const[expanded,setExpanded]=useState(null);

  const filtered=matches.filter(m=>{
    const name=(m.rule_name||m||"").toLowerCase();
    return name.includes(search.toLowerCase())&&
      (sevFilter==="all"||m.severity===sevFilter);
  });

  const stats={
    total:matches.length,
    critical:matches.filter(m=>m.severity==="critical").length,
    high:matches.filter(m=>m.severity==="high").length,
    medium:matches.filter(m=>m.severity==="medium").length,
    low:matches.filter(m=>!m.severity||m.severity==="low").length,
  };

  const ruleColor=(sev)=>sev==="critical"?C.red:sev==="high"?C.orange:sev==="medium"?C.yellow:C.textMuted;

  return(
    <div style={{display:"flex",flexDirection:"column",gap:18}} className="animate-fade stagger">
      <div style={{background:C.surface,borderRadius:12,padding:"20px 24px",
        border:`1px solid ${matches.length>0?C.red+"30":C.border}`}}>
        <div style={{display:"flex",alignItems:"center",justifyContent:"space-between",flexWrap:"wrap",gap:14}}>
          <div style={{display:"flex",alignItems:"center",gap:14}}>
            <div style={{width:52,height:52,borderRadius:14,
              background:matches.length>0?`${C.red}15`:`${C.green}12`,
              display:"flex",alignItems:"center",justifyContent:"center",
              fontSize:24,border:`2px solid ${matches.length>0?C.red+"30":C.green+"25"}`,
              boxShadow:matches.length>0?`0 0 20px ${C.red}25`:`0 0 20px ${C.green}20`}}>
              {matches.length>0?"🔴":"✅"}
            </div>
            <div>
              <div style={{fontSize:10,color:C.textDim,textTransform:"uppercase",letterSpacing:1.8,fontWeight:700}}>YARA Engine Results</div>
              <div style={{fontSize:22,fontWeight:800,fontFamily:"var(--heading)",
                color:matches.length>0?C.red:C.green,marginTop:2}}>
                {matches.length>0?`${matches.length} Rule${matches.length!==1?"s":""} Triggered`:"No Matches"}
              </div>
            </div>
          </div>
          <div style={{display:"flex",gap:12}}>
            {[["Critical",stats.critical,C.red],["High",stats.high,C.orange],
              ["Medium",stats.medium,C.yellow],["Low/Info",stats.low,C.textMuted]].map(([label,val,color])=>(
              <div key={label} style={{textAlign:"center",minWidth:64,
                padding:"8px 14px",background:C.surface2,borderRadius:10,border:`1px solid ${C.border}`}}>
                <div style={{fontSize:22,fontWeight:800,color,fontFamily:"var(--heading)",letterSpacing:-1}}>{val}</div>
                <div style={{fontSize:9,color:C.textDim,textTransform:"uppercase",letterSpacing:1,fontWeight:700,marginTop:2}}>{label}</div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {matches.length>0?(
        <div style={{background:C.surface,borderRadius:12,padding:"22px 24px",border:`1px solid ${C.border}`}}>
          <div style={{display:"flex",alignItems:"center",justifyContent:"space-between",marginBottom:16,gap:10,flexWrap:"wrap"}}>
            <div style={{fontSize:11,color:C.textDim,textTransform:"uppercase",
              letterSpacing:1.5,fontWeight:700,display:"flex",alignItems:"center",gap:8}}>
              <i className="fa-solid fa-virus"/> Matched Rules
            </div>
            <div style={{display:"flex",gap:8,alignItems:"center"}}>
              <div style={{position:"relative"}}>
                <i className="fa-solid fa-magnifying-glass" style={{position:"absolute",left:10,
                  top:"50%",transform:"translateY(-50%)",color:C.textDim,fontSize:11}}/>
                <input type="search" placeholder="Search rules..." value={search}
                  onChange={e=>setSearch(e.target.value)} style={{paddingLeft:30,width:180,fontSize:12}}/>
              </div>
              {["all","critical","high","medium"].map(f=>(
                <button key={f} onClick={()=>setSevFilter(f)}
                  style={{padding:"4px 10px",borderRadius:6,fontSize:11,fontWeight:600,
                    cursor:"pointer",textTransform:"capitalize",
                    border:`1px solid ${sevFilter===f?C.primary:C.border}`,
                    background:sevFilter===f?`${C.primary}20`:"transparent",
                    color:sevFilter===f?C.primary:C.textMuted,fontFamily:"inherit",transition:"all 0.15s"}}>
                  {f}
                </button>
              ))}
            </div>
          </div>
          <div style={{display:"flex",flexDirection:"column",gap:8}}>
            {filtered.length===0?(
              <div style={{padding:30,textAlign:"center",color:C.textDim,fontSize:13}}>No rules match your filter</div>
            ):filtered.map((match,i)=>{
              const ruleName=match.rule_name||match||"Unknown Rule";
              const sev=match.severity||"medium";
              const color=ruleColor(sev);
              const isExp=expanded===i;
              const tags=match.tags||[];
              const meta=match.meta||{};
              const strings=match.strings_matched||[];
              return(
                <div key={i} style={{borderRadius:10,border:`1px solid ${color}20`,background:`${color}04`,overflow:"hidden"}}>
                  <div style={{display:"flex",alignItems:"center",gap:12,padding:"12px 16px",cursor:"pointer"}}
                    onClick={()=>setExpanded(isExp?null:i)}>
                    <div style={{width:36,height:36,borderRadius:10,flexShrink:0,
                      background:`${color}15`,display:"flex",alignItems:"center",justifyContent:"center",color,fontSize:14}}>
                      <i className="fa-solid fa-virus"/>
                    </div>
                    <div style={{flex:1,minWidth:0}}>
                      <div style={{fontFamily:"var(--mono)",fontSize:13,fontWeight:700,color:C.text,wordBreak:"break-all"}}>
                        {ruleName}<CopyButton value={ruleName}/>
                      </div>
                      {tags.length>0&&(
                        <div style={{display:"flex",gap:5,marginTop:5,flexWrap:"wrap"}}>
                          {tags.map((tag,j)=>(
                            <span key={j} style={{fontSize:10,padding:"2px 7px",borderRadius:4,
                              background:`${C.primary}15`,color:C.primary,fontWeight:600,fontFamily:"var(--mono)"}}>{tag}</span>
                          ))}
                        </div>
                      )}
                    </div>
                    <div style={{display:"flex",gap:8,alignItems:"center",flexShrink:0}}>
                      {strings.length>0&&<span style={{fontSize:11,color:C.textDim}}>{strings.length} string{strings.length!==1?"s":""}</span>}
                      <SevPill severity={sev}/>
                      <i className={`fa-solid fa-chevron-${isExp?"up":"down"}`} style={{color:C.textDim,fontSize:10}}/>
                    </div>
                  </div>
                  {isExp&&(
                    <div style={{padding:"0 16px 16px",borderTop:`1px solid ${color}15`}} className="animate-fast">
                      {Object.keys(meta).length>0&&(
                        <div style={{marginTop:12}}>
                          <div style={{fontSize:10,color:C.textDim,textTransform:"uppercase",letterSpacing:1,fontWeight:700,marginBottom:8}}>Rule Metadata</div>
                          <div style={{display:"grid",gridTemplateColumns:"repeat(auto-fill,minmax(160px,1fr))",gap:8}}>
                            {Object.entries(meta).map(([k,v])=>(
                              <div key={k} style={{padding:"7px 10px",background:C.surface2,borderRadius:7,border:`1px solid ${C.border}`}}>
                                <div style={{fontSize:9,color:C.textDim,textTransform:"uppercase",letterSpacing:0.8,fontWeight:700,marginBottom:3}}>{k}</div>
                                <div style={{fontSize:12,color:C.textMuted,fontFamily:"var(--mono)",wordBreak:"break-all"}}>{String(v)}</div>
                              </div>
                            ))}
                          </div>
                        </div>
                      )}
                      {strings.length>0&&(
                        <div style={{marginTop:12}}>
                          <div style={{fontSize:10,color:C.textDim,textTransform:"uppercase",letterSpacing:1,fontWeight:700,marginBottom:8}}>
                            Matched Strings ({strings.length})
                          </div>
                          <div style={{display:"flex",flexDirection:"column",gap:5,maxHeight:220,overflowY:"auto"}}>
                            {strings.map((s,j)=>(
                              <div key={j} style={{display:"flex",gap:10,alignItems:"flex-start",
                                padding:"7px 10px",background:C.surface2,borderRadius:7,
                                border:`1px solid ${C.border}`,fontSize:11}}>
                                <code style={{color:C.cyan,fontFamily:"var(--mono)",flexShrink:0,minWidth:80}}>
                                  0x{(s.offset||0).toString(16).padStart(8,"0")}
                                </code>
                                <code style={{color,fontFamily:"var(--mono)",flexShrink:0,minWidth:80}}>{s.identifier}</code>
                                <code style={{color:C.textMuted,fontFamily:"var(--mono)",wordBreak:"break-all",flex:1}}>{s.value}</code>
                                <CopyButton value={s.value||""}/>
                              </div>
                            ))}
                          </div>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      ):(
        <div style={{background:C.surface,borderRadius:12,padding:60,border:`1px solid ${C.border}`,textAlign:"center"}}>
          <i className="fa-solid fa-shield-check" style={{fontSize:54,color:C.green,marginBottom:16,opacity:0.6}}/>
          <h3 style={{color:C.text,marginBottom:8,fontSize:20,fontFamily:"var(--heading)"}}>No YARA Signatures Matched</h3>
          <p style={{color:C.textMuted,fontSize:14,maxWidth:380,margin:"0 auto",lineHeight:1.7}}>
            This file did not trigger any of the loaded YARA rules. This is a positive indicator,
            though behavioral analysis should still be reviewed.
          </p>
        </div>
      )}
    </div>
  );
}

// ═══════════════════════════════════════════════════════════════
// MITRE ATT&CK VIEW — verdict-aware (only shown for suspicious/malicious)
// ═══════════════════════════════════════════════════════════════

// Expert evidence map: maps MITRE technique IDs to supporting API/behavioral evidence
const MITRE_EXPERT_EVIDENCE = {
  "T1055":     {apis:["VirtualAllocEx","WriteProcessMemory","OpenProcess","CreateRemoteThread"],   why:"Process injection requires allocating memory in a remote process and writing shellcode to it."},
  "T1055.012": {apis:["NtUnmapViewOfSection","VirtualAllocEx","SetThreadContext","ResumeThread"],  why:"Process hollowing unmaps a legitimate process image and maps malicious code in its place."},
  "T1134":     {apis:["OpenProcessToken","AdjustTokenPrivileges","DuplicateTokenEx"],              why:"Token manipulation allows privilege escalation by stealing or forging process tokens."},
  "T1027":     {apis:["RtlDecompressBuffer","CryptDecrypt","VirtualProtect"],                      why:"Obfuscated code is decoded at runtime to evade static detection."},
  "T1027.002": {apis:["VirtualAlloc","VirtualProtect","IsDebuggerPresent"],                        why:"Packed binaries decompress malicious code into executable memory at runtime."},
  "T1071":     {apis:["InternetOpen","InternetConnect","HttpSendRequest","WSASocket","connect"],   why:"Application-layer protocols (HTTP/S, DNS) are used to blend C2 traffic with normal traffic."},
  "T1568.002": {apis:["gethostbyname","getaddrinfo","DnsQuery"],                                   why:"DGA domains are algorithmically generated to make C2 infrastructure hard to block."},
  "T1036":     {apis:["CreateFile","MoveFileEx","SetFileAttributes"],                              why:"Masquerading involves renaming or disguising malicious files as legitimate ones."},
  "T1048":     {apis:["InternetOpen","WinHttpSendRequest","send","WSASend"],                       why:"Data is exfiltrated over alternative protocols to bypass DLP controls."},
  "T1059":     {apis:["CreateProcess","ShellExecute","WinExec"],                                   why:"Script interpreters or child processes are spawned to execute malicious commands."},
  "T1588":     {apis:["LoadLibrary","GetProcAddress"],                                             why:"Dynamic API loading is used to import capabilities without exposing them in the import table."},
  "T1036.005": {apis:["CreateFile","MoveFile","CopyFile"],                                        why:"Malware placed in system directories uses legitimate names to avoid suspicion."},
};

// Confidence tier based on behavior severity and signal count
function getMitreTechniqueConfidence(attack, behaviors, signals){
  const b = behaviors.find(bh=>bh.flag===attack.triggeredBy);
  if(!b) return {pct:40, label:"Low", color:C.yellow};
  if(b.severity==="critical") return {pct:88, label:"High", color:C.red};
  if(b.severity==="high")     return {pct:72, label:"Medium", color:C.orange};
  if(b.severity==="medium")   return {pct:55, label:"Medium", color:C.yellow};
  return {pct:38, label:"Low", color:C.textMuted};
}

function MitreView({report, advanced}){
  if(!report) return null;
  const attacks=report.behavior.mitreAttacks;
  const tactics=[...new Set(attacks.map(a=>a.tactic))];
  const isSafe = report.risk.level==="safe";
  const behaviors = report.behavior.behaviors || [];
  const apiTierCounts = report.technical.apiTierCounts || {};

  return(
    <div style={{display:"flex",flexDirection:"column",gap:18}} className="animate-fade stagger">
      <div style={{background:C.surface,borderRadius:12,padding:"20px 24px",
        border:`1px solid ${attacks.length>0?C.cyan+"30":C.border}`}}>
        <div style={{display:"flex",alignItems:"center",gap:12,marginBottom:16}}>
          <div style={{width:42,height:42,borderRadius:12,
            background:attacks.length>0?`${C.cyan}15`:`${C.green}12`,
            display:"flex",alignItems:"center",justifyContent:"center",
            fontSize:20,border:`2px solid ${attacks.length>0?C.cyan+"30":C.green+"25"}`}}>
            <i className="fa-solid fa-crosshairs" style={{color:attacks.length>0?C.cyan:C.green}}/>
          </div>
          <div>
            <div style={{fontSize:10,color:C.textDim,textTransform:"uppercase",letterSpacing:1.8,fontWeight:700}}>MITRE ATT&CK Framework</div>
            <div style={{fontSize:20,fontWeight:800,fontFamily:"var(--heading)",
              color:attacks.length>0?C.cyan:C.green,marginTop:2}}>
              {attacks.length>0?`${attacks.length} Technique${attacks.length!==1?"s":""} Mapped`:"No Techniques Mapped"}
            </div>
          </div>
          {advanced&&attacks.length>0&&(
            <div style={{marginLeft:"auto",padding:"4px 12px",borderRadius:7,
              background:`${C.cyan}15`,border:`1px solid ${C.cyan}30`,
              fontSize:10,color:C.cyan,fontWeight:700,textTransform:"uppercase",letterSpacing:1}}>
              <i className="fa-solid fa-flask" style={{marginRight:5}}/>Expert Mode
            </div>
          )}
        </div>

        {/* Safe verdict explanation */}
        {isSafe&&attacks.length===0&&(
          <div style={{padding:"16px 20px",borderRadius:10,background:`${C.green}08`,
            border:`1px solid ${C.green}20`,marginTop:8}}>
            <p style={{color:C.textMuted,fontSize:13,lineHeight:1.6,margin:0}}>
              No MITRE ATT&CK techniques were mapped for this file. Technique mapping is only performed
              when suspicious or malicious indicators are detected with sufficient confidence.
              This file's verdict is <strong style={{color:C.green}}>Safe</strong>.
            </p>
          </div>
        )}

        {attacks.length>0&&(
          <div style={{display:"flex",flexDirection:"column",gap:14}}>
            {tactics.map(tactic=>{
              const tacticAttacks=attacks.filter(a=>a.tactic===tactic);
              return(
                <div key={tactic}>
                  <div style={{fontSize:10,color:C.textDim,textTransform:"uppercase",
                    letterSpacing:1.5,fontWeight:700,marginBottom:8,paddingLeft:2}}>
                    <i className="fa-solid fa-angle-right" style={{marginRight:6,color:C.cyan}}/>
                    {tactic}
                  </div>
                  <div style={{display:"flex",flexDirection:"column",gap:advanced?10:6}}>
                    {tacticAttacks.map((a,i)=>{
                      const conf = getMitreTechniqueConfidence(a, behaviors);
                      const expertEvidence = MITRE_EXPERT_EVIDENCE[a.id];
                      const behavior = behaviors.find(b=>b.flag===a.triggeredBy);
                      return(
                        <div key={i} style={{borderRadius:10,background:`${C.cyan}06`,
                          border:`1px solid ${C.cyan}${advanced?"28":"18"}`,overflow:"hidden"}}>
                          <div style={{display:"flex",alignItems:"flex-start",gap:12,padding:"12px 16px"}}>
                            <MitreBadge id={a.id} name={a.name}/>
                            <div style={{flex:1}}>
                              <div style={{fontSize:13,fontWeight:600,color:C.text}}>{a.name}</div>
                              <div style={{fontSize:11,color:C.textDim,marginTop:2}}>
                                Triggered by: <code style={{fontFamily:"var(--mono)",fontSize:10,color:C.textMuted}}>{a.triggeredBy}</code>
                                <span style={{marginLeft:8,color:C.textDim}}>·</span>
                                <span style={{marginLeft:6,color:conf.color,fontSize:10,fontWeight:700}}>{conf.label} confidence ({conf.pct}%)</span>
                              </div>
                              {advanced&&(
                                <div style={{marginTop:6,display:"flex",alignItems:"center",gap:8}}>
                                  <span style={{fontSize:10,color:C.textDim}}>Confidence:</span>
                                  <div style={{width:80,height:5,borderRadius:3,background:C.surface2,overflow:"hidden"}}>
                                    <div style={{width:`${conf.pct}%`,height:"100%",borderRadius:3,
                                      background:conf.color,transition:"width 0.6s ease"}}/>
                                  </div>
                                  <span style={{fontSize:11,fontWeight:700,color:conf.color,fontFamily:"var(--mono)"}}>{conf.pct}%</span>
                                  <span style={{fontSize:10,color:conf.color,fontWeight:600}}>{conf.label}</span>
                                </div>
                              )}
                            </div>
                            <a href={`https://attack.mitre.org/techniques/${a.id.replace(".","/")}/`}
                              target="_blank" rel="noopener noreferrer"
                              onClick={e=>e.stopPropagation()}
                              style={{marginLeft:"auto",fontSize:11,color:C.primary,
                                display:"flex",alignItems:"center",gap:4,textDecoration:"none",flexShrink:0}}>
                              <i className="fa-solid fa-arrow-up-right-from-square" style={{fontSize:10}}/>ATT&CK
                            </a>
                          </div>
                          {advanced&&expertEvidence&&(
                            <div style={{padding:"10px 16px 14px",borderTop:`1px solid ${C.cyan}15`,
                              background:`${C.cyan}03`}}>
                              <div style={{display:"grid",gridTemplateColumns:"1fr 1fr",gap:10}}>
                                <div>
                                  <div style={{fontSize:9,color:C.textDim,textTransform:"uppercase",
                                    letterSpacing:1,fontWeight:700,marginBottom:6}}>Supporting Evidence</div>
                                  <div style={{display:"flex",flexWrap:"wrap",gap:4}}>
                                    {expertEvidence.apis.map((api,j)=>(
                                      <code key={j} style={{fontSize:10,padding:"2px 7px",borderRadius:4,
                                        background:C.surface2,color:C.cyan,border:`1px solid ${C.cyan}20`,
                                        fontFamily:"var(--mono)"}}>{api}</code>
                                    ))}
                                  </div>
                                </div>
                                <div>
                                  <div style={{fontSize:9,color:C.textDim,textTransform:"uppercase",
                                    letterSpacing:1,fontWeight:700,marginBottom:6}}>Why This Was Mapped</div>
                                  <p style={{fontSize:11,color:C.textMuted,lineHeight:1.5,margin:0}}>
                                    {expertEvidence.why}
                                  </p>
                                </div>
                              </div>
                              {behavior&&(
                                <div style={{marginTop:10,padding:"7px 10px",background:`${C.surface}`,
                                  border:`1px solid ${C.border}`,borderRadius:6,
                                  display:"flex",alignItems:"center",gap:8}}>
                                  <i className={`fa-solid ${behavior.icon}`}
                                    style={{color:behavior.severity==="critical"?C.red:behavior.severity==="high"?C.orange:C.yellow,fontSize:12}}/>
                                  <span style={{fontSize:11,color:C.textMuted}}>
                                    Detection: <strong style={{color:C.text}}>{behavior.text}</strong>
                                    <span style={{marginLeft:8,fontSize:10,color:C.textDim}}>(+{behavior.score} risk pts)</span>
                                  </span>
                                </div>
                              )}
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                </div>
              );
            })}
          </div>
        )}

        {!isSafe&&attacks.length===0&&(
          <div style={{textAlign:"center",padding:30}}>
            <p style={{color:C.textMuted,fontSize:14}}>No ATT&CK techniques were mapped for this file.</p>
          </div>
        )}
      </div>

      {/* ── EXPERT MODE: Tactic Coverage Summary ─────────────────────── */}
      {advanced&&attacks.length>0&&(
        <div style={{background:C.surface,borderRadius:12,padding:"18px 24px",border:`1px solid ${C.cyan}20`}}>
          <div style={{fontSize:11,color:C.textDim,textTransform:"uppercase",letterSpacing:1.5,
            fontWeight:700,marginBottom:14,display:"flex",alignItems:"center",gap:8}}>
            <i className="fa-solid fa-sitemap" style={{color:C.cyan}}/> Expert — Tactic Coverage Matrix
          </div>
          <div style={{display:"flex",flexWrap:"wrap",gap:8}}>
            {[...new Set(attacks.map(a=>a.tactic))].map(tactic=>{
              const count=attacks.filter(a=>a.tactic===tactic).length;
              return(
                <div key={tactic} style={{padding:"8px 14px",borderRadius:8,
                  background:`${C.cyan}08`,border:`1px solid ${C.cyan}20`}}>
                  <div style={{fontSize:10,color:C.cyan,fontWeight:700,textTransform:"uppercase",
                    letterSpacing:0.8}}>{tactic}</div>
                  <div style={{fontSize:18,fontWeight:800,color:C.text,fontFamily:"var(--heading)",
                    marginTop:2}}>{count}<span style={{fontSize:11,color:C.textDim,marginLeft:3}}>
                    technique{count!==1?"s":""}</span>
                  </div>
                </div>
              );
            })}
          </div>
          <div style={{marginTop:14,padding:"10px 12px",background:C.surface2,borderRadius:8,
            border:`1px solid ${C.border}`,fontSize:12,color:C.textDim,lineHeight:1.6}}>
            <strong style={{color:C.text}}>Analyst note:</strong> Technique mappings are derived from
            detection flags triggered during static analysis. Confidence is proportional to the severity
            of the triggering behavior. All mappings should be validated with dynamic analysis or sandbox results.
          </div>
        </div>
      )}
    </div>
  );
}

// ═══════════════════════════════════════════════════════════════
// TIMELINE VIEW
// ═══════════════════════════════════════════════════════════════
function TimelineView({timeline}){
  const[expanded,setExpanded]=useState(null);
  const[filter,setFilter]=useState("all");
  const filtered=timeline.filter(t=>filter==="all"||t.type===filter);
  const typeColors={session:C.primary,analysis:C.yellow,complete:C.green,error:C.red,action:"#3b82f6"};
  const typeCounts={};
  timeline.forEach(t=>{typeCounts[t.type]=(typeCounts[t.type]||0)+1;});
  return(
    <div style={{display:"flex",flexDirection:"column",gap:18}} className="animate-fade">
      <div style={{background:C.surface,borderRadius:12,padding:"22px 24px",border:`1px solid ${C.border}`}}>
        <div style={{display:"flex",alignItems:"center",justifyContent:"space-between",
          marginBottom:18,flexWrap:"wrap",gap:10}}>
          <div style={{display:"flex",alignItems:"center",gap:10}}>
            <div style={{width:32,height:32,borderRadius:8,background:`${C.primary}15`,
              display:"flex",alignItems:"center",justifyContent:"center",color:C.primary}}>
              <i className="fa-solid fa-clock-rotate-left"/>
            </div>
            <div>
              <div style={{fontSize:15,fontWeight:700,color:C.text,fontFamily:"var(--heading)"}}>Analysis Session Timeline</div>
              <div style={{fontSize:11,color:C.textDim,marginTop:2}}>{timeline.length} events recorded</div>
            </div>
          </div>
          <div style={{display:"flex",gap:6,flexWrap:"wrap"}}>
            {["all",...Object.keys(typeCounts)].map(f=>(
              <button key={f} onClick={()=>setFilter(f)}
                style={{padding:"4px 10px",borderRadius:6,fontSize:11,fontWeight:600,
                  cursor:"pointer",textTransform:"capitalize",
                  border:`1px solid ${filter===f?typeColors[f]||C.primary:C.border}`,
                  background:filter===f?`${typeColors[f]||C.primary}18`:"transparent",
                  color:filter===f?typeColors[f]||C.primary:C.textMuted,
                  fontFamily:"inherit",transition:"all 0.15s"}}>
                {f} {f!=="all"&&typeCounts[f]&&`(${typeCounts[f]})`}
              </button>
            ))}
          </div>
        </div>
        <div style={{display:"flex",flexDirection:"column",gap:0,position:"relative"}}>
          <div style={{position:"absolute",left:19,top:8,bottom:8,width:2,
            background:`linear-gradient(to bottom,${C.border},${C.primary}30,${C.border})`,borderRadius:1}}/>
          {filtered.map((item)=>{
            const color=typeColors[item.type]||C.textMuted;
            const isExp=expanded===item.id;
            return(
              <div key={item.id} style={{display:"flex",gap:14,padding:"10px 0",
                position:"relative",zIndex:1,cursor:"pointer"}}
                onClick={()=>setExpanded(isExp?null:item.id)}>
                <div style={{width:40,height:40,borderRadius:10,background:C.bg,
                  border:`2px solid ${color}30`,flexShrink:0,
                  display:"flex",alignItems:"center",justifyContent:"center",
                  color,fontSize:14,
                  boxShadow:item.status==="running"?`0 0 12px ${C.yellow}40`:"none"}}>
                  <i className={`fa-solid ${item.icon}${item.status==="running"?" fa-spin":""}`}/>
                </div>
                <div style={{flex:1,paddingTop:2}}>
                  <div style={{display:"flex",alignItems:"center",gap:8,marginBottom:3}}>
                    <span style={{fontSize:14,fontWeight:600,color:C.text}}>{item.title}</span>
                    <span style={{fontSize:10,color:C.textDim,fontFamily:"var(--mono)"}}>{item.time}</span>
                    {item.status==="running"&&(
                      <span style={{fontSize:10,color:C.yellow,display:"flex",alignItems:"center",gap:4}}>
                        <i className="fa-solid fa-circle-notch fa-spin" style={{fontSize:9}}/>Running
                      </span>
                    )}
                    {item.status==="done"&&<span style={{fontSize:10,color:C.green}}><i className="fa-solid fa-check" style={{marginRight:3}}/>Completed</span>}
                    {item.status==="error"&&<span style={{fontSize:10,color:C.red}}><i className="fa-solid fa-xmark" style={{marginRight:3}}/>Failed</span>}
                  </div>
                  <div style={{fontSize:13,color:C.textMuted,lineHeight:1.4}}>{item.detail}</div>
                </div>
                <i className={`fa-solid fa-chevron-${isExp?"up":"down"}`} style={{color:C.textDim,fontSize:10,marginTop:14}}/>
              </div>
            );
          })}
        </div>
        {timeline.length===0&&(
          <div style={{textAlign:"center",padding:40,color:C.textDim}}>
            <i className="fa-solid fa-clock" style={{fontSize:32,marginBottom:12,opacity:0.4}}/>
            <p>No events recorded yet</p>
          </div>
        )}
      </div>
    </div>
  );
}

// ═══════════════════════════════════════════════════════════════
// COMMAND PALETTE
// ═══════════════════════════════════════════════════════════════
function CommandPalette({open,onClose,onAction}){
  const[query,setQuery]=useState("");
  const inputRef=useRef(null);
  useEffect(()=>{if(open){setQuery("");setTimeout(()=>inputRef.current?.focus(),50);}},[open]);
  const items=CMD_ITEMS.filter(c=>!query||c.label.toLowerCase().includes(query.toLowerCase()));
  if(!open) return null;
  return(
    <div className="drawer-overlay" style={{zIndex:9999}} onClick={onClose}>
      <div style={{position:"fixed",top:"15vh",left:"50%",transform:"translateX(-50%)",
        width:"min(560px,92vw)",background:C.surface,borderRadius:14,
        border:`1px solid ${C.border2}`,boxShadow:"0 24px 80px rgba(0,0,0,0.6)",
        overflow:"hidden",zIndex:10000,animation:"slideInUp 0.18s ease-out"}}
        onClick={e=>e.stopPropagation()}>
        <div style={{display:"flex",alignItems:"center",gap:12,padding:"14px 18px",
          borderBottom:`1px solid ${C.border}`}}>
          <i className="fa-solid fa-magnifying-glass" style={{color:C.textDim,fontSize:14}}/>
          <input ref={inputRef} type="text" placeholder="Type a command or search..."
            value={query} onChange={e=>setQuery(e.target.value)}
            style={{flex:1,background:"none",border:"none",color:C.text,fontSize:15,fontFamily:"inherit",outline:"none"}}
            onKeyDown={e=>{
              if(e.key==="Escape") onClose();
              if(e.key==="Enter"&&items.length>0){onAction(items[0].action);onClose();}
            }}/>
          <kbd style={{background:C.surface2,border:`1px solid ${C.border2}`,borderRadius:5,
            padding:"2px 7px",fontSize:11,color:C.textDim}}>ESC</kbd>
        </div>
        <div style={{maxHeight:340,overflowY:"auto"}}>
          {items.length===0
            ?<div style={{padding:24,textAlign:"center",color:C.textDim,fontSize:13}}>No results</div>
            :items.map((item,i)=>(
            <div key={i} onClick={()=>{onAction(item.action);onClose();}}
              style={{display:"flex",alignItems:"center",gap:12,padding:"11px 18px",
                cursor:"pointer",borderBottom:`1px solid ${C.border}20`,transition:"background 0.12s"}}
              onMouseEnter={e=>e.currentTarget.style.background=C.surface2}
              onMouseLeave={e=>e.currentTarget.style.background="transparent"}>
              <div style={{width:30,height:30,borderRadius:8,background:`${C.primary}15`,
                display:"flex",alignItems:"center",justifyContent:"center",color:C.primary,fontSize:13}}>
                <i className={`fa-solid ${item.icon}`}/>
              </div>
              <span style={{fontSize:14,color:C.text}}>{item.label}</span>
            </div>
          ))}
        </div>
        <div style={{padding:"8px 18px",borderTop:`1px solid ${C.border}`,
          display:"flex",gap:12,fontSize:11,color:C.textDim}}>
          <span><kbd style={{background:C.surface2,border:`1px solid ${C.border2}`,
            borderRadius:4,padding:"1px 5px",marginRight:4}}>↵</kbd>Select</span>
          <span><kbd style={{background:C.surface2,border:`1px solid ${C.border2}`,
            borderRadius:4,padding:"1px 5px",marginRight:4}}>ESC</kbd>Close</span>
        </div>
      </div>
    </div>
  );
}

// ═══════════════════════════════════════════════════════════════
// ROOT APP
// ═══════════════════════════════════════════════════════════════
export default function App(){
  const[view,          setView]         =useState("dashboard");
  const[file,          setFile]         =useState(null);
  const[result,        setResult]       =useState(null);
  const[loading,       setLoading]      =useState(false);
  const[advancedMode,  setAdvancedMode] =useState(false);
  const[saveStatus,    setSaveStatus]   =useState("");
  const[scanProgress,  setScanProgress] =useState(0);
  const[scanDone,      setScanDone]     =useState(false);
  const[cmdOpen,       setCmdOpen]      =useState(false);
  const[engineOnline,  setEngineOnline] =useState(null);
  const[sessionId,     setSessionId]    =useState(null);
  const[whyFlaggedOpen,setWhyFlaggedOpen]=useState(false);
  const[confirmModal,  setConfirmModal] =useState(null);
  const[toasts,        setToasts]       =useState([]);
  const[scanHistory,   setScanHistory]  =useState([]);

  const[timeline,setTimeline]=useState([{
    id:1,type:"session",icon:"fa-play",
    title:"Session Started",detail:"RAVEN engine ready for analysis",
    time:new Date().toLocaleTimeString()
  }]);

  const report=useMemo(()=>generateUIReport(result,file?.name),[result,file]);

  const addTimeline=useCallback((item)=>{
    setTimeline(prev=>[{id:Date.now(),time:new Date().toLocaleTimeString(),...item},...prev]);
  },[]);

  const addToast=useCallback((message,type="info")=>{
    const id=Date.now();
    setToasts(prev=>[...prev,{id,message,type}]);
  },[]);

  const removeToast=useCallback((id)=>{
    setToasts(prev=>prev.filter(t=>t.id!==id));
  },[]);

  // Health check
  useEffect(()=>{
    fetch("http://127.0.0.1:5000/health")
      .then(r=>r.json())
      .then(d=>setEngineOnline(d.status==="ok"))
      .catch(()=>setEngineOnline(false));
  },[]);

  // Ctrl+K
  useEffect(()=>{
    const handler=(e)=>{
      if((e.ctrlKey||e.metaKey)&&e.key==="k"){e.preventDefault();setCmdOpen(o=>!o);}
      if(e.key==="Escape"){setCmdOpen(false);setWhyFlaggedOpen(false);}
    };
    window.addEventListener("keydown",handler);
    return()=>window.removeEventListener("keydown",handler);
  },[]);

  const saveReport=useCallback(()=>{
    if(!report) return;
    setSaveStatus("saving");
    const ts=new Date().toISOString().replace(/[:.]/g,"-").slice(0,19);
    const fn=(report.file.name||"analysis").replace(/\.[^/.]+$/,"");
    const html=generateHtmlReport(report,advancedMode,timeline,sessionId);
    const blob=new Blob([html],{type:"text/html"});
    const url=URL.createObjectURL(blob);
    const a=document.createElement("a");
    a.href=url;
    a.download=`${fn}_analysis_report_${ts}.html`;
    document.body.appendChild(a);a.click();
    document.body.removeChild(a);URL.revokeObjectURL(url);
    addTimeline({type:"action",icon:"fa-download",title:"Report Saved",
      detail:`${fn}_analysis_report_${ts}.html`});
    setSaveStatus("saved");
    addToast("Report saved successfully","success");
    setTimeout(()=>setSaveStatus(""),3000);
  },[report,advancedMode,timeline,sessionId,addTimeline,addToast]);

  const handleQuarantine=useCallback(async()=>{
    try{
      const res=await fetch("http://127.0.0.1:5000/quarantine",{
        method:"POST",
        headers:{"Content-Type":"application/json"},
        body:JSON.stringify({session_id:sessionId})
      });
      const data=await res.json();
      if(data.status==="success"||data.status==="warning"){
        addToast(data.status==="success"?`Quarantined as: ${data.quarantined_as}`:data.message,"success");
        addTimeline({type:"action",icon:"fa-lock",title:"File Quarantined",
          detail:data.quarantined_as||"File quarantined"});
      } else {
        addToast(data.message||"Quarantine failed","error");
      }
    }catch(e){
      addToast("Could not reach backend — is the engine running?","error");
    }
    setConfirmModal(null);
  },[sessionId,addTimeline,addToast]);

  const handleRemove=useCallback(async()=>{
    try{
      const res=await fetch("http://127.0.0.1:5000/remove-threat",{
        method:"POST",
        headers:{"Content-Type":"application/json"},
        body:JSON.stringify({session_id:sessionId})
      });
      const data=await res.json();
      if(data.status==="success"||data.status==="warning"){
        addToast(data.message||"File removed","success");
        addTimeline({type:"action",icon:"fa-trash-can",title:"Threat Removed",
          detail:data.message||"File deleted"});
      } else {
        addToast(data.message||"Remove failed","error");
      }
    }catch(e){
      addToast("Could not reach backend — is the engine running?","error");
    }
    setConfirmModal(null);
  },[sessionId,addTimeline,addToast]);

  const handleCmdAction=useCallback((action)=>{
    if(action.startsWith("nav:")){setView(action.slice(4));return;}
    if(action==="upload"){document.getElementById("fileInput")?.click();return;}
    if(action==="toggleExpert"){setAdvancedMode(v=>!v);return;}
    if(action==="save"){if(report)saveReport();return;}
    if(action==="whyFlagged"){if(report)setWhyFlaggedOpen(true);return;}
    if(action==="quarantine"){if(report&&report.risk.level!=="safe")setConfirmModal({type:"quarantine"});return;}
    if(action==="removeThreat"){if(report&&report.risk.level!=="safe")setConfirmModal({type:"remove"});return;}
    if(action==="clear"){setResult(null);setFile(null);setSaveStatus("");setSessionId(null);return;}
  },[report,saveReport]);

  const uploadFile=async()=>{
    if(!file) return;
    setLoading(true);setScanProgress(0);setScanDone(false);
    setSaveStatus("");setResult(null);
    addTimeline({type:"session",icon:"fa-file-arrow-up",title:"File Uploaded",detail:file.name});

    const runningEvents=[];
    const progressInterval=setInterval(()=>{
      setScanProgress(p=>{
        const next=Math.min(p+Math.random()*8+2,94);
        const addEvent=(id,title,icon,detail)=>{
          if(!runningEvents.find(e=>e.title===title)){
            runningEvents.push({id,title});
            addTimeline({id,type:"analysis",icon,title,detail,status:"running"});
          }
        };
        if(next>15&&next<20) addEvent(Date.now(),"Static Analysis","fa-microchip","Examining file structure...");
        if(next>35&&next<40) addEvent(Date.now()+1,"PE Inspection","fa-file-binary","Parsing PE headers...");
        if(next>55&&next<60) addEvent(Date.now()+2,"Network Correlation","fa-globe","Scanning for external connections...");
        if(next>75&&next<80) addEvent(Date.now()+3,"Behavioral Analysis","fa-brain","Evaluating behavioral patterns...");
        if(next>88&&next<92) addEvent(Date.now()+4,"YARA Engine","fa-virus","Matching signatures...");
        return next;
      });
    },200);

    const formData=new FormData();
    formData.append("file",file);

    try{
      const res=await fetch("http://127.0.0.1:5000/analyze",{method:"POST",body:formData});
      const data=await res.json();
      clearInterval(progressInterval);
      setScanProgress(100);setScanDone(true);

      if(data.status==="success"&&data.result){
        setResult(data.result);
        if(data.session_id)setSessionId(data.session_id);
        const score=data.result?.threat_intel?.score||0;
        const cls=data.result?.threat_intel?.classification||"";
        const risk=getRiskLevel(score,cls);
        const rl=risk.level;
        setTimeline(prev=>prev.map(item=>
          item.status==="running"?{...item,status:"done",detail:item.detail+" — Complete"}:item
        ));
        addTimeline({
          type:"complete",icon:"fa-check-circle",
          title:`Analysis Complete — ${rl.charAt(0).toUpperCase()+rl.slice(1)}`,
          detail:`Score: ${score}/100 · ${data.analysis_time||""}`,
          status:"done"
        });
        setScanHistory(prev=>[{
          id:Date.now(),
          fileName:file.name,
          score,
          riskLevel:rl,
          scannedAt:new Date().toLocaleTimeString(),
          resultSnapshot:data.result,
        },...prev.slice(0,19)]);
        setTimeout(()=>{setScanProgress(0);setScanDone(false);},1200);
        setView("dashboard");
        addToast(`Analysis complete — ${rl.charAt(0).toUpperCase()+rl.slice(1)}`,
          rl==="dangerous"?"error":rl==="suspicious"?"warning":"success");
      } else {
        setTimeline(prev=>prev.map(item=>
          item.status==="running"?{...item,status:"error",detail:item.detail+" — Failed"}:item
        ));
        addTimeline({type:"error",icon:"fa-circle-xmark",title:"Analysis Failed",
          detail:data.message||"Unknown error",status:"error"});
        addToast(data.message||"Analysis failed","error");
        setScanProgress(0);setScanDone(false);
      }
    }catch(err){
      clearInterval(progressInterval);
      setScanProgress(0);setScanDone(false);
      setTimeline(prev=>prev.map(item=>
        item.status==="running"?{...item,status:"error",detail:item.detail+" — Failed"}:item
      ));
      addTimeline({type:"error",icon:"fa-triangle-exclamation",title:"Connection Error",
        detail:"Cannot reach backend on port 5000",status:"error"});
      addToast("Cannot reach backend — is the engine running?","error");
    }
    setLoading(false);
  };

  const NAV_ITEMS=[
    {id:"dashboard",icon:"fa-chart-pie",         label:"Dashboard",    badge:null},
    {id:"network",  icon:"fa-globe",             label:"Network",      badge:report?.network?.risk?.level==="high"?"!":null},
    {id:"behavior", icon:"fa-brain",             label:"Behavior",     badge:report?.behavior?.behaviors?.length>0?report.behavior.behaviors.length:null},
    {id:"yara",     icon:"fa-virus",             label:"YARA",         badge:report?.technical?.yaraMatches?.length>0?report.technical.yaraMatches.length:null},
    {id:"mitre",    icon:"fa-crosshairs",        label:"MITRE ATT&CK", badge:report?.behavior?.mitreAttacks?.length>0?report.behavior.mitreAttacks.length:null},
    {id:"timeline", icon:"fa-clock-rotate-left", label:"Timeline",     badge:null},
    {id:"history",  icon:"fa-history",           label:"Scan History", badge:scanHistory.length>0?scanHistory.length:null},
  ];

  const titleMap={
    dashboard:"Security Overview",network:"Network Intelligence",
    behavior:"Behavior Analysis",yara:"YARA Analysis",
    mitre:"MITRE ATT&CK",timeline:"Forensic Timeline",history:"Scan History",
  };

  return(
    <div style={{display:"flex",height:"100vh",background:C.bg,color:C.text,
      fontFamily:"var(--sans)",overflow:"hidden"}}>

      {/* ── OVERLAYS ───────────────────────── */}
      <CommandPalette open={cmdOpen} onClose={()=>setCmdOpen(false)} onAction={handleCmdAction}/>

      {whyFlaggedOpen&&report&&(
        <WhyFlaggedModal report={report} onClose={()=>setWhyFlaggedOpen(false)}/>
      )}

      {confirmModal&&(
        <ConfirmModal
          title={confirmModal.type==="quarantine"?"Quarantine Threat File":"Remove Threat File"}
          message={confirmModal.type==="quarantine"
            ?`Move "${report?.file?.name}" to the quarantine folder? The file will be renamed with a .locked extension and cannot be executed.`
            :`This action permanently removes "${report?.file?.name}" from disk. This cannot be undone.`}
          confirmLabel={confirmModal.type==="quarantine"?"Quarantine":"Delete Permanently"}
          confirmColor={confirmModal.type==="quarantine"?C.yellow:C.red}
          onConfirm={confirmModal.type==="quarantine"?handleQuarantine:handleRemove}
          onCancel={()=>setConfirmModal(null)}
        />
      )}

      <ToastContainer toasts={toasts} removeToast={removeToast}/>

      {/* ── SIDEBAR ──────────────────────── */}
      <aside style={{width:240,background:C.surface,borderRight:`1px solid ${C.border}`,
        display:"flex",flexDirection:"column",padding:"22px 0",flexShrink:0}}>
        <div style={{display:"flex",alignItems:"center",gap:11,padding:"0 20px",marginBottom:28}}>
          <div style={{width:40,height:40,borderRadius:12,
            background:`linear-gradient(135deg,${C.primary},#4338ca)`,
            display:"flex",alignItems:"center",justifyContent:"center",
            color:"#fff",fontSize:18,flexShrink:0,
            boxShadow:`0 0 20px ${C.primary}40`}}>
            <i className="fa-solid fa-shield-halved"/>
          </div>
          <div>
            <div style={{fontSize:17,fontWeight:900,letterSpacing:2.5,color:C.text,
              textTransform:"uppercase",fontFamily:"var(--heading)"}}>RAVEN</div>
            <div style={{fontSize:9,color:C.primary,fontWeight:700,letterSpacing:1.5,
              textTransform:"uppercase",marginTop:1}}>Malware Intelligence</div>
          </div>
        </div>

        <nav style={{display:"flex",flexDirection:"column",gap:2,padding:"0 12px",flex:1}}>
          {NAV_ITEMS.map(item=>(
            <div key={item.id} onClick={()=>setView(item.id)}
              className="nav-item-hover"
              style={{display:"flex",alignItems:"center",gap:11,
                padding:"10px 12px",borderRadius:8,cursor:"pointer",fontSize:13,
                fontWeight:view===item.id?700:500,
                color:view===item.id?C.primary:C.textMuted,
                background:view===item.id?`${C.primary}12`:"transparent",
                position:"relative"}}>
              <i className={`fa-solid ${item.icon}`} style={{width:18,textAlign:"center",flexShrink:0}}/>
              <span>{item.label}</span>
              {item.badge!=null&&(
                <span style={{position:"absolute",right:10,
                  background:item.badge==="!"?C.red:`${C.primary}30`,
                  color:item.badge==="!"?"#fff":C.primary,
                  fontSize:10,fontWeight:800,padding:"1px 7px",
                  borderRadius:10,minWidth:20,textAlign:"center",
                  border:item.badge==="!"?"none":`1px solid ${C.primary}40`}}>
                  {item.badge}
                </span>
              )}
            </div>
          ))}
        </nav>

        <div style={{padding:"0 16px",display:"flex",flexDirection:"column",gap:10,marginTop:"auto"}}>
          <div style={{display:"flex",alignItems:"center",justifyContent:"space-between",
            padding:"10px 12px",borderRadius:8,border:`1px solid ${C.border}`,background:C.bg}}>
            <span style={{fontSize:11,color:C.textDim,fontWeight:600,textTransform:"uppercase",letterSpacing:1}}>Mode</span>
            <button onClick={()=>setAdvancedMode(!advancedMode)}
              style={{display:"flex",alignItems:"center",gap:6,padding:"5px 10px",borderRadius:6,
                border:`1px solid ${advancedMode?C.primary:C.border}`,
                background:advancedMode?`${C.primary}20`:"transparent",
                color:advancedMode?C.primary:C.textMuted,
                fontSize:11,cursor:"pointer",fontFamily:"inherit",fontWeight:700,transition:"all 0.2s"}}>
              <i className={`fa-solid ${advancedMode?"fa-user-gear":"fa-user"}`}/>
              {advancedMode?"Expert":"Simple"}
            </button>
          </div>
          <button onClick={()=>setCmdOpen(true)}
            style={{display:"flex",alignItems:"center",gap:8,padding:"8px 12px",
              borderRadius:8,border:`1px solid ${C.border}`,background:C.bg,
              color:C.textDim,fontSize:11,cursor:"pointer",fontFamily:"inherit",transition:"all 0.2s"}}
            onMouseEnter={e=>{e.currentTarget.style.borderColor=C.border2;e.currentTarget.style.color=C.textMuted;}}
            onMouseLeave={e=>{e.currentTarget.style.borderColor=C.border;e.currentTarget.style.color=C.textDim;}}>
            <i className="fa-solid fa-keyboard"/>
            <span>Command Palette</span>
            <kbd style={{marginLeft:"auto",background:C.surface2,border:`1px solid ${C.border2}`,
              borderRadius:4,padding:"1px 5px",fontSize:10,color:C.textDim}}>⌘K</kbd>
          </button>
          <div style={{display:"flex",alignItems:"center",gap:8,
            padding:"8px 12px",borderRadius:8,border:`1px solid ${C.border}`,
            background:C.bg,fontSize:11}}>
            <span style={{width:8,height:8,borderRadius:"50%",flexShrink:0,display:"inline-block",
              background:engineOnline===null?C.yellow:engineOnline?C.green:C.red,
              animation:engineOnline?"pulse 2.2s ease-in-out infinite":"none",
              boxShadow:`0 0 6px ${engineOnline===null?C.yellow:engineOnline?C.green:C.red}`}}/>
            <span style={{color:C.textDim,fontWeight:600}}>
              {engineOnline===null?"Connecting...":engineOnline?"Engine Online":"Engine Offline"}
            </span>
          </div>
        </div>
      </aside>

      {/* ── MAIN ─────────────────────────── */}
      <main style={{flex:1,display:"flex",flexDirection:"column",overflow:"hidden",minWidth:0}}>

        <header style={{display:"flex",alignItems:"center",justifyContent:"space-between",
          padding:"14px 24px",borderBottom:`1px solid ${C.border}`,
          background:C.surface,gap:16,flexShrink:0}}>
          <div style={{display:"flex",alignItems:"center",gap:14,minWidth:0}}>
            <h1 style={{fontSize:19,fontWeight:800,color:C.text,margin:0,whiteSpace:"nowrap",
              fontFamily:"var(--heading)",letterSpacing:-0.3}}>
              {titleMap[view]||"Dashboard"}
            </h1>
            {result&&(
              <div style={{display:"flex",alignItems:"center",gap:6,
                padding:"4px 10px",borderRadius:6,background:C.surface2,
                border:`1px solid ${C.border}`,fontSize:11}}>
                <span style={{width:6,height:6,borderRadius:"50%",display:"inline-block",
                  background:report?.risk?.level==="dangerous"?C.red:report?.risk?.level==="suspicious"?C.yellow:C.green,
                  boxShadow:`0 0 5px ${report?.risk?.icon}`,
                  animation:"pulse 2.2s ease-in-out infinite"}}/>
                <span style={{color:C.textMuted,fontFamily:"var(--mono)",fontWeight:600,
                  maxWidth:200,overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap"}}>
                  {report?.file?.name}
                </span>
              </div>
            )}
          </div>

          <div style={{display:"flex",alignItems:"center",gap:10,flexShrink:0}}>
            <div style={{display:"flex",alignItems:"center",gap:8,padding:"4px 4px 4px 12px",
              borderRadius:10,border:`1px solid ${C.border}`,background:C.bg}}>
              <input type="file" hidden id="fileInput" onChange={e=>{
                const f=e.target.files[0];
                setFile(f);setResult(null);setSaveStatus("");setSessionId(null);
                if(f)addTimeline({type:"session",icon:"fa-file",title:"File Selected",detail:f.name});
              }}/>
              <label htmlFor="fileInput"
                style={{display:"flex",alignItems:"center",gap:8,
                  fontSize:13,color:file?C.textMuted:C.textDim,cursor:"pointer",padding:"5px 0"}}>
                <i className="fa-solid fa-cloud-arrow-up" style={{color:file?C.primary:C.textDim}}/>
                <span style={{maxWidth:160,overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap"}}>
                  {file?file.name:"Choose file..."}
                </span>
              </label>
              <button onClick={uploadFile} disabled={!file||loading}
                style={{display:"flex",alignItems:"center",gap:7,padding:"8px 16px",
                  borderRadius:8,border:"none",
                  background:!file||loading?C.surface3:`linear-gradient(135deg,${C.primary},#4338ca)`,
                  color:!file||loading?C.textDim:"#fff",fontSize:13,fontWeight:700,
                  cursor:!file||loading?"not-allowed":"pointer",
                  fontFamily:"inherit",transition:"all 0.2s",
                  boxShadow:file&&!loading?`0 0 16px ${C.primary}40`:"none",
                  opacity:!file||loading?0.6:1,whiteSpace:"nowrap"}}>
                {loading
                  ?<><i className="fa-solid fa-circle-notch" style={{animation:"spin 1s linear infinite"}}/> Analyzing...</>
                  :<><i className="fa-solid fa-shield-halved"/> Analyze</>}
              </button>
            </div>

            {result&&(
              <button onClick={saveReport} disabled={saveStatus==="saving"}
                style={{display:"flex",alignItems:"center",gap:7,padding:"8px 14px",
                  borderRadius:8,
                  border:`1px solid ${saveStatus==="saved"?C.green:advancedMode?C.primary+"60":C.border}`,
                  background:saveStatus==="saved"?`${C.green}15`:advancedMode?`${C.primary}10`:"transparent",
                  color:saveStatus==="saved"?C.green:advancedMode?C.primary:C.textMuted,
                  fontSize:12,fontWeight:700,cursor:"pointer",fontFamily:"inherit",
                  transition:"all 0.2s",whiteSpace:"nowrap"}}>
                {saveStatus==="saved"
                  ?<><i className="fa-solid fa-check"/> Saved</>
                  :<><i className="fa-solid fa-download"/> Save Report</>}
              </button>
            )}
          </div>
        </header>

        {(loading||(scanDone&&scanProgress===100))&&(
          <ScanPipeline progress={scanProgress} done={scanDone&&!loading}/>
        )}

        <div style={{flex:1,padding:"22px 26px",overflowY:"auto",overflowX:"hidden"}}>
          {!result&&!loading&&view!=="history"&&view!=="timeline"&&(
            <EmptyState onUpload={()=>document.getElementById("fileInput")?.click()}/>
          )}
          {loading&&!result&&(
            <div style={{padding:"0 2px"}}>
              <SkeletonCard h={220}/>
              <div style={{display:"grid",gridTemplateColumns:"1fr 1fr",gap:16,marginTop:0}}>
                <SkeletonCard h={220}/><SkeletonCard h={220}/>
              </div>
              <div style={{display:"grid",gridTemplateColumns:"repeat(4,1fr)",gap:14}}>
                <SkeletonCard h={90}/><SkeletonCard h={90}/><SkeletonCard h={90}/><SkeletonCard h={90}/>
              </div>
            </div>
          )}
          {result&&view==="dashboard"&&(
            <Dashboard report={report} advanced={advancedMode}
              onWhyFlagged={()=>setWhyFlaggedOpen(true)}
              onQuarantine={()=>setConfirmModal({type:"quarantine"})}
              onRemove={()=>setConfirmModal({type:"remove"})}
              sessionId={sessionId} onSave={saveReport}/>
          )}
          {result&&view==="network"  &&<NetworkView  report={report} advanced={advancedMode}/>}
          {result&&view==="behavior" &&<BehaviorView report={report} advanced={advancedMode}/>}
          {result&&view==="yara"     &&<YaraView     report={report} advanced={advancedMode}/>}
          {result&&view==="mitre"    &&<MitreView    report={report} advanced={advancedMode}/>}
          {view==="timeline"         &&<TimelineView timeline={timeline}/>}
          {view==="history"          &&(
            <ScanHistoryView
              history={scanHistory}
              onRestore={(item)=>{
                setResult(item.resultSnapshot);
                setFile({name:item.fileName});
                setView("dashboard");
                addToast(`Restored scan: ${item.fileName}`,"info");
              }}
              onClear={()=>setScanHistory([])}
            />
          )}
          {!result&&view!=="dashboard"&&view!=="timeline"&&view!=="history"&&!loading&&(
            <EmptyState onUpload={()=>document.getElementById("fileInput")?.click()}/>
          )}
        </div>
      </main>
    </div>
  );
}