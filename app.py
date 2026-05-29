from flask import Flask, request, render_template_string
import pickle, re, datetime, email, os, hashlib, urllib.request, json, sqlite3
from email import policy

app = Flask(__name__)
DB  = "history.db"

# ── Load ML Model ────────────────────────────────────────────────────────────
try:    model = pickle.load(open("model.pkl","rb")); vec = pickle.load(open("vectorizer.pkl","rb"))
except: model = vec = None

# ── Database ─────────────────────────────────────────────────────────────────
def db(q, p=(), fetch=False):
    con = sqlite3.connect(DB); con.execute("CREATE TABLE IF NOT EXISTS h(ts,subject,sender,verdict,score,spf,dkim,dmarc,country)")
    if fetch: r = con.execute(q,p).fetchall(); con.close(); return r
    con.execute(q,p); con.commit(); con.close()

# ── Helpers ───────────────────────────────────────────────────────────────────
def get_urls(t):   return re.findall(r'https?://\S+', t)
def get_words(t):
    kws = ["urgent","bank","verify","password","click","free","win","account","suspended",
           "confirm","login","security","update","unusual","limited","expire","claim","prize"]
    return [k for k in kws if k in t.lower()]

def parse_headers(raw):
    return email.message_from_string(raw, policy=policy.default)

def geo(ip):
    if not ip or ip in ("Not Found","Unknown"): return None
    if any(ip.startswith(p) for p in ("192.","10.","172.1","172.2","172.3","127.","0.")): return None
    try:
        with urllib.request.urlopen(
            urllib.request.Request(f"http://ip-api.com/json/{ip}?fields=status,country,regionName,city,isp,org,as,proxy,hosting,lat,lon,zip",
            headers={"User-Agent":"EAP/1"}), timeout=5) as r:
            d = json.loads(r.read())
        if d.get("status")=="success":
            return {k:d.get(k,"N/A") for k in ["country","regionName","city","zip","lat","lon","isp","org","as","proxy","hosting"]}
    except Exception as e: print(f"[GEO] {ip}: {e}")
    return None

def extract_ip(raw):
    for pat in [r'\[([\d]{1,3}(?:\.[\d]{1,3}){3})\]',
                r'HELO\s+\S+\s+\(([\d.]+)\)',
                r'(?:^|\s)([\d]{1,3}(?:\.[\d]{1,3}){3})(?:\s|$|\]|\))']:
        m = re.search(pat, raw)
        if m: return m.group(1)
    return "Not Found"

def get_received(raw):
    msg = parse_headers(raw); result = []
    for r in (msg.get_all("Received") or []):
        r = str(r)
        ip_addr   = extract_ip(r)
        host      = (re.search(r'from\s+([^\s\(\[]+)',r) or re.search(r'',r)).group(1) if re.search(r'from\s+([^\s\(\[]+)',r) else "Unknown"
        by        = re.search(r'by\s+([^\s\(\[]+)',r);   by   = by.group(1)   if by   else "Unknown"
        proto     = re.search(r'with\s+([^\s\(\[]+)',r); proto= proto.group(1) if proto else "SMTP"
        ts        = re.search(r';\s*(.*)',r);             ts   = ts.group(1)   if ts   else "Unknown"
        ip_type   = "Private 🏠" if any(ip_addr.startswith(p) for p in ("192.","10.","172.","127.")) else ("Unknown" if ip_addr=="Not Found" else "Public 🌍")
        flag      = "⚠️ Suspicious" if ip_type=="Public 🌍" and "unknown" in host.lower() else "✅ OK"
        result.append({"raw":r,"ip":ip_addr,"host":host,"by":by,"proto":proto,"ts":ts,"type":ip_type,"flag":flag,"geo":geo(ip_addr)})
    return result

def auth_checks(raw):
    msg  = parse_headers(raw)
    auth = (msg.get("Authentication-Results","") + msg.get("ARC-Authentication-Results","") + msg.get("Received-SPF","")).lower()
    chk  = lambda x: ("Pass ✅","pass") if f"{x}=pass" in auth else (("Fail ❌","fail") if f"{x}=fail" in auth or "does not designate" in auth else ("Not Found","unknown"))
    return {"SPF":chk("spf"),"DKIM":chk("dkim"),"DMARC":chk("dmarc"),
            "Return-Path":(msg.get("Return-Path") or "N/A","info"),
            "Delivered-To":(msg.get("Delivered-To") or "N/A","info")}

def summary(raw):
    msg = parse_headers(raw)
    return {k: msg.get(k) or "N/A" for k in ["Subject","From","To","Date","Message-ID"]}

def relay_delay(raw):
    times = []
    for h in (parse_headers(raw).get_all("Received") or []):
        m = re.search(r';\s*(.*)', str(h))
        if m:
            try: times.append(datetime.datetime.strptime(m.group(1)[:25],"%a, %d %b %Y %H:%M:%S"))
            except: pass
    return int(sum(abs((times[i]-times[i+1]).total_seconds()) for i in range(len(times)-1)))

def sender_rep(raw):
    msg  = parse_headers(raw)
    from_h = msg.get("From",""); reply_h = msg.get("Reply-To",""); ret_p = msg.get("Return-Path","")
    issues=[]; sc=0
    fd=re.findall(r'@([\w\.-]+)',from_h); rd=re.findall(r'@([\w\.-]+)',reply_h); retd=re.findall(r'@([\w\.-]+)',ret_p)
    fd0=fd[0] if fd else None
    if fd0 and rd and fd0!=rd[0]:  issues.append(f"⚠️ Reply-To domain ({rd[0]}) differs from From"); sc+=30
    if fd0 and retd and fd0!=retd[0]: issues.append(f"⚠️ Return-Path domain differs from From"); sc+=20
    for fp in ["gmail.com","yahoo.com","hotmail.com","outlook.com"]:
        if fd0 and fp in fd0: issues.append(f"ℹ️ Free provider ({fd0})"); sc+=10; break
    for ld in ["paypal","amazon","microsoft","google","apple","netflix","bank"]:
        if fd0 and ld in fd0 and f"{ld}.com"!=fd0: issues.append(f"⚠️ Impersonates {ld}.com"); sc+=50; break
    if not issues: issues.append("✅ No issues detected")
    risk = ("High Risk 🔴","red") if sc>=50 else (("Medium 🟡","orange") if sc>=20 else ("Low Risk 🟢","green"))
    return {"from":from_h or "N/A","reply_to":reply_h or "N/A","return_path":ret_p or "N/A","domain":fd0 or "N/A","issues":issues,"risk":risk}

def scan_attach(raw, body=""):
    DANGER = {".exe",".bat",".cmd",".vbs",".js",".jar",".ps1",".scr",".msi",".dll",".lnk",".zip",".rar",".7z",".docm",".xlsm"}
    SUSP   = {".doc",".xls",".ppt",".pdf",".rtf",".html",".htm"}
    try: msg = email.message_from_string(raw+"\n\n"+body, policy=policy.default)
    except: return []
    out=[]
    for p in msg.walk():
        fn = p.get_filename()
        if not fn and "attachment" not in str(p.get("Content-Disposition","")).lower(): continue
        if not fn: fn = f"unnamed.{p.get_content_type().split('/')[-1]}"
        ext = os.path.splitext(fn)[1].lower()
        fhash=size="N/A"
        try:
            pl=p.get_payload(decode=True)
            if pl: size=f"{len(pl)}B"; fhash=hashlib.md5(pl).hexdigest()
        except: pass
        risk = ("Dangerous 🔴","red") if ext in DANGER else (("Suspicious 🟡","orange") if ext in SUSP else ("Safe 🟢","green"))
        out.append({"name":fn,"type":p.get_content_type(),"ext":ext,"size":size,"md5":fhash,"risk":risk})
    return out

# ── Rule-Based Scoring ────────────────────────────────────────────────────────
def rule_score(text, raw=""):
    sc=0; full=(raw+" "+text).lower()
    if raw:
        msg  = parse_headers(raw)
        auth = (msg.get("Authentication-Results","") + msg.get("Received-SPF","")).lower()
        if "spf=fail"  in auth or "does not designate" in auth: sc+=30
        if "dkim=fail" in auth: sc+=25
        if "dmarc=fail"in auth: sc+=25
        fh = msg.get("From","").lower(); subj = msg.get("Subject","").lower()
        for p in [r'secure[\-\.]?bank',r'bank[\-\.]?alert',r'account[\-\.]?secure']:
            if re.search(p,fh): sc+=20; break
        for kw in ["urgent","suspended","verify","action required","account locked"]:
            if kw in subj: sc+=15; break
        for brand in ["paypal","amazon","microsoft","apple","netflix","bank","chase"]:
            if brand in fh and f"{brand}.com" not in fh: sc+=25; break
    for w,p in [(25,r'account\s+(will\s+be|has\s+been)\s+(suspended|locked)'),(20,r'verify\s+your\s+(account|identity)'),
                (20,r'click\s+(here|now|below)'),(15,r'provide\s+(your\s+)?(password|bank\s+details)'),
                (15,r'dear\s+(customer|user|member)'),(10,r'unusual\s+(activity|access)'),(20,r'account\s+will\s+be\s+suspended')]:
        if re.search(p,full): sc+=w
    for u in get_urls(text):
        if re.search(r'\d+\.\d+\.\d+\.\d+',u): sc+=20
        if any(s in u for s in ["bit.ly","tinyurl","t.co"]): sc+=15
    return min(sc,100)

# ── Prediction ────────────────────────────────────────────────────────────────
def predict(text, raw=""):
    rs = rule_score(text, raw); ms=0; ml_phish=False
    if model:
        try:
            pred=model.predict(vec.transform([text]))[0]; prob=model.predict_proba(vec.transform([text]))[0]
            labels={1,"1","spam","phishing",True}; classes=list(model.classes_)
            idx=next((i for i,c in enumerate(classes) if c in labels),1)
            ms=int(prob[idx]*100); ml_phish=pred in labels
        except: pass
    fs=max(rs,ms); is_ph=(rs>=40) or ml_phish or (fs>=50)
    if not model: is_ph=rs>=40; fs=rs
    risk,col = ("High 🔴","red") if fs>=70 else (("Medium 🟡","orange") if fs>=40 else ("Low 🟢","green"))
    return ("Phishing ⚠️" if is_ph else "Legitimate ✅"), (fs if is_ph else None), (risk if is_ph else None), (col if is_ph else "green"), is_ph, rs, ms

# ── Build Reasons ─────────────────────────────────────────────────────────────
def build_reasons(text, score, raw, rs, ms):
    R=[]; full=(raw+" "+text).lower()
    def add(cat,sev,title,detail): R.append({"cat":cat,"sev":sev,"title":title,"det":detail})
    # Detection summary
    eng = f"<li>📏 Rule Engine: {rs}/100</li>" + (f"<li>🤖 ML Model: {ms}%</li>" if ms else "")
    add("🔍 Detection","critical" if score>=70 else "high",f"Phishing Score: {score}/100",
        f"{'Strong' if score>=80 else 'Multiple'} phishing indicators found.<ul>{eng}</ul>")
    # Auth failures
    if raw:
        msg  = parse_headers(raw)
        auth = (msg.get("Authentication-Results","") + msg.get("Received-SPF","")).lower()
        fails = ([("SPF FAIL — sending server not authorised for this domain")] if "spf=fail" in auth or "does not designate" in auth else []) + \
                ([("DKIM FAIL — email signature invalid or missing")] if "dkim=fail" in auth else []) + \
                ([("DMARC FAIL — domain policy explicitly rejects this email")] if "dmarc=fail" in auth else [])
        if fails: add("📋 Auth Failures","critical",f"{len(fails)} Auth Check(s) Failed",
                      "All three email authentication protocols failed — email is almost certainly forged:<ul>"+"".join(f"<li>⛔ {f}</li>" for f in fails)+"</ul>")
        # Sender domain
        from_h = msg.get("From",""); subj = msg.get("Subject","")
        fd = re.findall(r'@([\w\.-]+)',from_h); sd = fd[0] if fd else ""
        flags=[]
        if re.search(r'secure[\-\.]?bank|bank[\-\.]?alert',sd): flags.append(f"<code>{sd}</code> mimics a bank domain but is NOT a real bank")
        for brand in ["paypal","amazon","microsoft","bank","chase","hsbc"]:
            if brand in sd and f"{brand}.com"!=sd: flags.append(f"<code>{sd}</code> impersonates <b>{brand}.com</b>"); break
        if flags: add("🌐 Spoofed Domain","critical",f"'{sd}' Is Fraudulent",
                      "Domain designed to look official:<ul>"+"".join(f"<li>🚨 {f}</li>" for f in flags)+"</ul>")
        uw=[w for w in ["urgent","suspend","verify","action required","locked"] if w in subj.lower()]
        if uw: add("📣 Urgent Subject","high",f'Subject Uses Fear Tactics: "{subj}"',
                   f"Trigger words: <b>{', '.join(uw)}</b> — creates panic so victims act without thinking.")
    # URLs
    urls=get_urls(text)
    if urls:
        items="".join(f"<li><code>{u}</code> {'— ⚠️ IP-based' if re.search(r'\\d+\\.\\d+\\.\\d+\\.\\d+',u) else ''}</li>" for u in urls)
        add("🔗 Suspicious Links","high",f"{len(urls)} Suspicious URL(s)",
            f"Links that may redirect to fake login pages:<ul>{items}</ul>")
    # Keywords
    words=get_words(text)
    if words:
        kw_exp={"urgent":"False urgency","bank":"Bank impersonation","verify":"Credential harvest",
                "password":"Direct credential request","suspended":"Fake suspension panic","account":"Account access fear"}
        rows="".join(f"<li><b>{k}</b> — {kw_exp.get(k,'Phishing-associated term')}</li>" for k in words)
        add("🔑 Keywords","medium",f"{len(words)} Phishing Keyword(s)",
            f"Words linked to phishing:<ul>{rows}</ul>")
    # Social engineering
    for pat,expl in [(r'your\s+account.{0,20}(suspended|locked)',"Fake account threat"),
                     (r'dear\s+(customer|user|member)',"Generic salutation — phishing never uses your name"),
                     (r'(verify|confirm).{0,20}(account|identity)',"Credential harvesting request")]:
        m=re.search(pat,full)
        if m:
            s=max(0,m.start()-10); e=min(len(full),m.end()+30)
            add("🎭 Social Engineering","high",expl,f"Detected: <code>...{full[s:e]}...</code>")
    return R

# ── Campaign Fingerprinting ───────────────────────────────────────────────────
CAMPAIGNS = [
    {"name":"Banking Credential Harvest","group":"Generic Banking Phishing","severity":"critical",
     "desc":"Impersonates bank security to steal credentials.",
     "iocs":["Account suspension threat","All auth checks fail","Sender domain mimics bank"],
     "pats":[r'secure[\-\.]?bank',r'bank[\-\.]?alert',r'account.*suspend']},
    {"name":"PayPal Phishing Kit","group":"TA505","severity":"high",
     "desc":"Spoofs PayPal to harvest payment credentials.",
     "iocs":["PayPal in domain but not paypal.com","Urgent payment language"],
     "pats":[r'paypal',r'payment.*declined',r'transaction.*failed']},
    {"name":"Microsoft 365 Takeover","group":"Storm-0324","severity":"high",
     "desc":"Targets M365 credentials via DocuSign or SharePoint lures.",
     "iocs":["microsoft/office365 in domain","Shared document lure"],
     "pats":[r'microsoft.*account',r'office\s?365',r'sharepoint']},
    {"name":"CEO / BEC Fraud","group":"BEC","severity":"critical",
     "desc":"Impersonates CEO requesting wire transfer or gift cards.",
     "iocs":["Display name spoofing","Reply-To mismatch","Urgency + secrecy"],
     "pats":[r'wire\s*transfer',r'gift\s*card',r'ceo|chief\s*executive']},
    {"name":"Delivery Failure Lure","group":"FedEx/DHL Phishing","severity":"medium",
     "desc":"Fake parcel failure requesting address or payment details.",
     "iocs":["FedEx/DHL/UPS mention","Tracking number","Re-schedule link"],
     "pats":[r'(fedex|dhl|ups|usps).*fail',r'delivery.*pending']},
]

def fingerprint(text, raw=""):
    full=(text+" "+raw).lower()
    matches=[]
    for c in CAMPAIGNS:
        sc=sum(1 for p in c["pats"] if re.search(p,full))
        if sc>=1: matches.append({**c,"conf":min(100,sc*35)})
    return sorted(matches,key=lambda x:x["conf"],reverse=True)[:2]

# ── Dark Web Keywords ─────────────────────────────────────────────────────────
DW_CATS = {
    "Credential Market":{"sev":"critical","kws":["cvv","dumps","fullz","combolist","stealer logs","infostealer","brute force"],"exp":"Terms from dark web credential markets."},
    "Malware Delivery": {"sev":"critical","kws":["payload","dropper","rat","keylogger","botnet","c2","reverse shell","cobalt strike"],"exp":"Malware campaign terminology."},
    "Financial Fraud":  {"sev":"high",   "kws":["money mule","wire transfer","cashout","gift card","western union","crypto transfer"],"exp":"Financial fraud and money laundering language."},
    "Anonymisation":    {"sev":"medium", "kws":["tor network","vpn bypass","proxy chain","bulletproof hosting","throwaway","temp mail"],"exp":"Attempts to hide sender identity."},
}

def darkweb(text, raw=""):
    full=(text+" "+raw).lower()
    return [{"cat":k,"sev":v["sev"],"found":[w for w in v["kws"] if w in full],"exp":v["exp"]}
            for k,v in DW_CATS.items() if any(w in full for w in v["kws"])]

# ── OSINT / WHOIS ─────────────────────────────────────────────────────────────
def whois_age(domain):
    if not domain or domain=="N/A": return None
    try:
        req=urllib.request.Request(f"https://rdap.org/domain/{domain}",headers={"User-Agent":"EAP/1"})
        with urllib.request.urlopen(req,timeout=4) as r: data=json.loads(r.read())
        creation=next((e["eventDate"][:10] for e in data.get("events",[]) if e.get("eventAction") in ("registration","created")),None)
        if not creation: return {"domain":domain,"creation":"Not found","age":None,"risk":"Unknown"}
        age=(datetime.datetime.utcnow()-datetime.datetime.strptime(creation,"%Y-%m-%d")).days
        risk="🔴 Very New (<30d) HIGH RISK" if age<30 else ("🟡 Recent (<6mo)" if age<180 else "🟢 Established")
        return {"domain":domain,"creation":creation,"age":age,"risk":risk}
    except: return {"domain":domain,"creation":"Lookup failed","age":None,"risk":"Could not determine"}

def osint(raw):
    msg=parse_headers(raw); from_h=msg.get("From","")
    emails=re.findall(r'[\w\.-]+@[\w\.-]+',from_h)
    se=emails[0] if emails else None; sd=se.split("@")[1] if se else None
    flags=[]
    if sd:
        if re.search(r'\d{4,}',sd): flags.append("🔴 Auto-generated domain pattern")
        if sd.split(".")[-1] in {"tk","ml","ga","cf","gq","xyz","top","click"}: flags.append(f"🔴 Suspicious TLD")
        if re.search(r'(secure|login|verify|account|alert)[\-\.]',sd): flags.append("🔴 Security-themed prefix")
        for brand in ["paypal","amazon","microsoft","bank","chase"]:
            if brand in sd and f"{brand}.com"!=sd: flags.append(f"🔴 Impersonates {brand}.com"); break
    auth=(msg.get("Authentication-Results","") + msg.get("Received-SPF","")).lower()
    ti=[{"src":"Auth Headers","type":"Auth Failure","detail":"Domain cannot authenticate this server — spoofing indicator"}] if "fail" in auth else []
    if sd and re.search(r'secure[\-\.]?bank|bank[\-\.]?alert',sd):
        ti.append({"src":"Pattern DB","type":"Known Phishing Pattern","detail":f"{sd} matches banking phishing template"})
    return {"email":se or "N/A","domain":sd or "N/A","whois":whois_age(sd),"flags":flags,"ti":ti}

# ── Main Route ────────────────────────────────────────────────────────────────
@app.route("/", methods=["GET","POST"])
def home():
    ctx={"is_ph": False, "verdict": ""}
    if request.method=="POST":
        text=request.form.get("message",""); raw=request.form.get("headers","")
        if not raw.strip(): return "<h2 style='color:red;text-align:center'>❌ Headers required</h2>"
        verdict,score,risk,color,is_ph,rs,ms = predict(text,raw)
        hops   = get_received(raw); [h.__setitem__("geo",geo(h["ip"])) for h in hops]
        origin = hops[-1] if hops else None
        og     = origin.get("geo") if origin else None
        ctx = dict(verdict=verdict,score=score,risk=risk,color=color,is_ph=is_ph,
                   summary=summary(raw),auth=auth_checks(raw),relay=relay_delay(raw),
                   rep=sender_rep(raw),attach=scan_attach(raw,text),hops=hops,
                   origin=origin,og=og,reasons=build_reasons(text,score or 0,raw,rs,ms) if is_ph else [],
                   campaigns=fingerprint(text,raw),dw=darkweb(text,raw),osint=osint(raw),
                   urls=get_urls(text),words=get_words(text),rs=rs,ms=ms)
        # Save to DB
        a=ctx["auth"]; oc=og.get("country","") if og else ""
        camp=ctx["campaigns"][0]["name"] if ctx["campaigns"] else ("Unknown" if is_ph else "N/A")
        db("INSERT INTO h VALUES(?,?,?,?,?,?,?,?,?)",
           (datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            ctx["summary"].get("Subject","?")[:60], ctx["summary"].get("From","?")[:60],
            verdict, score or 0, a["SPF"][0], a["DKIM"][0], a["DMARC"][0], oc))
    return render_template_string(TEMPLATE, **ctx)

@app.route("/dashboard")
def dashboard():
    rows=db("SELECT ts,subject,sender,verdict,score,spf,dkim,dmarc,country FROM h ORDER BY rowid DESC LIMIT 100",fetch=True)
    stats={"total":len(rows),"phishing":sum(1 for r in rows if r[3]=="Phishing ⚠️"),
           "avg":round(sum(r[4] for r in rows if r[3]=="Phishing ⚠️")/(sum(1 for r in rows if r[3]=="Phishing ⚠️") or 1),1)}
    return render_template_string(DASH_TEMPLATE, rows=rows, stats=stats)

# ── Templates (keep in separate strings for clarity) ─────────────────────────
TEMPLATE = open("templates/main.html").read() if os.path.exists("templates/main.html") else """
<!DOCTYPE html><html lang='en'><head>
<meta charset='UTF-8'><meta name='viewport' content='width=device-width,initial-scale=1'>
<title>Email Analyzer Pro</title>
<link href='https://fonts.googleapis.com/css2?family=JetBrains+Mono&family=Syne:wght@400;700;800&display=swap' rel='stylesheet'>
<script src='https://cdnjs.cloudflare.com/ajax/libs/html2pdf.js/0.10.1/html2pdf.bundle.min.js'></script>
<style>
:root{--bg:#0e0e1a;--sur:#16162a;--sur2:#1e1e38;--brd:#2a2a45;--acc:#7c6fef;--acc2:#5de0c8;
  --tx:#e8e8f0;--mu:#888899;--pass:#22c55e;--fail:#ef4444;--warn:#f59e0b;--r:12px;--rs:7px;}
[data-theme=light]{--bg:#f0f0fa;--sur:#fff;--sur2:#e8e8f8;--brd:#d0d0e8;--tx:#1a1a2e;--mu:#5a5a7a;}
*{box-sizing:border-box;margin:0;padding:0;}
body{background:var(--bg);color:var(--tx);font-family:'Syne',sans-serif;min-height:100vh;transition:.3s;}
.hdr{display:flex;align-items:center;justify-content:space-between;padding:18px 32px;
  background:var(--sur);border-bottom:1px solid var(--brd);position:sticky;top:0;z-index:99;}
.logo{font-size:1.2rem;font-weight:800;}.logo span{color:var(--acc);}
.hdr-r{display:flex;gap:10px;align-items:center;}
.btn{background:var(--sur2);border:1px solid var(--brd);border-radius:20px;padding:7px 16px;
  cursor:pointer;color:var(--tx);font-family:'Syne',sans-serif;font-size:.83rem;font-weight:600;
  text-decoration:none;transition:.2s;display:inline-flex;align-items:center;gap:5px;}
.btn:hover{background:var(--acc);color:#fff;border-color:var(--acc);}
#pAlert{display:none;align-items:center;gap:8px;background:#ef444422;border:2px solid #ef4444;
  border-radius:30px;padding:7px 16px;font-size:.85rem;font-weight:800;color:#ef4444;cursor:pointer;
  animation:aP .6s ease-in-out infinite alternate;}
#pAlert.show{display:flex;}
#lAlert{display:none;align-items:center;gap:8px;background:#22c55e22;border:2px solid #22c55e;
  border-radius:30px;padding:7px 16px;font-size:.85rem;font-weight:800;color:#22c55e;cursor:pointer;
  animation:aL 1.2s ease-in-out infinite alternate;}
#lAlert.show{display:flex;}
@keyframes aP{from{box-shadow:0 0 0 0 #ef444455;}to{box-shadow:0 0 0 8px #ef444400;}}
@keyframes aL{from{box-shadow:0 0 0 0 #22c55e44;}to{box-shadow:0 0 0 8px #22c55e00;}}
.main{max-width:900px;margin:0 auto;padding:28px 20px 60px;}
.card{background:var(--sur);border:1px solid var(--brd);border-radius:var(--r);
  padding:24px;margin-bottom:20px;box-shadow:0 4px 24px rgba(0,0,0,.3);}
.form-grid{display:grid;grid-template-columns:1fr 1fr;gap:14px;}
@media(max-width:640px){.form-grid{grid-template-columns:1fr;}}
label{display:block;font-size:.78rem;font-weight:700;text-transform:uppercase;letter-spacing:.8px;color:var(--mu);margin-bottom:5px;}
textarea{width:100%;height:120px;background:var(--sur2);border:1px solid var(--brd);border-radius:var(--rs);
  color:var(--tx);font-family:'JetBrains Mono',monospace;font-size:.78rem;padding:10px;resize:vertical;}
textarea:focus{outline:none;border-color:var(--acc);}
.btn-lg{display:block;width:100%;margin-top:14px;padding:13px;
  background:linear-gradient(135deg,var(--acc),#9d5de8);border:none;border-radius:var(--rs);
  color:#fff;font-family:'Syne',sans-serif;font-size:1rem;font-weight:700;cursor:pointer;transition:.2s;}
.btn-lg:hover{opacity:.9;}
.vbar{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:14px;
  background:var(--sur);border-radius:var(--r);padding:18px 22px;margin-bottom:12px;
  box-shadow:0 4px 24px rgba(0,0,0,.3);}
.vbar.red{border-left:5px solid #ef4444;}.vbar.orange{border-left:5px solid #f59e0b;}.vbar.green{border-left:5px solid #22c55e;}
.v-lbl{font-size:.75rem;text-transform:uppercase;letter-spacing:1px;color:var(--mu);}
.v-res{display:block;font-size:1.6rem;font-weight:800;margin-top:2px;}
.gauge{width:155px;height:auto;}
.origin{background:var(--sur);border:1px solid var(--brd);border-left:4px solid var(--acc);
  border-radius:var(--r);padding:18px;margin-bottom:12px;}
.origin-t{font-size:.9rem;font-weight:800;color:var(--acc);text-transform:uppercase;margin-bottom:12px;}
.sg{background:var(--sur);border:1px solid var(--brd);border-radius:var(--r);margin-bottom:10px;overflow:hidden;}
.stog{width:100%;background:none;border:none;color:var(--tx);font-family:'Syne',sans-serif;
  font-size:.9rem;font-weight:700;padding:14px 18px;display:flex;align-items:center;justify-content:space-between;cursor:pointer;}
.stog:hover{background:var(--sur2);}
.chev{font-size:.8rem;color:var(--mu);transition:.25s;}.stog.closed .chev{transform:rotate(-90deg);}
.sb{padding:0 18px;max-height:3000px;overflow:hidden;transition:max-height .35s ease,padding .25s;}
.sb.open{padding:4px 18px 16px;}.sb.closed{max-height:0;padding-top:0;padding-bottom:0;}
.dg{display:flex;flex-direction:column;gap:6px;}
.dr{display:flex;gap:10px;flex-wrap:wrap;padding:5px 0;border-bottom:1px solid var(--brd);}
.dr:last-child{border:none;}.lbl{min-width:130px;font-size:.76rem;font-weight:700;text-transform:uppercase;color:var(--mu);}
.val{flex:1;font-size:.87rem;word-break:break-all;}
.pass{color:var(--pass);font-weight:700;}.fail{color:var(--fail);font-weight:700;}.uk{color:var(--mu);}
.ci{border-bottom:1px solid var(--brd);}.ci:last-child{border:none;}
.cbtn{width:100%;background:none;border:none;color:var(--tx);font-family:'Syne',sans-serif;
  font-size:.85rem;font-weight:600;padding:10px 0;display:flex;justify-content:space-between;cursor:pointer;gap:8px;}
.cbtn:hover{color:var(--acc);}
.cc{overflow:hidden;max-height:0;transition:max-height .3s ease;}
.cc.open{max-height:600px;padding-bottom:8px;}
.fw{color:var(--warn);font-size:.8rem;}.fok{color:var(--pass);font-size:.8rem;}
.gi{background:var(--sur2);border-radius:4px;padding:2px 8px;font-size:.78rem;}
.geo-b{display:flex;flex-wrap:wrap;gap:6px;}
.bw{background:#f59e0b22;color:var(--warn);border-radius:4px;padding:2px 8px;font-size:.78rem;font-weight:700;}
.raw-pre{background:var(--sur2);border-radius:var(--rs);padding:7px 9px;font-family:'JetBrains Mono',monospace;
  font-size:.7rem;color:var(--mu);white-space:pre-wrap;word-break:break-all;margin-top:3px;}
.ac{border:1px solid var(--brd);border-radius:var(--rs);padding:10px 14px;margin-bottom:8px;background:var(--sur2);}
.ac.red{border-left:4px solid #ef4444;}.ac.orange{border-left:4px solid #f59e0b;}.ac.green{border-left:4px solid #22c55e;}
.ac-n{font-weight:700;font-size:.9rem;margin-bottom:5px;}
.ac-m{display:flex;flex-wrap:wrap;gap:10px;font-size:.78rem;color:var(--mu);margin-bottom:5px;}
.rc{border-radius:8px;padding:13px 15px;margin-bottom:10px;}
.rc-cat{font-size:.72rem;font-weight:800;text-transform:uppercase;letter-spacing:.8px;margin-bottom:3px;}
.rc-t{font-size:.96rem;font-weight:700;margin-bottom:6px;color:var(--tx);}
.rc-d{font-size:.83rem;color:var(--mu);line-height:1.6;}
.rc-d code{font-family:'JetBrains Mono',monospace;font-size:.76rem;background:var(--sur);padding:1px 4px;border-radius:3px;}
.ph{display:flex;flex-wrap:wrap;align-items:center;gap:5px;}
.ph-hop{background:var(--sur2);border:1px solid var(--brd);border-radius:5px;padding:2px 9px;font-size:.78rem;font-weight:600;}
.ph-warn{border-color:#f59e0b55;color:var(--warn);}.ph-ok{border-color:#22c55e44;color:var(--pass);}
.kw{background:#f59e0b22;color:var(--warn);border:1px solid #f59e0b55;border-radius:20px;padding:2px 10px;font-size:.8rem;font-weight:700;}
.l-badge{background:#22c55e18;color:var(--pass);border:1px solid #22c55e44;border-radius:var(--rs);padding:9px 14px;font-size:.86rem;font-weight:600;}
.rb{display:inline-block;margin-top:5px;padding:2px 10px;border-radius:20px;font-size:.8rem;font-weight:700;}
.rb.red{background:#ef444422;color:#ef4444;border:1px solid #ef444455;}
.rb.orange{background:#f59e0b22;color:#f59e0b;border:1px solid #f59e0b55;}
.eb{display:flex;justify-content:flex-end;gap:8px;margin-top:14px;}
.mu{color:var(--mu);font-size:.83rem;font-style:italic;}
</style></head><body>
<header class='hdr'>
  <div class='logo'>🔐 Email<span>Analyzer</span> Pro</div>
  <div class='hdr-r'>
    <div id='pAlert' onclick='toR()'><span>🚨</span><span>PHISHING DETECTED</span></div>
    <div id='lAlert' onclick='toR()'><span>✅</span><span>LEGITIMATE EMAIL</span></div>
    <a href='/dashboard' class='btn'>📊 Dashboard</a>
    <button class='btn' onclick='thm()' id='tBtn'>☀️ Light</button>
  </div>
</header>
<main class='main'>
<form method='POST' class='card'>
  <div style='font-size:.9rem;font-weight:700;color:var(--mu);text-transform:uppercase;letter-spacing:1px;margin-bottom:14px'>🔍 Analyse Email</div>
  <div class='form-grid'>
    <div><label>Email Body</label><textarea name='message' placeholder='Paste email body here...'></textarea></div>
    <div><label>Full Headers (Required)</label><textarea name='headers' placeholder='Paste raw headers here...' required></textarea></div>
  </div>
  <button type='submit' class='btn-lg'>🚀 Analyze Email</button>
</form>

{% if verdict %}
<div id='res'>
{# Verdict bar #}
<div class='vbar {{color}}'>
  <div>
    <span class='v-lbl'>Verdict</span>
    <span class='v-res'>{{verdict}}</span>
    {% if is_ph and risk %}<span class='rb {{color}}'>{{risk}}</span>
    <div style='font-size:.78rem;color:var(--mu);margin-top:4px'>Rule: {{rs}}/100 | ML: {{ms}}%</div>{% endif %}
  </div>
  <div>
  {% if is_ph and score %}
  {% set circ=282.74 %}{% set dash=(score/100)*circ %}{% set gc="#ef4444" if score>70 else ("#f59e0b" if score>40 else "#22c55e") %}
  <svg class='gauge' viewBox='0 0 220 130'>
    <path d='M 20,110 A 90,90 0 0,1 200,110' fill='none' stroke='#2d2d3f' stroke-width='18' stroke-linecap='round'/>
    <path d='M 20,110 A 90,90 0 0,1 200,110' fill='none' stroke='{{gc}}' stroke-width='18' stroke-linecap='round'
      stroke-dasharray='{{dash|round(1)}} {{(circ-dash)|round(1)}}' pathLength='{{circ}}'/>
    <text x='110' y='105' text-anchor='middle' font-size='32' font-weight='700' fill='{{gc}}'>{{score}}%</text>
    <text x='110' y='125' text-anchor='middle' font-size='11' fill='#888'>Phishing Score</text>
  </svg>
  {% else %}<div class='l-badge'>✅ No phishing score — email appears legitimate</div>{% endif %}
  </div>
</div>

{# Origin #}
{% if origin %}
{% set og=origin.geo %}
<div class='origin'>
  <div class='origin-t'>📍 Email Origin & Travel Path</div>
  <div class='dg'>
    <div class='dr'><span class='lbl'>Origin IP</span><span class='val'><code>{{origin.ip}}</code></span></div>
    <div class='dr'><span class='lbl'>Origin Host</span><span class='val'>{{origin.host}}</span></div>
    {% if og %}
    <div class='dr'><span class='lbl'>Location</span><span class='val'>🌍 {{og.city}}, {{og.regionName}}, {{og.country}}
      {% if og.proxy %}<span class='bw'>🕵️ Proxy/VPN</span>{% endif %}
      {% if og.hosting %}<span class='bw'>🖥️ Datacenter</span>{% endif %}
      {% if og.lat and og.lat!='N/A' %}<a href='https://maps.google.com/?q={{og.lat}},{{og.lon}}' target='_blank' style='color:var(--acc2);margin-left:6px;font-size:.8rem'>🗺️ Map</a>{% endif %}
    </span></div>
    <div class='dr'><span class='lbl'>ISP</span><span class='val'>{{og.isp}}</span></div>
    <div class='dr'><span class='lbl'>Org</span><span class='val'>{{og.org}}</span></div>
    <div class='dr'><span class='lbl'>Coordinates</span><span class='val'>{{og.lat}}, {{og.lon}}</span></div>
    {% else %}<div class='dr'><span class='lbl'>Location</span><span class='val mu'>Private/internal IP or geo lookup blocked</span></div>{% endif %}
    <div class='dr'><span class='lbl'>Travel Path</span><span class='val ph'>
      {% for h in origin.travel_path %}
      {% if not loop.first %}<span style='color:var(--mu)'>→</span>{% endif %}
      <span class='ph-hop {{"ph-warn" if "Suspicious" in h.flag else "ph-ok"}}' title='{{h.ip}}'>{{h.location}}</span>
      {% endfor %}
    </span></div>
  </div>
</div>
{% endif %}

{# Why Phishing #}
{% if is_ph and reasons %}
<div class='sg'>
  <button class='stog' onclick='tog(this)'><span>🚨 Why This Is Phishing ({{reasons|length}} reasons)</span><span class='chev'>▼</span></button>
  <div class='sb open'>
  {% for r in reasons %}
  {% set sc={'critical':('#ef4444','#ef444418','#ef444455'),'high':('#f97316','#f9731618','#f9731655'),'medium':('#f59e0b','#f59e0b18','#f59e0b55')}.get(r.sev,('#6b7280','#6b728018','#6b728055')) %}
  <div class='rc' style='background:{{sc[1]}};border:1px solid {{sc[2]}};border-left:4px solid {{sc[0]}}'>
    <div class='rc-cat' style='color:{{sc[0]}}'>{{r.cat}}</div>
    <div class='rc-t'>{{r.title}}</div>
    <div class='rc-d'>{{r.det|safe}}</div>
  </div>{% endfor %}
  <div style='margin-top:10px;padding:9px 12px;background:var(--sur2);border-radius:7px;font-size:.8rem;color:var(--mu)'>
    💡 <b>Action:</b> Do NOT click links or reply. Report as phishing and delete immediately.
  </div>
  </div>
</div>{% endif %}

{# Campaigns #}
<div class='sg'>
  <button class='stog' onclick='tog(this)'><span>🎯 Campaign Fingerprint ({{campaigns|length}} match)</span><span class='chev'>▼</span></button>
  <div class='sb open'>
  {% for c in campaigns %}
  {% set cc='#ef4444' if c.severity=='critical' else ('#f97316' if c.severity=='high' else '#f59e0b') %}
  <div class='rc' style='background:{{cc}}18;border-left:4px solid {{cc}};border:1px solid {{cc}}44'>
    <div class='rc-cat' style='color:{{cc}}'>🎯 Confidence {{c.conf}}%</div>
    <div class='rc-t'>{{c.name}} — {{c.group}}</div>
    <div class='rc-d'>{{c.desc}}<br><b>IOCs:</b> {{c.iocs|join(', ')}}</div>
  </div>{% else %}<p class='mu'>No known campaign matched.</p>{% endfor %}
  </div>
</div>

{# OSINT #}
<div class='sg'>
  <button class='stog' onclick='tog(this)'><span>🕵️ OSINT & WHOIS Domain Investigation</span><span class='chev'>▼</span></button>
  <div class='sb open'>
  <div class='dg'>
    <div class='dr'><span class='lbl'>Sender Email</span><span class='val'><code>{{osint.email}}</code></span></div>
    <div class='dr'><span class='lbl'>Domain</span><span class='val'><code>{{osint.domain}}</code></span></div>
    {% if osint.whois %}
    <div class='dr'><span class='lbl'>Created</span><span class='val'>{{osint.whois.creation}}</span></div>
    <div class='dr'><span class='lbl'>Age</span><span class='val'>{{osint.whois.age or '?'}} days</span></div>
    <div class='dr'><span class='lbl'>Age Risk</span><span class='val'>{{osint.whois.risk}}</span></div>
    {% endif %}
  </div>
  {% if osint.flags %}<div style='margin-top:10px'><b style='font-size:.8rem'>Domain Flags:</b>
    <ul style='padding-left:16px;margin-top:5px;font-size:.85rem'>{% for f in osint.flags %}<li>{{f}}</li>{% endfor %}</ul>
  </div>{% endif %}
  {% if osint.ti %}<div style='margin-top:10px'><b style='font-size:.8rem'>Threat Intel:</b>
    {% for t in osint.ti %}<div class='rc' style='background:#ef444418;border-left:4px solid #ef4444;border:1px solid #ef444455;margin-top:6px'>
      <div class='rc-cat' style='color:#ef4444'>{{t.src}}</div><div class='rc-t'>{{t.type}}</div><div class='rc-d'>{{t.detail}}</div>
    </div>{% endfor %}
  </div>{% endif %}
  </div>
</div>

{# Dark Web #}
<div class='sg'>
  <button class='stog' onclick='tog(this)'><span>🕶️ Dark Web Keyword Analysis</span><span class='chev'>▼</span></button>
  <div class='sb open'>
  {% for d in dw %}
  {% set dc={'critical':'#ef4444','high':'#f97316','medium':'#f59e0b'}.get(d.sev,'#6b7280') %}
  <div class='rc' style='background:{{dc}}18;border-left:4px solid {{dc}};border:1px solid {{dc}}44;margin-bottom:8px'>
    <div class='rc-cat' style='color:{{dc}}'>🕶️ {{d.cat}}</div>
    <div class='rc-t'>Matched: {% for f in d.found %}<code>{{f}}</code> {% endfor %}</div>
    <div class='rc-d'>{{d.exp}}</div>
  </div>{% else %}<p class='mu'>No dark web keywords detected.</p>{% endfor %}
  </div>
</div>

{# Summary #}
<div class='sg'>
  <button class='stog' onclick='tog(this)'><span>📊 Email Summary</span><span class='chev'>▼</span></button>
  <div class='sb open'>
  <div class='dg'>
    {% for k,v in summary.items() %}<div class='dr'><span class='lbl'>{{k}}</span><span class='val'>{{v}}</span></div>{% endfor %}
    <div class='dr'><span class='lbl'>Relay Delay</span><span class='val'>{{relay}}s {{"⚠️ Unusual" if relay>300 else "✅ Normal"}}</span></div>
  </div></div>
</div>

{# Auth Headers #}
<div class='sg'>
  <button class='stog' onclick='tog(this)'><span>🔐 Authentication Headers</span><span class='chev'>▼</span></button>
  <div class='sb open'><div class='dg'>
  {% for k,(v,s) in auth.items() %}
  <div class='dr'><span class='lbl'>{{k}}</span><span class='val {{"pass" if s=="pass" else ("fail" if s=="fail" else "uk")}}'>{{v}}</span></div>
  {% endfor %}
  </div></div>
</div>

{# Sender Rep #}
<div class='sg'>
  <button class='stog' onclick='tog(this)'><span>👤 Sender Reputation</span><span class='chev'>▼</span></button>
  <div class='sb open'>
  <div class='dg'>
    <div class='dr'><span class='lbl'>From</span><span class='val'>{{rep.from}}</span></div>
    <div class='dr'><span class='lbl'>Reply-To</span><span class='val'>{{rep.reply_to}}</span></div>
    <div class='dr'><span class='lbl'>Return-Path</span><span class='val'>{{rep.return_path}}</span></div>
    <div class='dr'><span class='lbl'>Domain</span><span class='val'>{{rep.domain}}</span></div>
    <div class='dr'><span class='lbl'>Risk</span><span class='val' style='color:{{rep.risk[1]}};font-weight:700'>{{rep.risk[0]}}</span></div>
  </div>
  <ul style='margin-top:8px;padding-left:16px;font-size:.86rem;display:flex;flex-direction:column;gap:4px'>
    {% for i in rep.issues %}<li>{{i}}</li>{% endfor %}
  </ul></div>
</div>

{# Received Hops #}
<div class='sg'>
  <button class='stog' onclick='tog(this)'><span>📨 Received Headers & Geolocation ({{hops|length}} hops)</span><span class='chev'>▼</span></button>
  <div class='sb open'>
  {% for h in hops %}
  <div class='ci'>
    <button class='cbtn' onclick='tog(this)'>
      <span>Hop {{loop.index}}: {{h.host}} → {{h.by}}</span>
      <span class='{{"fw" if "Suspicious" in h.flag else "fok"}}'>{{h.flag}}</span>
    </button>
    <div class='cc'>
      <div class='dg'>
        <div class='dr'><span class='lbl'>IP</span><span class='val'><code>{{h.ip}}</code> <span style='background:var(--sur2);border-radius:4px;padding:2px 6px;font-size:.72rem'>{{h.type}}</span></span></div>
        <div class='dr'><span class='lbl'>Protocol</span><span class='val'>{{h.proto}}</span></div>
        <div class='dr'><span class='lbl'>Time</span><span class='val'>{{h.ts}}</span></div>
        <div class='dr'><span class='lbl'>Geo</span><span class='val geo-b'>
          {% if h.geo %}<span class='gi'>🌍 {{h.geo.city}}, {{h.geo.regionName}}, {{h.geo.country}}</span>
          <span class='gi'>🏢 {{h.geo.isp}}</span>
          {% if h.geo.proxy %}<span class='bw'>🕵️ VPN</span>{% endif %}
          {% if h.geo.hosting %}<span class='bw'>🖥️ DC</span>{% endif %}
          {% if h.geo.lat and h.geo.lat!='N/A' %}<a href='https://maps.google.com/?q={{h.geo.lat}},{{h.geo.lon}}' target='_blank' style='color:var(--acc2);font-size:.78rem'>🗺️ Map</a>{% endif %}
          {% else %}<span style='color:var(--mu);font-style:italic;font-size:.8rem'>Private/unavailable</span>{% endif %}
        </span></div>
        <div class='dr' style='flex-direction:column'><span class='lbl'>Raw</span><pre class='raw-pre'>{{h.raw}}</pre></div>
      </div>
    </div>
  </div>{% endfor %}
  </div>
</div>

{# Attachments #}
<div class='sg'>
  <button class='stog' onclick='tog(this)'><span>📎 Attachment Scanner ({{attach|length}} found)</span><span class='chev'>▼</span></button>
  <div class='sb open'>
  {% for a in attach %}
  <div class='ac {{a.risk[1]}}'>
    <div class='ac-n'>📎 {{a.name}}</div>
    <div class='ac-m'><span>{{a.type}}</span><span>{{a.size}}</span><span>MD5: <code>{{a.md5}}</code></span></div>
    <div style='font-size:.83rem;color:{{a.risk[1]}}'><b>{{a.risk[0]}}</b></div>
  </div>{% else %}<p class='mu'>No attachments detected.</p>{% endfor %}
  </div>
</div>

<div class='eb'>
  <button class='btn' onclick='pdf()'>⬇️ Export Forensic PDF</button>
</div>
</div><!-- #res -->
{% endif %}
</main>

<script>
function thm(){const h=document.documentElement,b=document.getElementById('tBtn');
  h.getAttribute('data-theme')==='light'?(h.removeAttribute('data-theme'),b.textContent='☀️ Light'):(h.setAttribute('data-theme','light'),b.textContent='🌙 Dark');}
function tog(btn){const b=btn.nextElementSibling;if(!b)return;const o=b.classList.contains('open');
  b.classList.toggle('open',!o);b.classList.toggle('closed',o);btn.classList.toggle('closed',o);
  if(b.classList.contains('cc'))b.style.maxHeight=o?'0':'600px';}
document.querySelectorAll('.cc').forEach(e=>e.style.maxHeight='0');
function toR(){const e=document.getElementById('res');if(e)e.scrollIntoView({behavior:'smooth'});}

const IS_PH = {{is_ph|tojson}};
const HAS_RES = {{(verdict != '')|tojson}};

function chime(){try{const c=new(window.AudioContext||window.webkitAudioContext)();
  [523,659,784].forEach((f,i)=>{const s=c.currentTime+i*.28,o=c.createOscillator(),g=c.createGain();
  o.connect(g);g.connect(c.destination);o.type='sine';o.frequency.setValueAtTime(f,s);
  g.gain.setValueAtTime(0,s);g.gain.linearRampToValueAtTime(.4,s+.02);
  g.gain.setValueAtTime(.4,s+.18);g.gain.linearRampToValueAtTime(0,s+.26);
  o.start(s);o.stop(s+.28);});}catch(e){}}

function speak(){try{speechSynthesis.cancel();const m=new SpeechSynthesisUtterance('This is a Legitimate Email.');
  m.rate=.95;m.pitch=1.1;const v=speechSynthesis.getVoices();
  const pv=v.find(x=>x.lang.startsWith('en')&&(x.name.includes('Google')||x.name.includes('Samantha')))||v.find(x=>x.lang.startsWith('en'));
  if(pv)m.voice=pv;speechSynthesis.speak(m);}catch(e){}}

if(IS_PH){document.getElementById('pAlert').classList.add('show');setTimeout(chime,300);}
else if(HAS_RES){document.getElementById('lAlert').classList.add('show');
  speechSynthesis.getVoices().length>0?setTimeout(speak,400):(speechSynthesis.onvoiceschanged=()=>setTimeout(speak,400));}

function pdf(){
  const iP=IS_PH,vc=iP?'#dc2626':'#16a34a',now=new Date().toLocaleString('en-IN',{dateStyle:'full',timeStyle:'short'});
  const verdict=iP?'⚠️ PHISHING EMAIL DETECTED':'✅ LEGITIMATE EMAIL';
  const score=document.querySelector('.gauge text')?.textContent||'N/A';
  const sum=[...document.querySelectorAll('.dg .dr')].slice(0,5).map(r=>`<tr><td class='k'>${r.querySelector('.lbl')?.innerText||''}</td><td>${r.querySelector('.val')?.innerText||''}</td></tr>`).join('');
  const auth=[...document.querySelectorAll('.dg .dr')].filter(r=>['SPF','DKIM','DMARC'].includes(r.querySelector('.lbl')?.innerText||'')).map(r=>{const v=r.querySelector('.val')?.innerText||'';const c=v.includes('Pass')?'#16a34a':v.includes('Fail')?'#dc2626':'#888';return`<tr><td class='k'>${r.querySelector('.lbl').innerText}</td><td style='color:${c};font-weight:700'>${v}</td></tr>`;}).join('');
  const reasons=[...document.querySelectorAll('.rc')].map((c,i)=>`<div style='display:flex;gap:12px;background:#f8f8ff;border-radius:9px;padding:13px;border-left:4px solid #7c6fef;margin-bottom:12px;page-break-inside:avoid'><div style='background:#7c6fef;color:#fff;border-radius:50%;width:24px;height:24px;min-width:24px;display:flex;align-items:center;justify-content:center;font-weight:800;font-size:11px'>${i+1}</div><div><div style='font-size:10px;font-weight:800;text-transform:uppercase;color:#7c6fef;margin-bottom:3px'>${c.querySelector('.rc-cat')?.innerText||''}</div><div style='font-size:13px;font-weight:700;margin-bottom:5px'>${c.querySelector('.rc-t')?.innerText||''}</div><div style='font-size:12px;color:#444;line-height:1.6'>${c.querySelector('.rc-d')?.innerHTML||''}</div></div></div>`).join('');
  const origin=[...document.querySelectorAll('.origin .dg .dr')].map(r=>`<tr><td class='k'>${r.querySelector('.lbl')?.innerText||''}</td><td>${r.querySelector('.val')?.innerText||''}</td></tr>`).join('');
  const hops=[...document.querySelectorAll('.ci')].map((item,i)=>{const rows=[...item.querySelectorAll('.dg .dr')].map(r=>`<tr><td class='k'>${r.querySelector('.lbl')?.innerText||''}</td><td>${r.querySelector('.val')?.innerText||''}</td></tr>`).join('');return`<div style='margin-bottom:10px;border:1px solid #e8e8f0;border-radius:7px;overflow:hidden'><div style='background:#f0f0ff;padding:7px 12px;font-weight:700;font-size:12px'>📡 Hop ${i+1}</div><table>${rows}</table></div>`;}).join('');
  const kw=[...document.querySelectorAll('.kw')].map(t=>t.innerText).join(', ')||'None';
  const urls=[...document.querySelectorAll('.url-list li')].map(l=>`<li>${l.innerText}</li>`).join('')||'<li>None</li>';
  const attach=[...document.querySelectorAll('.ac')].map(a=>{const rc=a.classList.contains('red')?'#dc2626':a.classList.contains('orange')?'#d97706':'#16a34a';return`<div style='border-left:4px solid ${rc};background:#fafafa;border-radius:6px;padding:9px 13px;margin-bottom:8px'><div style='font-weight:700;font-size:12px'>${a.querySelector('.ac-n')?.innerText||''}</div><div style='font-size:11px;color:#555'>${a.querySelector('.ac-m')?.innerText||''}</div></div>`;}).join('')||'<p style="color:#888;font-style:italic">No attachments detected.</p>';
  const html=`<!DOCTYPE html><html><head><meta charset='UTF-8'><style>
  *{box-sizing:border-box;margin:0;padding:0;}body{font-family:'Segoe UI',Arial,sans-serif;font-size:13px;color:#1a1a2e;}
  .cov{background:linear-gradient(135deg,#0e0e1a,#1e1e38);color:#fff;padding:45px 40px;text-align:center;}
  .ct{font-size:24px;font-weight:800;margin-bottom:6px;}.ct span{color:#7c6fef;}
  .vb{display:inline-block;background:${vc}22;border:2px solid ${vc};border-radius:10px;padding:12px 28px;margin:16px 0;}
  .vt{font-size:20px;font-weight:800;color:${vc};}
  .pg{padding:30px 38px;}.sec{margin-bottom:24px;page-break-inside:avoid;}
  .st{font-size:14px;font-weight:800;border-left:4px solid #7c6fef;padding-left:9px;margin-bottom:10px;text-transform:uppercase;letter-spacing:.5px;}
  table{width:100%;border-collapse:collapse;font-size:12.5px;}
  td{padding:7px 10px;border-bottom:1px solid #e8e8f0;vertical-align:top;}
  td.k{font-weight:700;color:#555;width:36%;text-transform:uppercase;font-size:11px;letter-spacing:.4px;}
  .tw{border:1px solid #e8e8f0;border-radius:7px;overflow:hidden;}
  .ve{background:${vc}0d;border:1px solid ${vc}44;border-radius:9px;padding:14px 16px;font-size:13px;line-height:1.7;}
  .ib{background:#fffbeb;border:1px solid #fcd34d;border-radius:7px;padding:9px 13px;font-size:12px;line-height:1.6;margin-top:10px;}
  .ln{background:#f0fdf4;border:1px solid #86efac;border-radius:9px;padding:13px 16px;font-size:13px;line-height:1.7;}
  .ft{background:#f8f8ff;border-top:1px solid #e8e8f0;padding:12px 38px;font-size:10.5px;color:#888;text-align:center;}
  .sb{display:inline-block;background:${vc}18;border:2px solid ${vc};border-radius:7px;padding:7px 18px;font-size:26px;font-weight:900;color:${vc};}
  </style></head><body>
  <div class='cov'><div style='font-size:48px;margin-bottom:10px'>${iP?'🚨':'✅'}</div>
  <div class='ct'>Email<span>Analyzer</span> Pro</div>
  <div style='font-size:12px;color:#888;margin-bottom:20px'>Email Security Forensic Report</div>
  <div class='vb'><div class='vt'>${verdict}</div></div>
  <div style='font-size:11px;color:#aaa;margin-top:12px'>${now}</div></div>
  <div class='pg'>
  <div class='sec'><div class='st'>📋 What This Report Means</div>
  <div class='ve'>${iP?`Our system analysed this email and found <strong>multiple warning signs of a phishing attack</strong> — where criminals impersonate trusted organisations to steal passwords, money, or personal information.<br><br>Phishing Score: <strong style='color:#dc2626'>${score}/100</strong>. Higher = more dangerous.<br><br><strong>Do NOT click links, do NOT reply, report as phishing and delete immediately.</strong>`:`Our system found <strong>no signs of phishing</strong>. This email appears genuine and safe.<br><br>Always stay cautious — if something feels wrong, verify with the sender directly before taking action.`}</div></div>
  ${iP?`<div class='sec'><div class='st'>📊 Phishing Risk Score</div><div style='text-align:center;padding:8px 0'><div class='sb'>${score}</div><br><span style='font-size:11px;color:#888;text-transform:uppercase;letter-spacing:.5px'>Out of 100 — Higher = more dangerous</span></div>
  <div class='ib'><strong>Score meaning:</strong> Above 70 = High Risk 🔴 | Above 40 = Medium Risk 🟡 | Below 40 = Low Risk 🟢. This email scored <strong>${score}</strong>.</div></div>`:''}
  <div class='sec'><div class='st'>📧 Email Details</div><p style='font-size:12px;color:#555;margin-bottom:8px'>The "From" address is who the email claims to be from — but criminals can fake this.</p><div class='tw'><table>${sum}</table></div></div>
  <div class='sec'><div class='st'>🔐 Authentication Checks (SPF / DKIM / DMARC)</div>
  <div style='background:#f0f0ff;border:1px solid #c7c5f0;border-radius:7px;padding:12px 15px;font-size:12px;line-height:1.7;margin-bottom:10px'>
    SPF, DKIM, and DMARC are like a signature and seal on a letter — they prove an email genuinely came from the claimed sender. Failures mean the email is likely forged.
  </div><div class='tw'><table>${auth||"<tr><td colspan='2' style='color:#888;font-style:italic'>Auth data not available</td></tr>"}</table></div></div>
  ${iP&&reasons?`<div class='sec'><div class='st'>🚨 Why Is This Phishing?</div><p style='font-size:12px;color:#555;margin-bottom:12px'>Each warning sign is explained below in plain language.</p>${reasons}</div>`:''}
  ${!iP?`<div class='sec'><div class='st'>✅ Why Is This Legitimate?</div><div class='ln'>
  <strong>No phishing warning signs found. Here is what we checked:</strong>
  <ul style='margin-top:9px;padding-left:18px;line-height:1.85'>
  <li><strong>Sender Auth:</strong> SPF/DKIM/DMARC raised no red flags</li>
  <li><strong>Sender Domain:</strong> Not fake, new, or impersonating a brand</li>
  <li><strong>No Suspicious Keywords:</strong> No urgency or fake threats detected</li>
  <li><strong>No Dangerous Links:</strong> No IP-based or shortened URLs</li>
  <li><strong>Content Pattern:</strong> Does not match known phishing patterns</li>
  </ul></div></div>`:''}
  <div class='sec'><div class='st'>🌍 Email Origin & Travel Path</div>
  <p style='font-size:12px;color:#555;margin-bottom:9px'>Every email travels through servers before reaching you — like a letter passing through post offices. We trace this to find the true origin.</p>
  ${origin?`<div class='tw' style='margin-bottom:12px'><table>${origin}</table></div>`:''}
  ${hops||'<p style="color:#888;font-style:italic;font-size:12px">No routing info available.</p>'}</div>
  <div class='sec'><div class='st'>🔑 Keywords & Links</div>
  <div class='tw'><table><tr><td class='k'>Suspicious Keywords</td><td style='color:#d97706;font-weight:600'>${kw}</td></tr></table></div>
  <ul style='margin-top:10px;padding-left:16px;font-size:12px;line-height:1.8;color:#444'>${urls}</ul>
  <div class='ib'><strong>Why are links dangerous?</strong> A link can look real but take you to a fake website. Never click — go directly to the website by typing the address yourself.</div></div>
  <div class='sec'><div class='st'>📎 Attachments</div>${attach}
  <div class='ib'><strong>Safety rule:</strong> Never open attachments you were not expecting — even from known senders.</div></div>
  <div class='sec'><div class='st'>${iP?'🛡️ What To Do Right Now':'💡 Stay Safe Online'}</div>
  ${iP?`<table width='100%' style='border:none;font-size:13px;line-height:1.8'>
  <tr><td style='border:none;padding:5px 8px;width:26px;vertical-align:top'>1️⃣</td><td style='border:none;padding:5px 8px'><strong>Do NOT click any links</strong> in the email</td></tr>
  <tr><td style='border:none;padding:5px 8px;vertical-align:top'>2️⃣</td><td style='border:none;padding:5px 8px'><strong>Do NOT reply</strong> or provide passwords, OTPs, or bank details</td></tr>
  <tr><td style='border:none;padding:5px 8px;vertical-align:top'>3️⃣</td><td style='border:none;padding:5px 8px'><strong>Report as phishing</strong> in Gmail/Outlook</td></tr>
  <tr><td style='border:none;padding:5px 8px;vertical-align:top'>4️⃣</td><td style='border:none;padding:5px 8px'><strong>Delete the email</strong> and empty trash</td></tr>
  <tr><td style='border:none;padding:5px 8px;vertical-align:top'>5️⃣</td><td style='border:none;padding:5px 8px'>If you already clicked — <strong>change passwords immediately</strong> and contact your bank</td></tr>
  </table>`:`<div style='background:#eff6ff;border:1px solid #93c5fd;border-radius:7px;padding:10px 14px;font-size:12px;line-height:1.9'>
  <ul style='padding-left:16px'><li>Always check the <strong>actual email address</strong>, not just the display name</li>
  <li>Never share your <strong>password or OTP</strong> via email</li>
  <li>Enable <strong>two-factor authentication</strong> on your accounts</li>
  <li>When in doubt, <strong>call the organisation directly</strong></li></ul></div>`}
  </div>
  <div class='sec'><div class='st'>🔬 Technical Summary</div><div class='tw'><table>
  <tr><td class='k'>Verdict</td><td style='font-weight:700;color:${vc}'>${verdict}</td></tr>
  <tr><td class='k'>Phishing Score</td><td>${iP?score+'/100':'Not applicable'}</td></tr>
  <tr><td class='k'>Detection Method</td><td>Dual Engine (Rule-Based + ML Model)</td></tr>
  <tr><td class='k'>Report Generated</td><td>${now}</td></tr>
  <tr><td class='k'>Tool</td><td>EmailAnalyzer Pro</td></tr>
  </table></div></div>
  </div>
  <div class='ft'><p>Generated by <strong>EmailAnalyzer Pro</strong> — For informational purposes only.</p>
  <p style='margin-top:4px'>Verify suspicious emails with your IT team before taking action.</p></div>
  </body></html>`;
  html2pdf().set({margin:[0,0,0,0],filename:iP?'phishing-report.pdf':'legitimate-report.pdf',
    image:{type:'jpeg',quality:.98},html2canvas:{scale:2,useCORS:true,logging:false},
    jsPDF:{unit:'mm',format:'a4',orientation:'portrait'},pagebreak:{mode:['avoid-all','css']}}).from(html).save();
}
</script></body></html>
"""

DASH_TEMPLATE = """
<!DOCTYPE html><html lang='en'><head>
<meta charset='UTF-8'><meta name='viewport' content='width=device-width,initial-scale=1'>
<title>Dashboard — Email Analyzer Pro</title>
<link href='https://fonts.googleapis.com/css2?family=Syne:wght@400;700;800&display=swap' rel='stylesheet'>
<script src='https://cdnjs.cloudflare.com/ajax/libs/Chart.js/4.4.1/chart.umd.min.js'></script>
<style>
:root{--bg:#0e0e1a;--sur:#16162a;--sur2:#1e1e38;--brd:#2a2a45;--acc:#7c6fef;--tx:#e8e8f0;--mu:#888899;--r:12px;}
*{box-sizing:border-box;margin:0;padding:0;}
body{background:var(--bg);color:var(--tx);font-family:'Syne',sans-serif;}
.hdr{display:flex;align-items:center;justify-content:space-between;padding:16px 28px;background:var(--sur);border-bottom:1px solid var(--brd);position:sticky;top:0;}
.logo{font-size:1.1rem;font-weight:800;}.logo span{color:var(--acc);}
.nav a{color:var(--mu);text-decoration:none;font-size:.85rem;font-weight:700;padding:6px 13px;border-radius:20px;border:1px solid var(--brd);transition:.2s;}
.nav a:hover,.nav a.a{background:var(--acc);color:#fff;border-color:var(--acc);}
.main{max-width:1200px;margin:0 auto;padding:26px 18px 50px;}
.sg{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:13px;margin-bottom:22px;}
.sc{background:var(--sur);border:1px solid var(--brd);border-radius:var(--r);padding:18px;text-align:center;}
.sn{font-size:2rem;font-weight:800;margin-bottom:3px;}.sl{font-size:.75rem;text-transform:uppercase;letter-spacing:.8px;color:var(--mu);}
.sc.ph .sn{color:#ef4444;}.sc.le .sn{color:#22c55e;}.sc.sc .sn{color:#f59e0b;}
.cg{display:grid;grid-template-columns:1fr 1fr;gap:13px;margin-bottom:22px;}
@media(max-width:700px){.cg{grid-template-columns:1fr;}}
.cc{background:var(--sur);border:1px solid var(--brd);border-radius:var(--r);padding:18px;}
.cc h3{font-size:.8rem;text-transform:uppercase;letter-spacing:.8px;color:var(--mu);margin-bottom:13px;}
.tw{background:var(--sur);border:1px solid var(--brd);border-radius:var(--r);overflow:auto;}
.tw h3{font-size:.8rem;text-transform:uppercase;letter-spacing:.8px;color:var(--mu);padding:13px 16px;border-bottom:1px solid var(--brd);}
table{width:100%;border-collapse:collapse;font-size:.8rem;}
th{padding:8px 12px;text-align:left;color:var(--mu);font-size:.73rem;text-transform:uppercase;border-bottom:1px solid var(--brd);}
td{padding:8px 12px;border-bottom:1px solid var(--brd);vertical-align:middle;}
tr:last-child td{border-bottom:none;}tr:hover td{background:var(--sur2);}
.vp{background:#ef444422;color:#ef4444;border:1px solid #ef444455;border-radius:20px;padding:2px 9px;font-size:.76rem;font-weight:700;}
.vl{background:#22c55e22;color:#22c55e;border:1px solid #22c55e55;border-radius:20px;padding:2px 9px;font-size:.76rem;font-weight:700;}
.ap{background:#22c55e22;color:#22c55e;border-radius:3px;padding:1px 5px;font-size:.7rem;font-weight:700;}
.af{background:#ef444422;color:#ef4444;border-radius:3px;padding:1px 5px;font-size:.7rem;font-weight:700;}
</style></head><body>
<header class='hdr'><div class='logo'>Email<span>Analyzer</span> Pro</div>
<nav class='nav'><a href='/'>🔍 Analyzer</a> <a href='/dashboard' class='a'>📊 Dashboard</a></nav></header>
<main class='main'>
<div class='sg'>
  <div class='sc'><div class='sn'>{{stats.total}}</div><div class='sl'>Total Analyzed</div></div>
  <div class='sc ph'><div class='sn'>{{stats.phishing}}</div><div class='sl'>Phishing Detected</div></div>
  <div class='sc le'><div class='sn'>{{stats.total - stats.phishing}}</div><div class='sl'>Legitimate</div></div>
  <div class='sc sc'><div class='sn'>{{stats.avg}}</div><div class='sl'>Avg Phishing Score</div></div>
</div>
<div class='cg'>
  <div class='cc'><h3>📈 Score Timeline</h3><canvas id='sc' height='180'></canvas></div>
  <div class='cc'><h3>🥧 Verdict Split</h3><canvas id='pc' height='180'></canvas></div>
</div>
<div class='tw'><h3>📋 Analysis History (Last 100)</h3>
<table><thead><tr><th>Time</th><th>Subject</th><th>Sender</th><th>Verdict</th><th>Score</th><th>SPF/DKIM/DMARC</th><th>Origin</th></tr></thead>
<tbody>{% for r in rows %}
<tr><td>{{r[0]}}</td>
<td title='{{r[1]}}'>{{r[1][:40]}}{% if r[1]|length > 40 %}…{% endif %}</td>
<td title='{{r[2]}}'>{{r[2][:35]}}{% if r[2]|length > 35 %}…{% endif %}</td>
<td><span class='{{"vp" if "Phishing" in r[3] else "vl"}}'>{{r[3]}}</span></td>
<td>{{r[4]}}</td>
<td style='display:flex;gap:3px'>
  <span class='{{"ap" if "Pass" in (r[5] or "") else "af"}}'>SPF</span>
  <span class='{{"ap" if "Pass" in (r[6] or "") else "af"}}'>DKIM</span>
  <span class='{{"ap" if "Pass" in (r[7] or "") else "af"}}'>DMARC</span>
</td>
<td>{{r[8]}}</td>
</tr>{% endfor %}</tbody></table></div>
</main>
<script>
const labels={{rows|map(attribute=0)|list|reverse|list|tojson}};
const scores={{rows|map(attribute=4)|list|reverse|list|tojson}};
new Chart(document.getElementById('sc'),{type:'line',data:{labels:labels.slice(-20),
  datasets:[{label:'Score',data:scores.slice(-20),borderColor:'#7c6fef',backgroundColor:'#7c6fef22',fill:true,tension:.4,pointRadius:4}]},
  options:{plugins:{legend:{display:false}},scales:{y:{min:0,max:100,grid:{color:'#2a2a45'},ticks:{color:'#888'}},
  x:{grid:{color:'#2a2a45'},ticks:{color:'#888',maxTicksLimit:6}}}}});
new Chart(document.getElementById('pc'),{type:'doughnut',
  data:{labels:['Phishing','Legitimate'],datasets:[{data:[{{stats.phishing}},{{stats.total-stats.phishing}}],
  backgroundColor:['#ef4444','#22c55e'],borderColor:'#16162a',borderWidth:3}]},
  options:{plugins:{legend:{labels:{color:'#e8e8f0',font:{family:'Syne'}}}}}});
</script></body></html>
"""

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080, debug=True)
