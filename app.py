 from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from datetime import datetime
import base64
import os
import re
import urllib.parse
import warnings

from flask import Flask, render_template, request
import requests
import tldextract
import whois

warnings.filterwarnings("ignore", message="Unverified HTTPS request")

app = Flask(__name__)

# --- CONFIGURAÇÕES ---
VT_API_KEY = os.getenv(
    "VT_API_KEY",
    "6e4b4ad2b96919dd87344e20097a3ae84289057493326f8a5eeab8342eb1d359",
)
DOMINIOS_LEGITIMOS = [
    "google", "microsoft", "apple", "netflix", "paypal",
    "itau", "amazon", "facebook", "twitter", "instagram", "linkedin",
]
PALAVRAS_SUSPEITAS = [
    "login", "secure", "update", "verify", "account", "bank", "confirm",
    "payment", "password", "auth", "webscr", "transfer", "bradesco", "caixa", "santander",
]
URL_SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly",
]
SUSPICIOUS_TLDS = [
    "xyz", "top", "tk", "cf", "ga", "ml", "gq", "bid", "win", "icu", "fun", "loan",
]
EXTENSOES_PERIGOSAS = [
    ".exe", ".msi", ".bat", ".cmd", ".scr", ".vbs", ".js", ".jar", ".zip", ".rar", ".7z",
]

HTTP_HEADERS = {
    "User-Agent": "ApexShark-IntelUnit/1.1 (+https://localhost)",
}


def normalize_url(raw_url: str) -> str:
    cleaned = raw_url.strip()
    if not cleaned:
        return ""
    if not cleaned.startswith(("http://", "https://")):
        cleaned = "https://" + cleaned
    return cleaned


def check_virustotal(url: str):
    if not VT_API_KEY:
        return "API Key não configurada"
    try:
        url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").strip("=")
        api_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
        headers = {"x-apikey": VT_API_KEY}
        response = requests.get(api_url, headers=headers, timeout=6)

        if response.status_code == 200:
            stats = response.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            return {
                "malicious": int(stats.get("malicious", 0)),
                "suspicious": int(stats.get("suspicious", 0)),
                "harmless": int(stats.get("harmless", 0)),
                "undetected": int(stats.get("undetected", 0)),
            }
        if response.status_code == 404:
            return "Não analisado"
        if response.status_code == 429:
            return "Limite de requisições (Rate Limit)"
        return f"Erro HTTP {response.status_code}"
    except requests.RequestException:
        return "Erro de conexão"


def levenshtein_distance(s1: str, s2: str) -> int:
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
    if not s2:
        return len(s1)
    previous_row = list(range(len(s2) + 1))
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    return previous_row[-1]


def _query_whois(domain_str: str):
    w = whois.whois(domain_str)
    creation = w.creation_date[0] if isinstance(w.creation_date, list) else w.creation_date
    expiration = w.expiration_date[0] if isinstance(w.expiration_date, list) else w.expiration_date
    return {
        "domain": domain_str,
        "registrar": w.registrar or "Desconhecido",
        "creation_date": creation.strftime("%d/%m/%Y %H:%M") if isinstance(creation, datetime) else "N/A",
        "expiration_date": expiration.strftime("%d/%m/%Y %H:%M") if isinstance(expiration, datetime) else "N/A",
        "country": w.country or "N/A",
    }


def get_whois_data(url: str):
    ext = tldextract.extract(url)
    if not ext.domain or not ext.suffix:
        return None
    domain_str = f"{ext.domain}.{ext.suffix}"
    try:
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(_query_whois, domain_str)
            return future.result(timeout=6)
    except (FuturesTimeoutError, Exception):
        return None


def analyze_url_behavior(url: str):
    reasons = []
    parsed = urllib.parse.urlparse(url)
    netloc = (parsed.netloc or "").lower()
    path = (parsed.path or "").lower()
    ext = tldextract.extract(url)
    domain = (ext.domain or "").lower()

    if "@" in netloc:
        reasons.append("Presença de '@' na autoridade da URL (técnica clássica de mascaramento de destino).")

    if "xn--" in netloc:
        reasons.append("Domínio IDN/Punycode detectado (risco de ataque homógrafo).")

    for e in EXTENSOES_PERIGOSAS:
        if path.endswith(e):
            reasons.append(f"O link aponta diretamente para um arquivo executável ou compactado perigoso ({e}).")

    host_only = netloc.split(":")[0]
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host_only):
        reasons.append("A URL utiliza um endereço IP direto em vez de um nome de domínio.")

    if any(s == host_only or host_only.endswith("." + s) for s in URL_SHORTENERS):
        reasons.append("Uso de encurtador de links detectado, podendo ocultar o destino final.")

    if ext.suffix in SUSPICIOUS_TLDS:
        reasons.append(f"O domínio utiliza uma terminação (.{ext.suffix}) frequentemente associada a abusos.")

    if parsed.scheme == "http":
        reasons.append("A conexão inicial usa HTTP não criptografado.")

    for legit in DOMINIOS_LEGITIMOS:
        if domain and domain != legit:
            dist = levenshtein_distance(domain, legit)
            if 0 < dist <= 2:
                reasons.append(f"Possível Typosquatting: domínio '{domain}' muito similar a '{legit.capitalize()}'.")

    url_lower = url.lower()
    for palavra in PALAVRAS_SUSPEITAS:
        if re.search(rf"\b{re.escape(palavra)}\b", path + "?" + parsed.query.lower()) or (
            palavra in url_lower and palavra != domain and len(palavra) >= 6
        ):
            reasons.append(f"Termo sensível de engenharia social detectado na URL: '{palavra}'.")

    # Remove duplicatas preservando ordem
    return list(dict.fromkeys(reasons))


def calculate_risk_score(reasons, vt_result) -> int:
    score = min(len(reasons) * 15, 60)
    if isinstance(vt_result, dict):
        malicious = vt_result.get("malicious", 0)
        suspicious = vt_result.get("suspicious", 0)
        if malicious > 0:
            score = max(score, 65) + min(malicious * 10, 35)
        elif suspicious > 0:
            score += min(suspicious * 10, 25)
    return min(score, 100)


@app.route("/", methods=["GET", "POST"])
def index():
    data = None
    if request.method == "POST":
        url_input = request.form.get("url", "")
        full_url = normalize_url(url_input)
        if full_url:
            parsed_url = urllib.parse.urlparse(full_url)
            reasons = analyze_url_behavior(full_url)
            vt_result = check_virustotal(full_url)
            whois_info = get_whois_data(full_url)

            screenshot_url = (
                f"https://public-api.wordpress.com/rest/v1.1/mshots/v1/"
                f"{urllib.parse.quote(full_url, safe='')}?w=800&h=600"
            )
            risk_score = calculate_risk_score(reasons, vt_result)

            data = {
                "target_url": full_url,
                "domain": parsed_url.netloc or full_url,
                "risk_score": risk_score,
                "reasons": reasons,
                "vt": vt_result,
                "whois": whois_info,
                "screenshot": screenshot_url,
                "scan_time": datetime.now().strftime("%d/%m/%Y %H:%M:%S"),
            }

    return render_template("index.html", data=data)


if __name__ == "__main__":
    app.run(debug=True, port=5000)
