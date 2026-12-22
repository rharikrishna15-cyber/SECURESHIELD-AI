
from fastapi import FastAPI, HTTPException, Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.middleware.cors import CORSMiddleware

import firebase_admin
from firebase_admin import credentials, auth as firebase_auth

import socket
import ssl
from datetime import datetime, timezone
import ssl
from datetime import datetime, timezone
import ipaddress
from urllib.parse import urlparse
import os
import re
import requests
import base64
from dotenv import load_dotenv

app = FastAPI(title="SecureShield AI")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

load_dotenv(
    dotenv_path=os.path.join(os.path.dirname(__file__), ".env"),
    override=True
)

VT_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")
# -----------------------------------------
# FIREBASE ADMIN AUTHENTICATION
# -----------------------------------------

firebase_bearer = HTTPBearer(auto_error=False)

FIREBASE_KEY_PATH = os.getenv(
    "FIREBASE_SERVICE_ACCOUNT_PATH",
    "/etc/secrets/firebase-service-account.json"
)


def get_firebase_app():
    try:
        return firebase_admin.get_app()
    except ValueError:
        pass

    if not os.path.isfile(FIREBASE_KEY_PATH):
        raise HTTPException(
            status_code=503,
            detail="Firebase authentication is not configured."
        )

    try:
        certificate = credentials.Certificate(FIREBASE_KEY_PATH)
        return firebase_admin.initialize_app(certificate)

    except Exception as error:
        print("Firebase initialization failed:", str(error))
        raise HTTPException(
            status_code=503,
            detail="Firebase authentication initialization failed."
        )


def require_firebase_user(
    auth_header=Depends(firebase_bearer)
):
    if not auth_header or auth_header.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=401,
            detail="Login required. Valid Firebase token missing."
        )

    firebase_app = get_firebase_app()

    try:
        decoded_token = firebase_auth.verify_id_token(
            auth_header.credentials,
            app=firebase_app
        )
        return decoded_token

    except Exception:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired Firebase authentication token."
        )


@app.get("/")
def home():
    return {"message": "SecureShield AI Backend is running"}


# -----------------------------------------
# MULTILINGUAL MESSAGE DETECTION
# -----------------------------------------

LANGUAGES = {
    "telugu": {
        "name": "తెలుగు",
        "script": r"[\u0C00-\u0C7F]",
        "high": "అధిక ప్రమాదం",
        "medium": "అనుమానాస్పదం",
        "low": "తక్కువ ప్రమాద సూచనలు",
        "reasons": {
            "credential": "సందేశంలో OTP, PIN లేదా రహస్య వివరాలు అడుగుతున్నారు.",
            "urgency": "వెంటనే చర్య తీసుకోవాలని ఒత్తిడి చేస్తున్నారు.",
            "money": "డబ్బు, బహుమతి లేదా రిఫండ్ పేరుతో మోసం చేసే సూచనలు ఉన్నాయి.",
            "link": "అనుమానాస్పద లింక్ లేదా దానిపై క్లిక్ చేయమనే సూచన ఉంది.",
            "account": "బ్యాంక్ ఖాతా లేదా KYC పేరుతో బెదిరించే సూచనలు ఉన్నాయి."
        },
        "advice": "మీ OTP, PIN, పాస్‌వర్డ్ లేదా బ్యాంక్ వివరాలను ఎవరికీ ఇవ్వకండి. అనుమానాస్పద లింకులను తెరవకండి.",
        "safe": "ఈ సందేశంలో తెలిసిన మోసపూరిత పదాల స్పష్టమైన సూచనలు కనిపించలేదు. అయినప్పటికీ జాగ్రత్తగా ఉండండి.",
        "disclaimer": "ఈ ఫలితం పదాలు మరియు నమూనాల ఆధారంగా రూపొందించబడింది. ఇది పూర్తి భద్రతకు హామీ కాదు."
    },

    "tamil": {
        "name": "தமிழ்",
        "script": r"[\u0B80-\u0BFF]",
        "high": "அதிக ஆபத்து",
        "medium": "சந்தேகத்திற்குரியது",
        "low": "குறைந்த ஆபத்து அறிகுறிகள்",
        "reasons": {
            "credential": "OTP, PIN அல்லது ரகசிய விவரங்களைக் கேட்கிறது.",
            "urgency": "உடனடியாக நடவடிக்கை எடுக்கும்படி அழுத்தம் கொடுக்கிறது.",
            "money": "பணம், பரிசு அல்லது பணத்திரும்பப்பெறுதல் மூலம் மோசடி செய்யும் அறிகுறிகள் உள்ளன.",
            "link": "சந்தேகத்திற்குரிய இணைப்பு அல்லது அதைக் கிளிக் செய்யும் கோரிக்கை உள்ளது.",
            "account": "வங்கி கணக்கு அல்லது KYC பெயரில் மிரட்டும் அறிகுறிகள் உள்ளன."
        },
        "advice": "உங்கள் OTP, PIN, கடவுச்சொல் அல்லது வங்கி விவரங்களை யாரிடமும் பகிர வேண்டாம். சந்தேகமான இணைப்புகளைத் திறக்க வேண்டாம்.",
        "safe": "இந்தச் செய்தியில் அறியப்பட்ட மோசடி சொற்களுக்கான தெளிவான அறிகுறிகள் இல்லை. இருப்பினும் எச்சரிக்கையாக இருங்கள்.",
        "disclaimer": "இந்த முடிவு சொற்கள் மற்றும் வடிவங்களின் அடிப்படையில் உருவாக்கப்பட்டது. இது முழுமையான பாதுகாப்பு உத்தரவாதம் அல்ல."
    },

    "hindi": {
        "name": "हिन्दी",
        "script": r"[\u0900-\u097F]",
        "high": "उच्च जोखिम",
        "medium": "संदिग्ध",
        "low": "कम जोखिम के संकेत",
        "reasons": {
            "credential": "संदेश में OTP, PIN या गोपनीय जानकारी मांगी जा रही है।",
            "urgency": "तुरंत कार्रवाई करने का दबाव बनाया जा रहा है।",
            "money": "पैसे, इनाम या रिफंड के नाम पर धोखाधड़ी के संकेत हैं।",
            "link": "संदिग्ध लिंक या उस पर क्लिक करने का अनुरोध है।",
            "account": "बैंक खाते या KYC के नाम पर डराने के संकेत हैं।"
        },
        "advice": "अपना OTP, PIN, पासवर्ड या बैंक विवरण किसी के साथ साझा न करें। संदिग्ध लिंक न खोलें।",
        "safe": "इस संदेश में पहचाने गए धोखाधड़ी वाले शब्दों के स्पष्ट संकेत नहीं मिले। फिर भी सावधान रहें।",
        "disclaimer": "यह परिणाम शब्दों और पैटर्न पर आधारित है। यह पूरी सुरक्षा की गारंटी नहीं है।"
    },

    "english": {
        "name": "English",
        "script": r"[A-Za-z]",
        "high": "HIGH RISK",
        "medium": "SUSPICIOUS",
        "low": "LOW RISK INDICATORS",
        "reasons": {
            "credential": "The message asks for an OTP, PIN or confidential information.",
            "urgency": "The message pressures you to act immediately.",
            "money": "There are scam indicators involving money, prizes or refunds.",
            "link": "The message contains a suspicious link or asks you to click one.",
            "account": "There are threatening claims involving a bank account or KYC."
        },
        "advice": "Never share your OTP, PIN, password or banking details. Do not open suspicious links.",
        "safe": "No clear known scam keywords were detected. However, remain cautious.",
        "disclaimer": "This result is based on keywords and patterns. It does not guarantee complete safety."
    }
}


PATTERNS = {
    "telugu": {
        "credential": r"ఓటీపీ|ఓటిపి|otp|పిన్|పాస్.?వర్డ్|రహస్య కోడ్|బ్యాంకు వివరాలు|ఖాతా వివరాలు",
        "urgency": r"వెంటనే|తక్షణం|ఇప్పుడే|ఆలస్యం చేయకండి|తక్షణమే",
        "money": r"బహుమతి|రివార్డు|రిఫండ్|డబ్బు గెలుచ|లాటరీ|ఉచిత డబ్బు|ప్రైజ్",
        "link": r"లింక్|క్లిక్ చేయండి|క్లిక్ చేయ|ఇక్కడ నొక్కండి|వెబ్‌సైట్",
        "account": r"ఖాతా బ్లాక్|ఖాతా నిలిపి|కేవైసీ|కెవైసి|బ్యాంక్ ఖాతా|ఆధార్"
    },

    "tamil": {
        "credential": r"ஓடிபி|ஒடிபி|otp|ரகசிய குறியீடு|பின் நம்பர்|கடவுச்சொல்|வங்கி விவரம்",
        "urgency": r"உடனே|உடனடியாக|இப்போதே|தாமதிக்காதீர்|அவசரம்",
        "money": r"பரிசு|வெகுமதி|பணம்|பணத்திரும்பப்பெறுதல்|லாட்டரி|இலவச பணம்",
        "link": r"இணைப்பு|கிளிக் செய்ய|இங்கே அழுத்த|இணையதளம்",
        "account": r"கணக்கு முடக்கம்|வங்கி கணக்கு|கேஒய்சி|ஆதார்|கணக்கு நிறுத்தம்"
    },

    "hindi": {
        "credential": r"ओटीपी|ओटिपी|otp|पिन|पासवर्ड|गुप्त कोड|बैंक विवरण",
        "urgency": r"तुरंत|अभी|शीघ्र|जल्दी करें|देरी न करें|तत्काल",
        "money": r"इनाम|पुरस्कार|रिफंड|लॉटरी|मुफ्त पैसे|पैसे जीतें",
        "link": r"लिंक|क्लिक करें|यहां दबाएं|वेबसाइट",
        "account": r"खाता बंद|खाता ब्लॉक|केवाईसी|बैंक खाता|आधार"
    },

    "english": {
        "credential": r"\botp\b|\bpin\b|password|secret code|bank details|account details",
        "urgency": r"immediately|urgent|right now|act now|within minutes|do not delay",
        "money": r"prize|reward|refund|lottery|free money|won money|cashback",
        "link": r"click here|click the link|open this link|https?://|www\.",
        "account": r"account blocked|account suspended|kyc update|bank account|aadhaar"
    }
}


def detect_language(message):
    counts = {}

    for language, config in LANGUAGES.items():
        if language == "english":
            continue

        counts[language] = len(
            re.findall(config["script"], message)
        )

    detected = max(counts, key=counts.get)

    if counts[detected] > 0:
        return detected

    if re.search(r"[A-Za-z]", message):
        return "english"

    raise HTTPException(
        status_code=400,
        detail="Unable to identify the message language."
    )


@app.post("/scan-message")
@app.post("/scan")
def scan_message(data: dict, user: dict = Depends(require_firebase_user)):
    message = (
        data.get("text") or data.get("message") or ""
    ).strip()

    if not message:
        raise HTTPException(
            status_code=400,
            detail="Message text is required."
        )

    language = detect_language(message)
    config = LANGUAGES[language]
    patterns = PATTERNS[language]

    score = 0
    reasons = []
    detection_layers = []

    weights = {
        "credential": 30,
        "urgency": 15,
        "money": 25,
        "link": 20,
        "account": 25
    }

    for category, pattern in patterns.items():
        detected = bool(re.search(pattern, message, re.IGNORECASE))

        detection_layers.append({
            "name": category.title() + " Detection",
            "detected": detected
        })

        if detected:
            score += weights[category]
            reasons.append(config["reasons"][category])
    score = min(score, 100)

    if score >= 60:
        status = config["high"]
        risk_level = config["high"]
    elif score >= 30:
        status = config["medium"]
        risk_level = config["medium"]
    else:
        status = config["low"]
        risk_level = config["low"]

    if not reasons:
        reasons.append(config["safe"])

    return {
        "language": config["name"],
        "risk_score": score,
        "status": status,
        "risk_level": risk_level,
        "reasons": reasons,
        "detection_layers": detection_layers,
        "advice": config["advice"],
        "message": config["disclaimer"]
    }


# -----------------------------------------
# VIRUSTOTAL URL SCANNER
# -----------------------------------------


@app.post("/scan-url")
def scan_url(data: dict, user: dict = Depends(require_firebase_user)):
    url = str(data.get("url", "")).strip()

    if not url:
        raise HTTPException(
            status_code=400,
            detail="URL is required"
        )

    if not VT_API_KEY:
        raise HTTPException(
            status_code=500,
            detail="VirusTotal API key is not configured"
        )

    try:
        from urllib.parse import urlsplit, urlunsplit

        parsed = urlsplit(url)

        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise HTTPException(
                status_code=400,
                detail="Please enter a valid HTTP or HTTPS URL"
            )

        hostname = parsed.hostname.encode("idna").decode("ascii")

        if parsed.port:
            hostname = f"{hostname}:{parsed.port}"

        if ":" in parsed.hostname and not parsed.port:
            hostname = f"[{hostname}]"

        normalized_url = urlunsplit((
            parsed.scheme,
            hostname,
            parsed.path,
            parsed.query,
            parsed.fragment
        ))

        response = requests.post(
            "https://www.virustotal.com/api/v3/urls",
            headers={"x-apikey": VT_API_KEY},
            data={"url": normalized_url},
            timeout=30
        )

        if response.status_code != 200:
            raise HTTPException(
                status_code=response.status_code,
                detail=response.text
            )

        result = response.json()

        return {
            "analysis_id": result["data"]["id"]
        }

    except HTTPException:
        raise

    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"VirusTotal URL submission failed: {str(e)}"
        )


@app.post("/scan-url-result")
def scan_url_result(data: dict, user: dict = Depends(require_firebase_user)):
    analysis_id = data.get("analysis_id", "").strip()

    if not analysis_id:
        raise HTTPException(
            status_code=400,
            detail="Analysis ID is required"
        )

    if not VT_API_KEY:
        raise HTTPException(
            status_code=500,
            detail="VirusTotal API key is not configured"
        )

    try:
        response = requests.get(
            f"https://www.virustotal.com/api/v3/analyses/{analysis_id}",
            headers={"x-apikey": VT_API_KEY},
            timeout=20
        )

        if response.status_code != 200:
            print("VIRUSTOTAL ERROR:", response.status_code)
            print("ERROR DETAILS:", response.text)

            raise HTTPException(
                status_code=502,
                detail="VirusTotal report fetch failed. Check backend terminal."
            )

        result = response.json()
        attributes = result["data"]["attributes"]

        if attributes.get("status") != "completed":
            return {
                "status": "ANALYSIS PROCESSING",
                "message": "Scan is not completed yet. Please check again shortly."
            }

        stats = attributes.get("stats", {})

        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        harmless = stats.get("harmless", 0)
        undetected = stats.get("undetected", 0)

        if malicious > 0:
            risk_status = "HIGH RISK"
        elif suspicious > 0:
            risk_status = "SUSPICIOUS"
        elif harmless > 0:
            risk_status = "NO MALICIOUS OR SUSPICIOUS DETECTIONS"
        else:
            risk_status = "INSUFFICIENT DATA"

        return {
            "status": risk_status,
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "undetected": undetected,
            "message": "Results are based on VirusTotal security engine reports. No detection does not guarantee a URL is safe."
        }

    except requests.RequestException:
        raise HTTPException(
            status_code=503,
            detail="Unable to connect to VirusTotal"
        )

@app.post("/source-intelligence")
def source_intelligence(data: dict, user: dict = Depends(require_firebase_user)):
    url = data.get("url", "").strip()

    if not url:
        raise HTTPException(
            status_code=400,
            detail="Please provide a URL"
        )

    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise HTTPException(
            status_code=400,
            detail="Please provide a valid HTTP or HTTPS URL"
        )

    domain = parsed.hostname

    try:
        addresses = socket.getaddrinfo(
            domain, None, type=socket.SOCK_STREAM
        )

        public_ips = []

        for address in addresses:
            ip = address[4][0]
            ip_obj = ipaddress.ip_address(ip)

            if ip_obj.is_global and ip not in public_ips:
                public_ips.append(ip)

        if not public_ips:
            raise HTTPException(
                status_code=400,
                detail="No public IP address found for this domain"
            )

        ip_address = public_ips[0]

        response = requests.get(
            f"https://ipwho.is/{ip_address}",
            timeout=10
        )

        result = response.json()

        if not result.get("success"):
            raise HTTPException(
                status_code=502,
                detail="IP intelligence lookup failed"
            )

        connection = result.get("connection") or {}

        return {
            "domain": domain,
            "ip_address": ip_address,
            "country": result.get("country"),
            "region": result.get("region"),
            "city": result.get("city"),
            "isp": connection.get("isp"),
            "organization": connection.get("org"),
            "asn": connection.get("asn"),
            "note": "Location and network details are approximate. They do not identify the actual sender."
        }

    except HTTPException:
        raise

    except socket.gaierror:
        raise HTTPException(
            status_code=404,
            detail="Unable to resolve this domain"
        )

    except requests.RequestException:
        raise HTTPException(
            status_code=503,
            detail="Unable to connect to IP intelligence service"
        )




# -----------------------------------------
# SSL CERTIFICATE INTELLIGENCE
# -----------------------------------------

@app.post("/ssl-intelligence")
def ssl_intelligence(
    data: dict,
    user: dict = Depends(require_firebase_user)
):
    url = str(data.get("url", "")).strip()
    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise HTTPException(
            status_code=400,
            detail="Please provide a valid HTTP or HTTPS URL"
        )

    hostname = parsed.hostname

    if parsed.scheme != "https":
        return {
            "domain": hostname,
            "status": "NOT SECURE",
            "certificate_valid": False,
            "message": "This URL does not use HTTPS."
        }

    try:
        addresses = socket.getaddrinfo(
            hostname, 443, type=socket.SOCK_STREAM
        )

        public_ips = list({
            item[4][0]
            for item in addresses
            if ipaddress.ip_address(item[4][0]).is_global
        })

        if not public_ips:
            raise HTTPException(
                status_code=400,
                detail="No public IP address found"
            )

        context = ssl.create_default_context()

        with socket.create_connection(
            (public_ips[0], 443), timeout=8
        ) as sock:
            with context.wrap_socket(
                sock, server_hostname=hostname
            ) as secure_sock:
                certificate = secure_sock.getpeercert()
                tls_version = secure_sock.version()

        expiry_timestamp = ssl.cert_time_to_seconds(
            certificate["notAfter"]
        )
        expiry_date = datetime.fromtimestamp(
            expiry_timestamp, timezone.utc
        )
        days_remaining = (
            expiry_date - datetime.now(timezone.utc)
        ).days

        issuer = ", ".join(
            f"{key}={value}"
            for group in certificate.get("issuer", [])
            for key, value in group
        )

        subject = ", ".join(
            f"{key}={value}"
            for group in certificate.get("subject", [])
            for key, value in group
        )

        status = (
            "EXPIRING SOON"
            if days_remaining <= 30
            else "VALID"
        )

        return {
            "domain": hostname,
            "status": status,
            "certificate_valid": True,
            "issuer": issuer,
            "subject": subject,
            "expiry_date": expiry_date.isoformat(),
            "days_remaining": days_remaining,
            "tls_version": tls_version,
            "message": "SSL certificate verification successful."
        }

    except HTTPException:
        raise

    except ssl.SSLCertVerificationError:
        return {
            "domain": hostname,
            "status": "INVALID / UNTRUSTED",
            "certificate_valid": False,
            "message": "SSL certificate verification failed."
        }

    except (socket.gaierror, socket.timeout, OSError, ssl.SSLError) as e:
        raise HTTPException(
            status_code=502,
            detail=f"SSL intelligence lookup failed: {str(e)}"
        )
