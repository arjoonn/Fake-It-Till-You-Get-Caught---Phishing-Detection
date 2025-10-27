from flask import Flask, request, render_template
import numpy as np
import pandas as pd
from sklearn import metrics 
import warnings
import pickle
warnings.filterwarnings('ignore')
from feature import FeatureExtraction

file = open("pickle/model.pkl","rb")
gbc = pickle.load(file)
file.close()

app = Flask(__name__)

# Dictionary to explain why features might indicate phishing
PHISHING_REASONS = {
    "UsingIp": "The URL uses an IP address instead of a domain name",
    "longUrl": "The URL is unusually long which is common in phishing attempts",
    "shortUrl": "The URL uses a URL shortening service",
    "symbol": "URL contains '@' symbol which can be used to deceive users",
    "redirecting": "URL contains suspicious redirects",
    "prefixSuffix": "URL has prefix or suffix with hyphen which is suspicious",
    "SubDomains": "URL has multiple subdomains which could be suspicious",
    "Hppts": "Website doesn't use HTTPS secure protocol",
    "DomainRegLen": "Domain was registered very recently",
    "Favicon": "Favicon loaded from external domain",
    "NonStdPort": "Website uses non-standard ports",
    "HTTPSDomainURL": "HTTPS token in domain name is suspicious",
    "RequestURL": "Loads many external objects which could be malicious",
    "AnchorURL": "Anchor URL is different from website domain",
    "LinksInScriptTags": "Contains hidden links in tags",
    "ServerFormHandler": "Server form handler is suspicious",
    "InfoEmail": "Contains mailto or email forms",
    "AbnormalURL": "URL structure is abnormal compared to legitimate sites",
    "WebsiteForwarding": "Contains multiple redirects which could be malicious",
    "StatusBarCust": "Uses status bar customization to hide real URL",
    "DisableRightClick": "Right click is disabled (common in phishing pages)",
    "UsingPopupWindow": "Uses popup windows to collect information",
    "IframeRedirection": "Uses iframe which could hide malicious content",
    "AgeofDomain": "Domain is very new (common in phishing)",
    "DNSRecording": "DNS record is very new",
    "WebsiteTraffic": "Website has very low traffic",
    "PageRank": "Website has low page rank",
    "GoogleIndex": "Website is not indexed by Google",
    "LinksPointingToPage": "Very few or too many links pointing to page",
    "StatsReport": "Matches known phishing IP patterns"
}

FEATURE_NAMES = [
    "UsingIp", "longUrl", "shortUrl", "symbol", "redirecting", "prefixSuffix", 
    "SubDomains", "Hppts", "DomainRegLen", "Favicon", "NonStdPort", 
    "HTTPSDomainURL", "RequestURL", "AnchorURL", "LinksInScriptTags", 
    "ServerFormHandler", "InfoEmail", "AbnormalURL", "WebsiteForwarding", 
    "StatusBarCust", "DisableRightClick", "UsingPopupWindow", "IframeRedirection", 
    "AgeofDomain", "DNSRecording", "WebsiteTraffic", "PageRank", "GoogleIndex", 
    "LinksPointingToPage", "StatsReport"
]

@app.route("/", methods=["GET"])
def home():
    return render_template("home.html")

@app.route("/detect", methods=["GET", "POST"])
def detect():
    if request.method == "POST":
        url = request.form["url"]
        obj = FeatureExtraction(url)
        features = obj.getFeaturesList()
        x = np.array(features).reshape(1,30) 

        # Get raw probabilities
        y_proba = gbc.predict_proba(x)[0]
        safe_percentage = round(y_proba[1] * 100, 2)  # Exact safe percentage
        unsafe_percentage = round(y_proba[0] * 100, 2)  # Exact unsafe percentage
        
        y_pred = gbc.predict(x)[0]
        
        # Get reasons only if unsafe
        reasons = []
        if y_pred == -1:
            for i, val in enumerate(features):
                if val == -1 and i < len(FEATURE_NAMES):
                    reasons.append(PHISHING_REASONS[FEATURE_NAMES[i]])
        
        return render_template('index.html',
            url=url,
            safe_percentage=safe_percentage,
            unsafe_percentage=unsafe_percentage,
            is_safe=y_pred == 1,
            reasons=reasons
        )
    return render_template("index.html", safe_percentage=-1)

if __name__ == "__main__":
    app.run(debug=True)


