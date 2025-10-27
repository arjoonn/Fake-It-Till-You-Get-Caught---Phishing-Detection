from telegram import Update
from telegram.ext import ApplicationBuilder, CommandHandler, MessageHandler, ContextTypes, filters
from utils import extract_features_from_url
import pickle
import pandas as pd

# Feature names from training
FEATURE_NAMES = [
    "UsingIp", "longUrl", "shortUrl", "symbol", "redirecting", "prefixSuffix", 
    "SubDomains", "Hppts", "DomainRegLen", "Favicon", "NonStdPort", 
    "HTTPSDomainURL", "RequestURL", "AnchorURL", "LinksInScriptTags", 
    "ServerFormHandler", "InfoEmail", "AbnormalURL", "WebsiteForwarding", 
    "StatusBarCust", "DisableRightClick", "UsingPopupWindow", "IframeRedirection", 
    "AgeofDomain", "DNSRecording", "WebsiteTraffic", "PageRank", "GoogleIndex", 
    "LinksPointingToPage", "StatsReport"
]

# Reasons dictionary
PHISHING_REASONS = {
    "UsingIp": "Uses an IP address instead of a domain",
    "longUrl": "URL is unusually long",
    "shortUrl": "Uses a URL shortening service",
    "symbol": "Contains '@' symbol",
    "redirecting": "Has multiple redirections",
    "prefixSuffix": "Contains '-' in domain",
    "SubDomains": "Has many subdomains",
    "Hppts": "Does not use HTTPS",
    "DomainRegLen": "Recently registered domain",
    "Favicon": "Favicon loaded from external source",
    "NonStdPort": "Uses non-standard ports",
    "HTTPSDomainURL": "HTTPS token in domain is suspicious",
    "RequestURL": "Loads objects from other domains",
    "AnchorURL": "Anchor URLs point to other domains",
    "LinksInScriptTags": "Suspicious links in script tags",
    "ServerFormHandler": "Unusual form handler",
    "InfoEmail": "Contains email submission forms",
    "AbnormalURL": "Abnormal URL format",
    "WebsiteForwarding": "Multiple website forwards",
    "StatusBarCust": "Customizes status bar",
    "DisableRightClick": "Right click is disabled",
    "UsingPopupWindow": "Uses popup windows",
    "IframeRedirection": "Uses iframes",
    "AgeofDomain": "Very new domain",
    "DNSRecording": "No DNS records found",
    "WebsiteTraffic": "Very low web traffic",
    "PageRank": "Low page rank",
    "GoogleIndex": "Not indexed by Google",
    "LinksPointingToPage": "Too few/many inbound links",
    "StatsReport": "Matches known phishing patterns"
}

# Load the trained model
with open('../app/pickle/model.pkl', 'rb') as model_file:
    model = pickle.load(model_file)

# /start command
async def start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text("👋 Welcome! Send me a URL or use /check <url> and I’ll tell you if it’s safe or not.")

# /check command
async def check_url(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not context.args:
        await update.message.reply_text("⚠️ Please provide a URL after the command.\nExample: /check http://example.com")
        return

    url = context.args[0].strip()
    try:
        features = extract_features_from_url(url)
        df = pd.DataFrame([features], columns=FEATURE_NAMES)
        prediction = model.predict(df)[0]

        if prediction == 1:
            message = "✅ The website appears to be **SAFE**."
        else:
            # Get triggered reasons
            reasons = [PHISHING_REASONS[FEATURE_NAMES[i]] for i, val in enumerate(features) if val == -1]
            reasons_text = "\n".join(f"🔸 {reason}" for reason in reasons)
            message = f"⚠️ The website appears to be **UNSAFE**.\n\nPossible reasons:\n{reasons_text}"

        await update.message.reply_text(message, parse_mode='Markdown')
    except Exception as e:
        await update.message.reply_text(f"❌ Error checking URL: {e}")

# Handler for plain text URLs
async def detect_url_message(update: Update, context: ContextTypes.DEFAULT_TYPE):
    url = update.message.text.strip()

    if not url.startswith("http://") and not url.startswith("https://"):
        await update.message.reply_text("Please send a valid URL starting with http:// or https://")
        return

    try:
        features = extract_features_from_url(url)
        df = pd.DataFrame([features], columns=FEATURE_NAMES)
        prediction = model.predict(df)[0]

        if prediction == 1:
            message = "✅ The website appears to be **SAFE**."
        else:
            # Get triggered reasons
            reasons = [PHISHING_REASONS[FEATURE_NAMES[i]] for i, val in enumerate(features) if val == -1]
            reasons_text = "\n".join(f"🔸 {reason}" for reason in reasons)
            message = f"⚠️ The website appears to be **UNSAFE**.\n\nPossible reasons:\n{reasons_text}"

        await update.message.reply_text(message, parse_mode='Markdown')
    except Exception as e:
        await update.message.reply_text(f"❌ Error checking URL: {e}")

# Start the bot
app = ApplicationBuilder().token("7337625870:AAEqPK2Ulja1SoeTYl6fSbXRdHQGmk6zTS8").build()
app.add_handler(CommandHandler("start", start))
app.add_handler(CommandHandler("check", check_url))
app.add_handler(MessageHandler(filters.TEXT & (~filters.COMMAND), detect_url_message))

print("🤖 Bot is running...")
app.run_polling()
