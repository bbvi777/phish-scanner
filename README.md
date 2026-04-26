# PHISH SCANNER 

> still working on it 

paste any suspicious email and get an instant verdict

## what it checks:
- spoofed senders & lookalike domains
- urgency language & scam phrases
- suspicious links
- risk score 0–100

## stack
- python + FastAPI (backend)
- vanilla HTML/CSS/JS (frontend)
- installable as iOS PWA 

## run it locally

```bash
# install dependencies
python3 -m venv venv
source venv/bin/activate
pip3 install fastapi uvicorn httpx

# start backend
uvicorn main:app --reload --port 8000

# serve frontend
python3 -m http.server 3001
```

then open http://localhost:3001/frontend.html

## Coming soon
- AI-powered analysis
- link reputation check
- email header scanner
- deploy online
- designsssss
- in german 