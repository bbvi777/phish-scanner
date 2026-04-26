from analyzer import analyze_email
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

class EmailRequest(BaseModel):
    sender: str = ""
    subject: str = ""
    body: str = ""

@app.get("/")
def root():
    return {"status": "phish-scanner running"}

@app.post("/analyze")
async def analyze(req: EmailRequest):
    result = analyze_email(req.sender, req.subject, req.body)
    return result