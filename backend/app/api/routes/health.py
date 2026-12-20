from fastapi import APIRouter

router = APIRouter()

# health-check API
@router.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": "secure-ai-agent-ledger"
    }