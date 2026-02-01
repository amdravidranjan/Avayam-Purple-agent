from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel
import os
import uvicorn
from contextlib import asynccontextmanager
from typing import Dict, Any, List

from .agent import Agent

# --- CONFIGURATION ---
PORT = int(os.environ.get("PORT", 8000))

# --- DATA MODELS ---
class TaskRequest(BaseModel):
    task: str  # This will contain the 'vulnerable_code' filename
    content: str # This is the actual code to fix
    metadata: Dict[str, Any] = {}

class TaskResponse(BaseModel):
    response: str # The fixed code
    metadata: Dict[str, Any] = {}

# --- LIFESPAN (Startup/Shutdown) ---
agent_instance = None

@asynccontextmanager
async def lifespan(app: FastAPI):
    global agent_instance
    print("🚀 Initializing Avayam Purple Agent...")
    agent_instance = Agent()
    print("✅ Agent ready.")
    yield
    print("🛑 Agent shutting down.")

# --- API APP ---
app = FastAPI(lifespan=lifespan)

@app.get("/health")
async def health_check():
    return {"status": "ok", "provider": agent_instance.provider.value if agent_instance else "unknown"}

@app.post("/solve")
async def solve_task(request: TaskRequest):
    """
    Main endpoint called by the Green Agent.
    Receives vulnerable code, returns fixed code.
    """
    if not agent_instance:
        raise HTTPException(status_code=503, detail="Agent not initialized")
    
    try:
        # Extract filename if possible from task description or prompt
        filename = "unknown_file.py"
        if "file:" in request.task:
             filename = request.task.split("file:")[-1].strip()
        
        # Run agent logic
        fixed_code = agent_instance.solve(request.content, filename)
        
        return TaskResponse(
            response=fixed_code,
            metadata={"provider": agent_instance.provider.value}
        )
    except Exception as e:
        print(f"❌ Error during solve: {e}")
        raise HTTPException(status_code=500, detail=str(e))

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=PORT)
