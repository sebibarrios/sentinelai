import uuid

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.ai.client import AIClient
from app.ai.provider import get_ai_client
from app.api.deps import Analyst
from app.db.session import get_db
from app.models import Incident, User
from app.schemas.knowledge import AskIn, AskOut, ConversationDetail, ConversationOut
from app.services import assistant as svc
from app.services import audit, knowledge
from app.services.ai import check_user_limit
from app.services.audit import Action
from app.services.incidents import get_incident

router = APIRouter(prefix="/assistant", tags=["assistant"])


@router.post("/ask", response_model=AskOut)
def ask(
    body: AskIn,
    request: Request,
    user: User = Analyst,
    db: Session = Depends(get_db),
    client: AIClient | None = Depends(get_ai_client),
) -> dict:
    incident = get_incident(db, body.incident_id) if body.incident_id else None
    if client is not None:
        # Refuse a user who's out of AI requests before retrieval embeds the question,
        # which spends the site-wide embedding budget.
        check_user_limit(db, user)
    embedder = knowledge.query_embedder(db) if client is not None else None
    conversation, message = svc.ask(
        db,
        user=user,
        question=body.question,
        client=client,
        embedder=embedder,
        conversation_id=body.conversation_id,
        incident=incident,
    )
    audit.record(
        db,
        Action.assistant_answered,
        request=request,
        actor=user,
        target_type="assistant_conversation",
        target_id=conversation.id,
        details={
            "model_called": message.model_called,
            "model": message.model,
            "grounding": message.checks.get("grounding"),
            "sources": len(message.sources),
            "tokens_in": message.tokens_in,
            "tokens_out": message.tokens_out,
            "latency_ms": message.latency_ms,
            "leak_blocked": message.checks.get("leak_blocked", False),
        },
    )
    db.commit()
    return {"conversation": conversation, "message": message}


@router.get("/conversations", response_model=list[ConversationOut])
def list_conversations(user: User = Analyst, db: Session = Depends(get_db)):
    return svc.list_conversations(db, user)


@router.get("/conversations/{conversation_id}", response_model=ConversationDetail)
def get_conversation(
    conversation_id: uuid.UUID, user: User = Analyst, db: Session = Depends(get_db)
) -> dict:
    conversation = svc.get_conversation(db, conversation_id, user)
    incident = db.get(Incident, conversation.incident_id) if conversation.incident_id else None
    return {
        **ConversationOut.model_validate(conversation).model_dump(),
        "incident_reference": incident.reference if incident else None,
        "incident_title": incident.title if incident else None,
        "messages": conversation.messages,
    }
