from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import AuthorizedNetwork
from app.schemas import NetworkCreate, NetworkOut

router = APIRouter(prefix="/api/v1/networks", tags=["networks"])


# Dec 24: add Depends(require_role("admin")) to both routes
@router.get("", response_model=list[NetworkOut])
def list_networks(db: Session = Depends(get_db)):
    return list(db.scalars(select(AuthorizedNetwork).order_by(AuthorizedNetwork.id)))


@router.post("", response_model=NetworkOut, status_code=201)
def add_network(body: NetworkCreate, db: Session = Depends(get_db)):
    exists = db.scalar(select(AuthorizedNetwork).where(AuthorizedNetwork.cidr == body.cidr))
    if exists:
        raise HTTPException(409, "That network is already authorized")
    net = AuthorizedNetwork(cidr=body.cidr, label=body.label)
    db.add(net)
    db.commit()
    return net