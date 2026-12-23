from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import AuthorizedNetwork, User
from app.schemas import NetworkCreate, NetworkOut
from app.security.deps import require_role
from app.services.audit import write_audit

# Every route in this file is admin only: the list of authorized networks decides what may be scanned
router = APIRouter(prefix="/api/v1/networks", tags=["networks"])


@router.get("", response_model=list[NetworkOut])
def list_networks(db: Session = Depends(get_db), admin: User = Depends(require_role("admin"))):
    return list(db.scalars(select(AuthorizedNetwork).order_by(AuthorizedNetwork.id)))


@router.post("", response_model=NetworkOut, status_code=201)
def add_network(body: NetworkCreate, db: Session = Depends(get_db),
                admin: User = Depends(require_role("admin"))):
    exists = db.scalar(select(AuthorizedNetwork).where(AuthorizedNetwork.cidr == body.cidr))
    if exists:
        raise HTTPException(409, "That network is already authorized")
    net = AuthorizedNetwork(cidr=body.cidr, label=body.label)
    db.add(net)
    db.commit()
    write_audit(db, admin, "network_added", "network", net.id, {"cidr": net.cidr, "label": net.label})
    return net


@router.delete("/{network_id}", status_code=204)
def delete_network(network_id: int, db: Session = Depends(get_db),
                   admin: User = Depends(require_role("admin"))):
    net = db.get(AuthorizedNetwork, network_id)
    if net is None:
        raise HTTPException(404, "Network not found")
    cidr = net.cidr
    db.delete(net)
    db.commit()
    write_audit(db, admin, "network_deleted", "network", network_id, {"cidr": cidr})