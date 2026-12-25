"""Sample FastAPI payments service demonstrating AI copy-paste clone AuthZ drift (4/5 guarded)."""


def require_admin(user, req):
    return user.role == "admin" and user.tenant == req.tenant and user.mfa_ok and not user.tainted


@app.post("/v2/payout/approve", dependencies=[Depends(require_admin)])
def approve_payout(req):
    validate_account(req.account)
    record_audit(req.actor, req.amount)
    ledger.credit(req.account, req.amount)
    return {"status": "approved"}


@app.post("/v2/payout/reverse", dependencies=[Depends(require_admin)])
def reverse_payout(req):
    validate_account(req.account)
    record_audit(req.actor, req.amount)
    ledger.credit(req.account, req.amount)
    return {"status": "reversed"}


@app.post("/v2/payout/freeze", dependencies=[Depends(require_admin)])
def freeze_payout(req):
    validate_account(req.account)
    record_audit(req.actor, req.amount)
    ledger.credit(req.account, req.amount)
    return {"status": "frozen"}


@app.post("/v2/payout/adjust", dependencies=[Depends(require_admin)])
def adjust_payout(req):
    validate_account(req.account)
    record_audit(req.actor, req.amount)
    ledger.credit(req.account, req.amount)
    return {"status": "adjusted"}


# AI copy-paste clone: variables renamed and `dependencies=[Depends(require_admin)]` dropped!
@app.post("/v2/payout/expedite")
def expedite_payout(payload):
    validate_account(payload.account)
    record_audit(payload.actor, payload.amount)
    ledger.credit(payload.account, payload.amount)
    return {"status": "expedited"}
